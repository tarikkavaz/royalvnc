#if canImport(AVFoundation) && canImport(CommonCrypto)
import AVFoundation
import CoreMedia
import Foundation

/// High Performance system audio: SRTP packets in, sound out. Ported from rootshell-vnc (MIT,
/// ab8403d): AppleRemoteAudioRTP (depacketizer, reorder buffer) and AppleRemoteAudioPlayer, plus
/// the audio receiver report from TransportSession.
///
/// RTP payload type 101: 48 kHz stereo AAC-ELD, one complete access unit (480 frames, 10 ms) per
/// packet, no RFC 3640 headers. AVSampleBufferAudioRenderer decodes it. (An offline decode of a
/// capture gave the same 480 frames per packet as plain AAC-ELD or with SBR.)
///
/// Playback starts after a 100 ms cushion. Audio that arrives too late re-anchors the timeline with
/// a larger cushion (up to 240 ms, decaying back after 30 s of clean playback); audio that piles up
/// (over 200 ms more than the cushion for 4 s) skips to the live edge. Between the two, the
/// timeline runs untouched: rootshell-vnc's lead controller, which plays 4% slow or fast to trim
/// the lead, made music choppy on a LAN where the lead held steady at 85-165 ms.
///
/// A receiver report goes out every second, as Apple's viewer does for audio.
///
/// Everything runs on the receiver's own queue.
final class AppleMediaAudioReceiver: @unchecked Sendable {
	static let payloadType: UInt8 = 101

	private static let sampleRate: Int32 = 48_000
	private static let channelCount: UInt32 = 2
	private static let framesPerAccessUnit: Int64 = 480
	private static let accessUnitNanos = framesPerAccessUnit * 1_000_000_000 / Int64(sampleRate)

	private static let basePreroll = 10
	private static let maximumPreroll = 24
	private static let prerollStep = 4
	private static let prerollDecayInterval: UInt64 = 30_000_000_000
	/// Lead beyond the cushion that counts as buffered audio, held for this many 1 s buckets.
	private static let backlogNanos: Int64 = 200_000_000
	private static let backlogBucket: UInt64 = 1_000_000_000
	private static let backlogBucketCount = 4
	private static let reportInterval: UInt64 = 1_000_000_000
	/// Longest gap filled by repeating the previous access unit; longer gaps stay silent.
	private static let maximumConcealed: Int64 = 5

	private let logger: VNCLogger
	private let keys: [Data]
	private let localSSRC: UInt32
	private let queue = DispatchQueue(label: "com.royalapps.royalvnc.applemedia.audio", qos: .userInitiated)
	private var timer: DispatchSourceTimer?

	/// Decryption candidates: the server-to-viewer audio key first, the other one in case the slots
	/// are the other way round (as for video).
	private var contexts: [(index: Int, context: AppleSRTPContext)]
	private var activeContext: AppleSRTPContext?
	private var feedbackSender: AppleSRTCPSender?
	private var channel: AppleMediaUDPChannel?

	private let renderer = AVSampleBufferAudioRenderer()
	private let synchronizer = AVSampleBufferRenderSynchronizer()
	private let formatDescription: CMAudioFormatDescription?
	private var flushObserver: NSObjectProtocol?

	// Reordering.
	private var reorder = ReorderBuffer()
	private var activeSSRC: UInt32?
	private var lastSequence: UInt16?
	private var lastTimestamp: UInt32?

	// Timeline.
	private var baseTimestamp: UInt32?
	private var enqueued = 0
	private var preroll = AppleMediaAudioReceiver.basePreroll
	private var lastPrerollChange: UInt64 = 0
	private var isRunning = false
	private var playbackStart: CMTime?
	private var loggedRendererFailure = false
	/// For concealing lost packets: the last access unit and where the next one belongs (frames).
	private var previousAccessUnit: Data?
	private var nextPresentation: Int64?

	// Lead over the render clock: the logged range and the backlog check.
	private var slackMinimum = Int64.max
	private var slackMaximum = Int64.min
	private var backlogBucketStart: UInt64 = 0
	private var backlogBucketMinimum = Int64.max
	private var backlogBuckets = 0

	// Receiver report statistics (RFC 3550 A.3), for the active source.
	private var baseSequence: UInt32 = 0
	private var cycles: UInt32 = 0
	private var maximumSequence: UInt16 = 0
	private var received: UInt32 = 0
	private var expectedPrior: UInt32 = 0
	private var receivedPrior: UInt32 = 0
	private var lastReport: UInt64 = 0

	private let invalidatedLock = NSLock()
	private var invalidated = false

	// Statistics, logged every 5 s.
	private var windowStart = DispatchTime.now().uptimeNanoseconds
	private var stats = Statistics()
	private struct Statistics {
		var packets = 0, authenticationFailures = 0, lost = 0, concealed = 0, underruns = 0, backlogSkips = 0
		var reports = 0
	}

	/// `keys`: the four keys of the media configuration (audio send, audio receive, video send,
	/// video receive). `localSSRC`: the viewer's audio SSRC from its offer.
	init(keys: [Data], localSSRC: UInt32, logger: VNCLogger) {
		self.logger = logger
		self.keys = keys
		self.localSSRC = localSSRC
		self.contexts = [1, 0].compactMap { index in
			guard keys.indices.contains(index), let context = try? AppleSRTPContext(mediaKey: keys[index]) else { return nil }
			return (index, context)
		}

		var asbd = AudioStreamBasicDescription(mSampleRate: Double(Self.sampleRate),
											   mFormatID: kAudioFormatMPEG4AAC_ELD_SBR,
											   mFormatFlags: 0,
											   mBytesPerPacket: 0,
											   mFramesPerPacket: UInt32(Self.framesPerAccessUnit),
											   mBytesPerFrame: 0,
											   mChannelsPerFrame: Self.channelCount,
											   mBitsPerChannel: 0,
											   mReserved: 0)
		var description: CMAudioFormatDescription?
		let status = CMAudioFormatDescriptionCreate(allocator: kCFAllocatorDefault, asbd: &asbd, layoutSize: 0, layout: nil,
													magicCookieSize: 0, magicCookie: nil, extensions: nil,
													formatDescriptionOut: &description)
		formatDescription = status == noErr ? description : nil

		if formatDescription == nil {
			logger.logError("Apple High Performance audio: no AAC-ELD format (\(status))")
		}

		synchronizer.delaysRateChangeUntilHasSufficientMediaData = false
		synchronizer.addRenderer(renderer)

		flushObserver = NotificationCenter.default.addObserver(forName: .AVSampleBufferAudioRendererWasFlushedAutomatically,
															   object: renderer, queue: nil) { [weak self] _ in
			guard let self else { return }
			queue.async {
				self.logger.logInfo("Apple High Performance audio: output device flushed, restarting timeline")
				self.resetTimeline()
			}
		}

		let timer = DispatchSource.makeTimerSource(queue: queue)
		timer.schedule(deadline: .now() + .milliseconds(250), repeating: .milliseconds(250), leeway: .milliseconds(20))
		timer.setEventHandler { [weak self] in self?.tick() }
		self.timer = timer
		timer.resume()
	}

	deinit {
		if let flushObserver {
			NotificationCenter.default.removeObserver(flushObserver)
		}
	}

	func invalidate() {
		invalidatedLock.lock()
		invalidated = true
		invalidatedLock.unlock()

		queue.async { [self] in
			timer?.cancel()
			timer = nil
			channel = nil
			synchronizer.setRate(0, time: .invalid)
			renderer.flush()
		}
	}

	/// Muting keeps the timeline running, so unmuting is instant.
	func setMuted(_ muted: Bool) {
		queue.async { [self] in renderer.isMuted = muted }
	}

	private var isInvalidated: Bool {
		invalidatedLock.lock()
		defer { invalidatedLock.unlock() }
		return invalidated
	}

	private static var now: UInt64 { DispatchTime.now().uptimeNanoseconds }

	// MARK: - Packets

	/// From a UDP queue.
	func receive(_ datagram: Data, from channel: AppleMediaUDPChannel) {
		guard datagram.count >= 12 else { return }

		let type = datagram[datagram.startIndex + 1]

		guard !(192...223).contains(type), type & 0x7f == Self.payloadType else { return }

		queue.async { [self] in
			guard !isInvalidated else { return }

			self.channel = channel
			stats.packets += 1
			logStatisticsIfDue()

			guard let packet = decrypt(datagram) else { return }

			process(packet)
		}
	}

	private func decrypt(_ datagram: Data) -> Data? {
		if let activeContext {
			if let packet = try? activeContext.unprotect(datagram) { return packet }
			stats.authenticationFailures += 1
			return nil
		}

		for candidate in contexts {
			if let packet = try? candidate.context.unprotect(datagram) {
				activeContext = candidate.context
				feedbackSender = try? AppleSRTCPSender(mediaKey: keys[candidate.index == 1 ? 0 : 1])
				logger.logInfo("Apple High Performance audio: SRTP authenticates with key \(candidate.index + 1) of 4")
				return packet
			}
		}

		stats.authenticationFailures += 1
		return nil
	}

	private func process(_ data: Data) {
		let bytes = [UInt8](data)

		guard let offset = try? AppleSRTPContext.payloadOffset(bytes, total: bytes.count) else { return }

		var payloadEnd = bytes.count

		if bytes[0] & 0x20 != 0, let padding = bytes.last {
			payloadEnd -= Int(padding)
		}

		guard payloadEnd > offset else { return }

		let packet = Packet(sequence: UInt16(bytes[2]) << 8 | UInt16(bytes[3]),
							timestamp: bytes[4..<8].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) },
							ssrc: bytes[8..<12].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) },
							accessUnit: Data(bytes[offset..<payloadEnd]))

		if activeSSRC != packet.ssrc {
			if activeSSRC != nil {
				logger.logInfo("Apple High Performance audio: new source, restarting timeline")
				resetTimeline()
			}

			activeSSRC = packet.ssrc
			reorder.reset()
			lastSequence = nil
			lastTimestamp = nil
			baseSequence = UInt32(packet.sequence)
			maximumSequence = packet.sequence
			cycles = 0
			received = 0
			expectedPrior = 0
			receivedPrior = 0
			logger.logInfo("Apple High Performance audio: 48 kHz stereo AAC-ELD from SSRC \(String(format: "%08x", packet.ssrc))")
		}

		noteReceived(packet.sequence)

		for ordered in reorder.enqueue(packet) {
			noteOrdered(ordered)
			enqueue(ordered)
		}
	}

	private func noteReceived(_ sequence: UInt16) {
		received &+= 1

		let delta = sequence &- maximumSequence

		if delta != 0, delta < 0x8000 {
			if sequence < maximumSequence { cycles &+= 0x1_0000 }
			maximumSequence = sequence
		}
	}

	private func noteOrdered(_ packet: Packet) {
		if let lastSequence {
			let delta = packet.sequence &- lastSequence
			if delta > 1, delta < 0x8000 { stats.lost += Int(delta - 1) }
		}

		if let lastTimestamp {
			// 480 frames per packet; more than a second is a new codec timeline.
			let delta = packet.timestamp &- lastTimestamp
			if delta > UInt32(Self.sampleRate), delta < 0x8000_0000 {
				logger.logInfo("Apple High Performance audio: timestamp jump of \(delta), restarting timeline")
				resetTimeline()
			}
		}

		lastSequence = packet.sequence
		lastTimestamp = packet.timestamp
	}

	// MARK: - Playback

	private func enqueue(_ packet: Packet) {
		guard let formatDescription, !packet.accessUnit.isEmpty else { return }

		if baseTimestamp == nil { baseTimestamp = packet.timestamp }

		noteArrivalSlack(offset: packet.timestamp &- baseTimestamp!)

		// A backlog skip cleared the timeline: this packet starts the new one.
		if baseTimestamp == nil { baseTimestamp = packet.timestamp }

		var presentation = CMTime(value: Int64(packet.timestamp &- baseTimestamp!), timescale: Self.sampleRate)
		let duration = CMTime(value: Self.framesPerAccessUnit, timescale: Self.sampleRate)

		// Too late to play: the renderer has already played silence for it. Slide the timeline so
		// this packet plays a larger cushion ahead of now, without stopping the synchronizer.
		if isRunning, let renderTime = trustedRenderTime(),
		   CMTimeCompare(CMTimeAdd(presentation, duration), renderTime) <= 0 {
			stats.underruns += 1
			preroll = min(preroll + Self.prerollStep, Self.maximumPreroll)
			lastPrerollChange = Self.now

			let resume = CMTimeConvertScale(renderTime, timescale: Self.sampleRate, method: .roundAwayFromZero).value
				+ Int64(preroll) * Self.framesPerAccessUnit
			let offset = UInt32(truncatingIfNeeded: max(resume, 0))
			baseTimestamp = packet.timestamp &- offset
			presentation = CMTime(value: Int64(offset), timescale: Self.sampleRate)
			nextPresentation = nil
		}

		// Lost packets: the Mac ignores NACKs, and 10 ms of silence per loss is an audible click.
		// Fill a short gap with the previous access unit instead; the decoder's overlap smooths it.
		if let previousAccessUnit, let nextPresentation, presentation.value > nextPresentation,
		   (presentation.value - nextPresentation) / Self.framesPerAccessUnit <= Self.maximumConcealed {
			var missing = nextPresentation

			while missing + Self.framesPerAccessUnit <= presentation.value, renderer.isReadyForMoreMediaData,
				  let filler = Self.makeSampleBuffer(previousAccessUnit, presentation: CMTime(value: missing, timescale: Self.sampleRate),
													 duration: duration, formatDescription: formatDescription) {
				renderer.enqueue(filler)
				stats.concealed += 1
				missing += Self.framesPerAccessUnit
			}
		}

		previousAccessUnit = packet.accessUnit
		nextPresentation = presentation.value + Self.framesPerAccessUnit

		guard let sampleBuffer = Self.makeSampleBuffer(packet.accessUnit, presentation: presentation,
													   duration: duration, formatDescription: formatDescription) else { return }

		// Real-time audio: a saturated renderer means stale audio, so start over at the live edge.
		guard renderer.isReadyForMoreMediaData else {
			logger.logInfo("Apple High Performance audio: renderer fell behind, restarting timeline")
			resetTimeline()
			return
		}

		renderer.enqueue(sampleBuffer)
		enqueued += 1

		if renderer.status == .failed {
			if !loggedRendererFailure {
				loggedRendererFailure = true
				logger.logError("Apple High Performance audio: decoder failed: \(renderer.error?.localizedDescription ?? "unknown")")
			}

			synchronizer.setRate(0, time: .invalid)
			isRunning = false
			return
		}

		if !isRunning, enqueued >= preroll {
			playbackStart = CMClockGetTime(CMClockGetHostTimeClock())
			synchronizer.setRate(1, time: .zero)
			isRunning = true
			lastPrerollChange = Self.now
			logger.logInfo("Apple High Performance audio: playing with \(preroll * 10) ms cushion")
		}

		decayPrerollIfClean()
	}

	/// Tracks this packet's lead over the render clock. When even the smallest lead stays far above
	/// the cushion for a while, it is buffered audio (the Mac opens with some, a stalled network or
	/// clock drift add some), not jitter: skip to the live edge instead of playing it out.
	private func noteArrivalSlack(offset: UInt32) {
		guard isRunning, let renderTime = trustedRenderTime() else { return }

		let presentation = CMTime(value: Int64(offset), timescale: Self.sampleRate)
		let slack = Int64((CMTimeSubtract(presentation, renderTime).seconds * 1e9).rounded())
		let now = Self.now

		slackMinimum = min(slackMinimum, slack)
		slackMaximum = max(slackMaximum, slack)

		if backlogBucketStart == 0 { backlogBucketStart = now }
		backlogBucketMinimum = min(backlogBucketMinimum, slack)

		guard now &- backlogBucketStart >= Self.backlogBucket else { return }

		let threshold = Int64(preroll) * Self.accessUnitNanos + Self.backlogNanos
		backlogBuckets = backlogBucketMinimum > threshold ? backlogBuckets + 1 : 0
		let minimum = backlogBucketMinimum
		backlogBucketStart = now
		backlogBucketMinimum = .max

		guard backlogBuckets >= Self.backlogBucketCount else { return }

		stats.backlogSkips += 1
		logger.logInfo("Apple High Performance audio: \(minimum / 1_000_000) ms buffered, skipping to the live edge")
		resetRendererTimeline()
	}

	/// The synchronizer's position, or nil while unusable: setRate applies asynchronously, so just
	/// after a restart currentTime() can still report the previous timeline. A reading further
	/// ahead than the wall-clock time since the start is stale.
	private func trustedRenderTime() -> CMTime? {
		guard let playbackStart else { return nil }

		let renderTime = synchronizer.currentTime()

		guard renderTime.isValid else { return nil }

		let elapsed = CMTimeSubtract(CMClockGetTime(CMClockGetHostTimeClock()), playbackStart)
		let tolerance = CMTime(value: CMTimeValue(Self.sampleRate / 10), timescale: Self.sampleRate)

		return CMTimeCompare(renderTime, CMTimeAdd(elapsed, tolerance)) <= 0 ? renderTime : nil
	}

	/// An underrun-grown cushion shrinks again after clean playback; it takes effect at the next
	/// anchor, so steady playback is never disturbed.
	private func decayPrerollIfClean() {
		guard isRunning, preroll > Self.basePreroll, lastPrerollChange != 0,
			  Self.now &- lastPrerollChange >= Self.prerollDecayInterval else { return }

		preroll = max(Self.basePreroll, preroll - Self.prerollStep)
		lastPrerollChange = Self.now
	}

	private func resetTimeline() {
		resetRendererTimeline()
		reorder.reset()
		lastSequence = nil
		lastTimestamp = nil
	}

	private func resetRendererTimeline() {
		synchronizer.setRate(0, time: .invalid)
		renderer.flush()
		baseTimestamp = nil
		playbackStart = nil
		enqueued = 0
		isRunning = false
		backlogBuckets = 0
		backlogBucketStart = 0
		backlogBucketMinimum = .max
		previousAccessUnit = nil
		nextPresentation = nil
		loggedRendererFailure = false
	}

	private static func makeSampleBuffer(_ accessUnit: Data, presentation: CMTime, duration: CMTime,
										 formatDescription: CMAudioFormatDescription) -> CMSampleBuffer? {
		var blockBuffer: CMBlockBuffer?

		guard CMBlockBufferCreateWithMemoryBlock(allocator: kCFAllocatorDefault, memoryBlock: nil,
												 blockLength: accessUnit.count, blockAllocator: kCFAllocatorDefault,
												 customBlockSource: nil, offsetToData: 0, dataLength: accessUnit.count,
												 flags: 0, blockBufferOut: &blockBuffer) == kCMBlockBufferNoErr,
			  let blockBuffer else { return nil }

		let copied = accessUnit.withUnsafeBytes { bytes in
			CMBlockBufferReplaceDataBytes(with: bytes.baseAddress!, blockBuffer: blockBuffer,
										  offsetIntoDestination: 0, dataLength: accessUnit.count)
		}

		guard copied == kCMBlockBufferNoErr else { return nil }

		var timing = CMSampleTimingInfo(duration: duration, presentationTimeStamp: presentation, decodeTimeStamp: .invalid)
		var size = accessUnit.count
		var sampleBuffer: CMSampleBuffer?

		guard CMSampleBufferCreateReady(allocator: kCFAllocatorDefault, dataBuffer: blockBuffer,
										formatDescription: formatDescription, sampleCount: 1,
										sampleTimingEntryCount: 1, sampleTimingArray: &timing,
										sampleSizeEntryCount: 1, sampleSizeArray: &size,
										sampleBufferOut: &sampleBuffer) == noErr else { return nil }

		return sampleBuffer
	}

	// MARK: - Receiver report

	private func tick() {
		guard !isInvalidated else { return }

		let now = Self.now

		if now &- lastReport >= Self.reportInterval {
			lastReport = now
			sendReceiverReport()
		}
	}

	/// Apple's 58-byte audio liveness packet: a one-source RR plus an SDES with an empty CNAME,
	/// protected with the viewer-to-Mac audio key.
	private func sendReceiverReport() {
		guard let activeSSRC, let feedbackSender, let channel else { return }

		let extendedMaximum = cycles | UInt32(maximumSequence)
		let expected = extendedMaximum &- baseSequence &+ 1
		let expectedInterval = expected &- expectedPrior
		let receivedInterval = received &- receivedPrior
		expectedPrior = expected
		receivedPrior = received

		let lostInterval = Int64(expectedInterval) - Int64(receivedInterval)
		let fraction: UInt32 = expectedInterval == 0 || lostInterval <= 0
			? 0
			: UInt32(min(255, (lostInterval << 8) / Int64(expectedInterval)))
		let cumulative = UInt32(clamping: max(0, min(0x7f_ffff, Int64(expected) - Int64(received))))

		var report = Data([0x81, 201, 0, 7])
		report.append(localSSRC, bigEndian: true)
		report.append(activeSSRC, bigEndian: true)
		report.append(fraction << 24 | cumulative, bigEndian: true)
		report.append(extendedMaximum, bigEndian: true)
		report.append(UInt32(0), bigEndian: true) // jitter
		report.append(UInt32(0), bigEndian: true) // LSR: Sender Reports are not read
		report.append(UInt32(0), bigEndian: true) // DLSR
		report.append(contentsOf: [0x81, 202, 0, 2])
		report.append(localSSRC, bigEndian: true)
		report.append(contentsOf: [1, 0, 0, 0])

		guard let protected = try? feedbackSender.protect(report, senderSSRC: localSSRC) else { return }

		channel.send(protected)
		stats.reports += 1
	}

	private func logStatisticsIfDue() {
		let now = Self.now
		guard now &- windowStart >= 5_000_000_000 else { return }

		let seconds = Double(now &- windowStart) / 1e9
		let s = stats
		logger.logInfo("Apple High Performance audio: \(s.packets) packets, \(s.lost) lost, \(s.concealed) concealed, \(s.underruns) underruns, "
					   + "\(s.backlogSkips) backlog skips, cushion \(preroll * 10) ms, "
					   + "lead \(slackMinimum == .max ? 0 : slackMinimum / 1_000_000) to \(slackMaximum == .min ? 0 : slackMaximum / 1_000_000) ms, "
					   + "\(s.reports) reports, \(s.authenticationFailures) SRTP failures in \(String(format: "%.1f", seconds)) s")
		slackMinimum = .max
		slackMaximum = .min

		windowStart = now
		stats = Statistics()
	}
}

// MARK: - Reordering

private extension AppleMediaAudioReceiver {
	struct Packet {
		let sequence: UInt16
		let timestamp: UInt32
		let ssrc: UInt32
		let accessUnit: Data
	}

	/// In-order packets pass at once; a hole waits until three newer packets confirm the loss, so a
	/// lost packet cannot freeze the sound.
	struct ReorderBuffer {
		private var expected: UInt16?
		private var pending: [UInt16: Packet] = [:]

		mutating func reset() {
			expected = nil
			pending.removeAll(keepingCapacity: true)
		}

		mutating func enqueue(_ packet: Packet) -> [Packet] {
			guard let expected else {
				self.expected = packet.sequence &+ 1
				return [packet]
			}

			guard Int16(bitPattern: packet.sequence &- expected) >= 0 else { return [] } // late or duplicate

			pending[packet.sequence] = packet

			var output = drain()

			if output.isEmpty, pending.count >= 3,
			   let nearest = pending.keys.min(by: { ($0 &- expected) < ($1 &- expected) }) {
				self.expected = nearest
				output = drain()
			}

			return output
		}

		private mutating func drain() -> [Packet] {
			var output = [Packet]()

			while let sequence = expected, let packet = pending.removeValue(forKey: sequence) {
				output.append(packet)
				expected = sequence &+ 1
			}

			return output
		}
	}
}

#endif
