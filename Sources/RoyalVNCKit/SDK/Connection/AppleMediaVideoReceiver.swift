#if canImport(VideoToolbox) && canImport(CommonCrypto)
import CoreMedia
import CoreVideo
import Foundation
import VideoToolbox

/// High Performance video, one picture per frame: SRTP packets in, decoded pixel buffers out, and
/// the feedback Apple's viewer sends back. Ported from rootshell-vnc (MIT, ab8403d): RTPDemuxer,
/// HEVCDecoder, AppleMediaRTPIngress (reordering, NACK, frame loss), AppleMediaRCTLFeedback,
/// AppleMediaReceiveBandwidthEstimator, AppleMediaRTPMediaControlInfo (LTR acks).
///
/// RTP carries HEVC per RFC 7798 without DONL in this mode (single NAL units, aggregation packets
/// with VPS/SPS/PPS, fragmentation units); the marker bit ends a frame.
///
/// Loss handling, as the native viewer does it:
/// 1. A hole in the sequence numbers is NACKed at once and every 25 ms; the Mac retransmits.
/// 2. A hole still open after 30 ms is lost: frame-loss feedback (AFB type 6) lets the Mac repair
///    from a long-term reference (LTR) the viewer has acknowledged, without a keyframe.
/// 3. If nothing decodes within 150 ms of the loss, a keyframe request (FIR) follows, at most every 300 ms.
/// (The native viewer and rootshell-vnc wait 300 and 400 ms; against a Mac that ignored NACKs and
/// never repaired, that froze the picture for about 0.8 s per loss.)
///
/// RCTL (rate-control feedback) goes out every 50 ms: without it the Mac encodes at a constant
/// maximum bitrate (per rootshell-vnc).
///
/// Everything runs on the receiver's own queue; the decoder's callback uses `decodedLock`.
final class AppleMediaVideoReceiver: @unchecked Sendable {
	static let payloadType: UInt8 = 100

	private static let millisecond: UInt64 = 1_000_000
	/// The Mac never answers a NACK (no hole was ever filled in testing), so waiting for one only
	/// holds back every later packet: give a hole just long enough for genuine reordering.
	private static let lossDeadline = 30 * millisecond
	private static let nackInterval = 25 * millisecond
	private static let rctlInterval = 50 * millisecond
	/// rootshell-vnc waits 400 ms for an LTR repair; it never came in testing and the wait froze
	/// the picture.
	private static let firAfterLoss = 150 * millisecond
	/// Between keyframe requests. A second loss soon after a keyframe, or a lost keyframe, waited
	/// out a whole second at 1,000 ms; a keyframe takes well under 300 ms on a LAN.
	private static let firInterval = 300 * millisecond
	private static let maximumHeld = 4_096
	/// RTP clock of Apple's screen video.
	private static let clockRate = 24_000.0

	private let logger: VNCLogger
	private let frameHandler: (CVPixelBuffer) -> Void
	private let keys: [Data]
	private let localSSRC: UInt32
	private let queue = DispatchQueue(label: "com.royalapps.royalvnc.applemedia.video", qos: .userInteractive)
	private var timer: DispatchSourceTimer?

	/// Decryption candidates: the server-to-viewer video key first, the other one in case the slots
	/// are the other way round. The first that authenticates is kept, and the other key protects
	/// the feedback.
	private var contexts: [(index: Int, context: AppleSRTPContext)]
	private var activeContext: AppleSRTPContext?
	private var feedbackSender: AppleSRTCPSender?
	private var channel: AppleMediaUDPChannel?
	private var remoteSSRC: UInt32 = 0

	// Reordering by RTP sequence number.
	private struct HeldPacket {
		let bytes: [UInt8]
		let arrival: UInt64
	}
	private var expectedSequence: UInt16?
	private var held: [UInt16: HeldPacket] = [:]
	private var holeSince: UInt64?
	private var lastNack: UInt64 = 0

	// The frame being assembled, for frame-loss feedback.
	private struct FrameInfo {
		var timestamp: UInt32
		var sequence: UInt16?
		var totalPackets: Int?
		var received = 0
	}
	private var currentFrame: FrameInfo?

	// LTR acknowledgements: the packets of one LTR-marked frame, acked once all have arrived.
	private var ltrFrame: (sequence: UInt16, timestamp: UInt32)?
	private var ltrPackets = Set<UInt16>()
	private var ltrAcked: (sequence: UInt16, timestamp: UInt32)?

	// Access units.
	private var fragment: Data?
	private var accessUnit: [Data] = []
	private var accessUnitBroken = false
	private var parameterSets: (vps: Data?, sps: Data?, pps: Data?)
	private var parameterSetsChanged = false

	// Decoding and recovery.
	private var session: VTDecompressionSession?
	private var formatDescription: CMVideoFormatDescription?
	private var needsKeyframe = true
	private var submitted: UInt64 = 0
	/// Set by a confirmed loss or a decode error; cleared by a frame decoded after it.
	private var damage: (since: UInt64, submitted: UInt64)?
	private var lastKeyframeRequest: UInt64 = 0
	private var keyframeRequestSequence: UInt8 = 0

	// Rate-control feedback (RCTL).
	private var started = false
	private var lastRCTL: UInt64 = 0
	private var newestTimestamp: UInt32?
	private var echoTimestamp: UInt32 = 0
	private var echoArrival: UInt64 = 0
	private var echoPacketCount = 0
	private var uniquePackets = 0
	private var intervalBurst = 0
	private var owrd = OneWayDelay()
	private var bandwidth = BandwidthEstimator()
	private var rateCap = RateCap()

	private let invalidatedLock = NSLock()
	private var invalidated = false

	// Shared with the decoder's callback.
	private let decodedLock = NSLock()
	private var decodedFrames = 0
	private var decodeErrors = 0
	private var lastDecodeError: OSStatus = noErr
	private var newestDecoded: UInt64 = 0
	private var decodeFailedSince: UInt64?

	// Statistics, logged every 5 s.
	private var windowStart = DispatchTime.now().uptimeNanoseconds
	private var stats = Statistics()
	private struct Statistics {
		var packets = 0, authenticationFailures = 0, lost = 0, recovered = 0, frames = 0, dropped = 0
		var keyframes = 0, nacks = 0, frameLossReports = 0, keyframeRequests = 0, ltrAcks = 0, rctl = 0
		var repairsWithoutKeyframe = 0
	}

	/// `keys`: the four keys of the media configuration (audio send, audio receive, video send,
	/// video receive). `localSSRC`: the viewer's video SSRC from its offer. `lowBandwidth`: the
	/// offer asked for the low-bandwidth profile.
	init(keys: [Data], localSSRC: UInt32, lowBandwidth: Bool, logger: VNCLogger, frameHandler: @escaping (CVPixelBuffer) -> Void) {
		self.logger = logger
		self.frameHandler = frameHandler
		self.rateCap = RateCap(lowBandwidth: lowBandwidth)
		self.keys = keys
		self.localSSRC = localSSRC
		self.contexts = [3, 2].compactMap { index in
			guard keys.indices.contains(index), let context = try? AppleSRTPContext(mediaKey: keys[index]) else { return nil }
			return (index, context)
		}

		let timer = DispatchSource.makeTimerSource(queue: queue)
		timer.schedule(deadline: .now() + .milliseconds(25), repeating: .milliseconds(25), leeway: .milliseconds(2))
		timer.setEventHandler { [weak self] in self?.tick() }
		self.timer = timer
		timer.resume()
	}

	func invalidate() {
		invalidatedLock.lock()
		invalidated = true
		invalidatedLock.unlock()

		queue.async { [self] in
			timer?.cancel()
			timer = nil
			channel = nil
		}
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

		// RTCP sender reports are not used; only video RTP here.
		guard !(192...223).contains(type), type & 0x7f == Self.payloadType else { return }

		let arrival = Self.now

		queue.async { [self] in
			guard !isInvalidated else { return }

			self.channel = channel
			stats.packets += 1
			logStatisticsIfDue()

			guard let packet = decrypt(datagram) else { return }

			let bytes = [UInt8](packet)
			remoteSSRC = bytes[8..<12].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
			reorder(bytes, arrival: arrival)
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
				feedbackSender = try? AppleSRTCPSender(mediaKey: keys[candidate.index == 3 ? 2 : 3])
				logger.logInfo("Apple High Performance video: SRTP authenticates with key \(candidate.index + 1) of 4")
				return packet
			}
		}

		stats.authenticationFailures += 1
		return nil
	}

	/// Arrival bookkeeping for RCTL and the bandwidth estimate, once per new packet.
	private func noteArrival(_ bytes: [UInt8], arrival: UInt64) {
		uniquePackets += 1
		started = true
		rateCap.addReceived(bytes: bytes.count + 10, received: 1, now: Double(arrival) / 1e9)

		let timestamp = bytes[4..<8].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
		let seconds = Double(arrival) / 1e9

		if newestTimestamp == nil || (timestamp &- newestTimestamp!) < 0x8000_0000 && timestamp != newestTimestamp {
			newestTimestamp = timestamp
			echoTimestamp = timestamp
			echoArrival = arrival
			echoPacketCount = uniquePackets - 1
			owrd.add(arrivalSeconds: seconds, timestamp: timestamp, clockRate: Self.clockRate)
		}

		let payloadOffset = (try? AppleSRTPContext.payloadOffset(bytes, total: bytes.count)) ?? 12
		let nalType = payloadOffset < bytes.count ? (bytes[payloadOffset] >> 1) & 0x3f : 0
		bandwidth.add(arrivalSeconds: seconds, timestamp: timestamp, size: bytes.count + 10,
					  marker: bytes[1] & 0x80 != 0, startsProbe: nalType == 49 || nalType < 32)
	}

	private func reorder(_ packet: [UInt8], arrival: UInt64) {
		let sequence = UInt16(packet[2]) << 8 | UInt16(packet[3])

		guard let expected = expectedSequence else {
			noteArrival(packet, arrival: arrival)
			expectedSequence = sequence &+ 1
			release(packet)
			return
		}

		let distance = sequence &- expected

		if distance >= 0x8000 { return } // older than what was handled: a duplicate or too late

		if distance == 0 {
			noteArrival(packet, arrival: arrival)
			if holeSince != nil { stats.recovered += 1 }
			expectedSequence = sequence &+ 1
			release(packet)
			drainHeld()
			return
		}

		guard held[sequence] == nil else { return }

		noteArrival(packet, arrival: arrival)
		held[sequence] = HeldPacket(bytes: packet, arrival: arrival)

		if holeSince == nil {
			holeSince = arrival
			sendNack(now: arrival)
		}

		checkHole(now: arrival)
	}

	private func drainHeld() {
		while let expected = expectedSequence, let packet = held.removeValue(forKey: expected) {
			expectedSequence = expected &+ 1
			release(packet.bytes)
		}

		if held.isEmpty {
			holeSince = nil
		} else if holeSince != nil {
			// The next hole: NACK it at once.
			holeSince = held.values.map(\.arrival).min()
			lastNack = 0
			sendNack(now: Self.now)
		}
	}

	private func nearestHeldSequence() -> UInt16? {
		guard let expected = expectedSequence else { return nil }
		return held.keys.min { ($0 &- expected) < ($1 &- expected) }
	}

	private func checkHole(now: UInt64) {
		guard let holeSince, !held.isEmpty else { return }

		if now &- holeSince >= Self.lossDeadline || held.count >= Self.maximumHeld {
			confirmLoss(now: now)
		} else if now &- lastNack >= Self.nackInterval {
			sendNack(now: now)
		}
	}

	/// The hole is given up: report the damaged frame and go on from the next packet held.
	private func confirmLoss(now: UInt64) {
		guard let expected = expectedSequence, let next = nearestHeldSequence() else { return }

		let missing = Int(next &- expected)
		stats.lost += missing
		rateCap.addLoss(missing, now: Double(now) / 1e9)
		intervalBurst = max(intervalBurst, missing)

		sendFrameLoss(missing: missing, firstAfterHole: held[next]?.bytes)

		expectedSequence = next
		fragment = nil
		accessUnitBroken = true
		holeSince = nil
		if damage == nil { damage = (now, submitted) }

		drainHeld()
	}

	// MARK: - Payload

	private func release(_ bytes: [UInt8]) {
		guard let headerLength = try? AppleSRTPContext.payloadOffset(bytes, total: bytes.count) else { return }

		var end = bytes.count
		if bytes[0] & 0x20 != 0, let padding = bytes.last { end = max(headerLength, end - Int(padding)) }

		let marker = bytes[1] & 0x80 != 0
		let sequence = UInt16(bytes[2]) << 8 | UInt16(bytes[3])
		let timestamp = bytes[4..<8].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
		let control = Self.mediaControlInfo(bytes)

		if currentFrame?.timestamp != timestamp {
			currentFrame = FrameInfo(timestamp: timestamp)
		}
		currentFrame!.received += 1
		if let control, let frameSequence = control.frameSequence {
			currentFrame!.sequence = frameSequence
			currentFrame!.totalPackets = control.totalPackets
		}

		if let control { acknowledgeLTRIfComplete(control, sequence: sequence, timestamp: timestamp) }

		let payload = Array(bytes[headerLength..<end])

		if payload.count >= 2 {
			switch (payload[0] >> 1) & 0x3f {
				case 48: // aggregation packet: u16 size, NAL, repeated
					fragment = nil
					var offset = 2
					while offset + 2 <= payload.count {
						let size = Int(payload[offset]) << 8 | Int(payload[offset + 1])
						offset += 2
						guard size > 0, offset + size <= payload.count else { break }
						handleNAL(Data(payload[offset..<offset + size]))
						offset += size
					}
				case 49: // fragmentation unit
					handleFragment(payload)
				default:
					fragment = nil
					handleNAL(Data(payload))
			}
		}

		if marker {
			finishAccessUnit()
			currentFrame = nil
		}
	}

	/// Apple's media-control RTP header extension: byte 0 version (bits 7-6, 1 to 3), byte 1 LTR
	/// bits (high nibble) and flags (0x01 frame fields, 0x02 LTR timestamp), u16 length, then an
	/// optional u32 LTR timestamp and, in version 2, u16 packets per frame and u16 frame sequence.
	struct MediaControlInfo {
		let ltr: Bool
		let totalPackets: Int?
		let frameSequence: UInt16?
	}

	static func mediaControlInfo(_ bytes: [UInt8]) -> MediaControlInfo? {
		guard bytes.count >= 12, bytes[0] & 0x10 != 0 else { return nil }

		let start = 12 + Int(bytes[0] & 0x0f) * 4
		guard start + 4 <= bytes.count else { return nil }

		let version = bytes[start] >> 6
		guard (1...3).contains(version) else { return nil }

		let flags = bytes[start + 1] & 0x0f
		let ltr = bytes[start + 1] >> 4 != 0
		let end = start + 4 + (Int(bytes[start + 2]) << 8 | Int(bytes[start + 3])) * 4
		var offset = start + 4

		if flags & 0x02 != 0 { offset += 4 }

		guard version == 2, flags & 0x01 != 0, offset + 4 <= min(end, bytes.count) else {
			return MediaControlInfo(ltr: ltr, totalPackets: nil, frameSequence: nil)
		}

		return MediaControlInfo(ltr: ltr,
								totalPackets: Int(bytes[offset]) << 8 | Int(bytes[offset + 1]),
								frameSequence: UInt16(bytes[offset + 2]) << 8 | UInt16(bytes[offset + 3]))
	}

	/// FU: two-byte payload header, FU header (S, E, type), fragment.
	private func handleFragment(_ payload: [UInt8]) {
		guard payload.count > 3 else { return }

		let header = payload[2]
		let data = payload[3...]

		if header & 0x80 != 0 {
			var nal = Data([(payload[0] & 0x81) | ((header & 0x3f) << 1), payload[1]])
			nal.reserveCapacity(64 * 1024)
			nal.append(contentsOf: data)
			fragment = nal
		} else if fragment != nil {
			fragment!.append(contentsOf: data)
		} else {
			accessUnitBroken = true // middle or end without its start
			return
		}

		if header & 0x40 != 0, let nal = fragment {
			fragment = nil
			handleNAL(nal)
		}
	}

	private func handleNAL(_ nal: Data) {
		guard nal.count >= 2 else { return }

		switch (nal[nal.startIndex] >> 1) & 0x3f {
			case 32:
				if parameterSets.vps != nal { parameterSets.vps = nal; parameterSetsChanged = true }
			case 33:
				if parameterSets.sps != nal { parameterSets.sps = nal; parameterSetsChanged = true }
			case 34:
				if parameterSets.pps != nal { parameterSets.pps = nal; parameterSetsChanged = true }
			case 0..<32:
				accessUnit.append(nal)
			default:
				break // AUD, SEI and the rest are not needed for decoding
		}
	}

	// MARK: - Decoding

	private func finishAccessUnit() {
		defer {
			accessUnit.removeAll(keepingCapacity: true)
			accessUnitBroken = false
		}

		guard !accessUnit.isEmpty else { return }
		stats.frames += 1

		if parameterSetsChanged {
			parameterSetsChanged = false
			makeSession()
		}

		let isKeyframe = !accessUnitBroken
			&& accessUnit.contains { (16...21).contains(($0[$0.startIndex] >> 1) & 0x3f) }

		if isKeyframe {
			stats.keyframes += 1
			needsKeyframe = false
		}

		// A frame with missing packets is never decoded. Frames after a loss are: one that
		// references a long-term reference decodes, one that references the lost frame fails.
		guard !accessUnitBroken, !needsKeyframe, let session, let formatDescription else {
			stats.dropped += 1
			return
		}

		var sample = Data(capacity: accessUnit.reduce(0) { $0 + $1.count + 4 })
		for nal in accessUnit {
			var length = UInt32(nal.count).bigEndian
			withUnsafeBytes(of: &length) { sample.append(contentsOf: $0) }
			sample.append(nal)
		}

		guard let sampleBuffer = Self.makeSampleBuffer(sample, formatDescription: formatDescription) else {
			stats.dropped += 1
			return
		}

		submitted += 1
		let number = submitted

		let status = VTDecompressionSessionDecodeFrame(session, sampleBuffer: sampleBuffer,
													   flags: [._EnableAsynchronousDecompression, ._1xRealTimePlayback],
													   infoFlagsOut: nil) { [weak self] status, _, imageBuffer, _, _ in
			guard let self else { return }

			guard status == noErr, let imageBuffer else {
				self.noteDecodeError(status)
				return
			}

			self.decodedLock.lock()
			self.decodedFrames += 1
			self.newestDecoded = max(self.newestDecoded, number)
			self.decodedLock.unlock()

			if !self.isInvalidated {
				self.frameHandler(imageBuffer)
			}
		}

		if status != noErr {
			noteDecodeError(status)

			if status == kVTInvalidSessionErr {
				self.session = nil
				parameterSetsChanged = true
			}
		}
	}

	private func noteDecodeError(_ status: OSStatus) {
		decodedLock.lock()
		decodeErrors += 1
		lastDecodeError = status
		if decodeFailedSince == nil { decodeFailedSince = Self.now }
		decodedLock.unlock()
	}

	// MARK: - Timer

	private func tick() {
		guard !isInvalidated else { return }

		let now = Self.now
		checkHole(now: now)

		// A decode error counts as damage too: the decoder lost a reference.
		decodedLock.lock()
		let failedSince = decodeFailedSince
		decodeFailedSince = nil
		let newest = newestDecoded
		decodedLock.unlock()

		if let failedSince, damage == nil {
			damage = (failedSince, submitted)
		}

		if let damage, newest > damage.submitted {
			self.damage = nil // a frame submitted after the damage decoded: repaired
			if lastKeyframeRequest < damage.since { stats.repairsWithoutKeyframe += 1 }
		}

		if needsKeyframe, session != nil {
			requestKeyframe(now: now)
		} else if let damage, now &- damage.since >= Self.firAfterLoss {
			requestKeyframe(now: now)
		}

		if started, now &- lastRCTL >= Self.rctlInterval - 5 * Self.millisecond {
			lastRCTL = now
			sendRCTL(now: now)
		}
	}

	// MARK: - Feedback

	private func send(_ packet: Data) -> Bool {
		guard let feedbackSender, let channel,
			  let protected = try? feedbackSender.protect(packet, senderSSRC: localSSRC) else { return false }

		channel.send(protected)
		return true
	}

	/// Generic NACK (RFC 4585): `81 cd len | sender | media | (PID, BLP)*` for the first hole.
	private func sendNack(now: UInt64) {
		guard let expected = expectedSequence, let next = nearestHeldSequence(), remoteSSRC != 0 else { return }

		lastNack = now

		let count = min(Int(next &- expected), 256)
		var pairs = [(UInt16, UInt16)]()
		var index = 0

		while index < count {
			let pid = expected &+ UInt16(index)
			var mask: UInt16 = 0
			var bit = 1

			while bit <= 16, index + bit < count {
				mask |= 1 << (bit - 1)
				bit += 1
			}

			pairs.append((pid, mask))
			index += bit
		}

		var packet = Data([0x81, 0xcd])
		packet.append(UInt16(2 + pairs.count), bigEndian: true)
		packet.append(localSSRC, bigEndian: true)
		packet.append(remoteSSRC, bigEndian: true)
		for (pid, mask) in pairs {
			packet.append(pid, bigEndian: true)
			packet.append(mask, bigEndian: true)
		}

		if send(packet) { stats.nacks += 1 }
	}

	/// Frame-loss feedback, PSFB application type 6: `8f ce 0005 | sender | media | 6 | frame RTP
	/// timestamp | u16 frame sequence | u8 packets in frame | u8 lost`.
	private func sendFrameLoss(missing: Int, firstAfterHole: [UInt8]?) {
		guard remoteSSRC != 0 else { return }

		var frame = currentFrame

		if frame == nil || frame!.received == 0, let firstAfterHole {
			let control = Self.mediaControlInfo(firstAfterHole)
			frame = FrameInfo(timestamp: firstAfterHole[4..<8].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) },
							  sequence: control?.frameSequence, totalPackets: control?.totalPackets)
		}

		let total = max(missing, frame?.totalPackets ?? ((frame?.received ?? 0) + missing))

		var packet = Data([0x8f, 0xce, 0x00, 0x05])
		packet.append(localSSRC, bigEndian: true)
		packet.append(remoteSSRC, bigEndian: true)
		packet.append(UInt32(6), bigEndian: true)
		packet.append(frame?.timestamp ?? 0, bigEndian: true)
		packet.append(frame?.sequence ?? 0, bigEndian: true)
		packet.append(UInt8(min(total, 255)))
		packet.append(UInt8(min(missing, 255)))

		if send(packet) { stats.frameLossReports += 1 }
	}

	/// LTR acknowledgement, RTCP APP with the integer name 5: `80 cc 0003 | sender | 5 | RTP
	/// timestamp`, once every packet of an LTR-marked frame has arrived.
	private func acknowledgeLTRIfComplete(_ control: MediaControlInfo, sequence: UInt16, timestamp: UInt32) {
		guard control.ltr, let frameSequence = control.frameSequence, let total = control.totalPackets, total > 0 else { return }

		let key = (sequence: frameSequence, timestamp: timestamp)

		if let ltrAcked, ltrAcked == key { return }

		if ltrFrame.map({ $0 != key }) ?? true {
			ltrFrame = key
			ltrPackets.removeAll(keepingCapacity: true)
		}

		ltrPackets.insert(sequence)
		guard ltrPackets.count >= total else { return }

		ltrAcked = key
		ltrFrame = nil

		var packet = Data([0x80, 0xcc, 0x00, 0x03])
		packet.append(localSSRC, bigEndian: true)
		packet.append(UInt32(5), bigEndian: true)
		packet.append(timestamp, bigEndian: true)

		if send(packet) { stats.ltrAcks += 1 }
	}

	/// RTCP FIR (RFC 5104): `84 ce 0004 | sender | 0 | media | seq 000000`, at most every 300 ms.
	private func requestKeyframe(now: UInt64) {
		guard now &- lastKeyframeRequest >= Self.firInterval, remoteSSRC != 0 else { return }

		keyframeRequestSequence &+= 1

		var packet = Data([0x84, 0xce, 0x00, 0x04])
		packet.append(localSSRC, bigEndian: true)
		packet.append(UInt32(0), bigEndian: true)
		packet.append(remoteSSRC, bigEndian: true)
		packet.append(contentsOf: [keyframeRequestSequence, 0, 0, 0])

		if send(packet) {
			lastKeyframeRequest = now
			stats.keyframeRequests += 1
			logger.logDebug("Apple High Performance video: asked for a keyframe (FIR \(keyframeRequestSequence))")
		}
	}

	/// RCTL, RTCP APP "RCTL" with a 20-byte payload (per rootshell-vnc's AppleMediaRCTLFeedback):
	/// 0x85, queue target 0, 0x0004, echoed RTP timestamp >> 8, received KB 0, audio 0, hold time
	/// ms, send time Q10, one-way delay rise Q13, video burst << 12 | packet count, bandwidth kbps.
	private func sendRCTL(now: UInt64) {
		var packet = Data([0x80, 0xcc, 0x00, 0x07])
		packet.append(localSSRC, bigEndian: true)
		packet.append(contentsOf: Array("RCTL".utf8))

		packet.append(contentsOf: [0x85, 0, 0x00, 0x04])
		packet.append(UInt16(truncatingIfNeeded: echoTimestamp >> 8), bigEndian: true)
		packet.append(UInt16(0), bigEndian: true)
		packet.append(UInt16(0), bigEndian: true)
		packet.append(UInt16(min(65_535, (now &- echoArrival) / Self.millisecond)), bigEndian: true)
		packet.append(UInt16(truncatingIfNeeded: Int(Double(now) / 1e9 * 1024)), bigEndian: true)
		packet.append(UInt16(min(65_535, max(0, (owrd.value * 8192).rounded()))), bigEndian: true)
		packet.append(UInt16(min(15, intervalBurst)) << 12 | UInt16(echoPacketCount & 0xfff), bigEndian: true)
		packet.append(advertisedBandwidth(now: now), bigEndian: true)

		intervalBurst = 0

		if send(packet) { stats.rctl += 1 }
	}

	/// The packet-train estimate alone reads link bursts (60 Mbps on Wi-Fi, 2026-12-13) and the Mac
	/// then sent 45 to 54 Mbps with steady loss. So the RCTL value is capped by a loss-driven limit
	/// (rootshell-vnc's AppleMediaRateController, which rootshell keeps to itself). Experimental:
	/// rootshell never put it on the wire.
	private func advertisedBandwidth(now: UInt64) -> UInt16 {
		rateCap.update(now: Double(now) / 1e9)

		let capKbps = Int(rateCap.capacity / 1000)
		let estimate = bandwidth.wireValue
		guard estimate > 0 else { return UInt16(min(capKbps & 0x7f_fff8, 65_535)) }

		return Int(estimate) > capKbps ? UInt16(min(capKbps & 0x7f_fff8, 65_535)) : estimate
	}

	// MARK: - Session

	private func makeSession() {
		guard let vps = parameterSets.vps, let sps = parameterSets.sps, let pps = parameterSets.pps else { return }

		if let session {
			VTDecompressionSessionWaitForAsynchronousFrames(session)
			VTDecompressionSessionInvalidate(session)
			self.session = nil
		}

		var description: CMFormatDescription?
		let sets = [vps, sps, pps]
		let status = sets[0].withUnsafeBytes { v in
			sets[1].withUnsafeBytes { s in
				sets[2].withUnsafeBytes { p in
					let pointers = [v, s, p].map { $0.bindMemory(to: UInt8.self).baseAddress! }
					let sizes = sets.map { $0.count }
					return CMVideoFormatDescriptionCreateFromHEVCParameterSets(allocator: kCFAllocatorDefault,
																			  parameterSetCount: 3,
																			  parameterSetPointers: pointers,
																			  parameterSetSizes: sizes,
																			  nalUnitHeaderLength: 4,
																			  extensions: nil,
																			  formatDescriptionOut: &description)
				}
			}
		}

		guard status == noErr, let description else {
			logger.logError("Apple High Performance video: format description failed (\(status))")
			return
		}

		// Native output (4:2:0 or 4:4:4 YCbCr): asking VideoToolbox for BGRA can corrupt frames
		// (per rootshell-vnc). The display layer takes YCbCr as it is.
		let attributes: [String: Any] = [
			kCVPixelBufferIOSurfacePropertiesKey as String: [String: Any](),
			kCVPixelBufferMetalCompatibilityKey as String: true
		]

		var newSession: VTDecompressionSession?
		let created = VTDecompressionSessionCreate(allocator: kCFAllocatorDefault,
												   formatDescription: description,
												   decoderSpecification: nil,
												   imageBufferAttributes: attributes as CFDictionary,
												   outputCallback: nil,
												   decompressionSessionOut: &newSession)

		guard created == noErr, let newSession else {
			logger.logError("Apple High Performance video: decoder failed (\(created))")
			return
		}

		VTSessionSetProperty(newSession, key: kVTDecompressionPropertyKey_RealTime, value: kCFBooleanTrue)

		var hardware: CFTypeRef?
		VTSessionCopyProperty(newSession, key: kVTDecompressionPropertyKey_UsingHardwareAcceleratedVideoDecoder,
							  allocator: kCFAllocatorDefault, valueOut: &hardware)

		let dimensions = CMVideoFormatDescriptionGetDimensions(description)
		logger.logInfo("Apple High Performance video: decoder \(dimensions.width)x\(dimensions.height), "
					   + "hardware \((hardware as? Bool).map(String.init) ?? "unknown")")

		session = newSession
		formatDescription = description
		needsKeyframe = true
	}

	private static func makeSampleBuffer(_ data: Data, formatDescription: CMVideoFormatDescription) -> CMSampleBuffer? {
		var blockBuffer: CMBlockBuffer?
		guard CMBlockBufferCreateWithMemoryBlock(allocator: kCFAllocatorDefault, memoryBlock: nil, blockLength: data.count,
												 blockAllocator: kCFAllocatorDefault, customBlockSource: nil,
												 offsetToData: 0, dataLength: data.count, flags: 0,
												 blockBufferOut: &blockBuffer) == noErr,
			  let blockBuffer,
			  data.withUnsafeBytes({ CMBlockBufferReplaceDataBytes(with: $0.baseAddress!, blockBuffer: blockBuffer,
																	offsetIntoDestination: 0, dataLength: data.count) }) == noErr else {
			return nil
		}

		var sampleBuffer: CMSampleBuffer?
		var size = data.count
		guard CMSampleBufferCreateReady(allocator: kCFAllocatorDefault, dataBuffer: blockBuffer,
										formatDescription: formatDescription, sampleCount: 1,
										sampleTimingEntryCount: 0, sampleTimingArray: nil,
										sampleSizeEntryCount: 1, sampleSizeArray: &size,
										sampleBufferOut: &sampleBuffer) == noErr else {
			return nil
		}

		return sampleBuffer
	}

	private func logStatisticsIfDue() {
		let now = Self.now
		guard now &- windowStart >= 5_000_000_000 else { return }

		let seconds = Double(now &- windowStart) / 1e9
		decodedLock.lock()
		let decoded = decodedFrames
		let errors = decodeErrors
		let lastError = lastDecodeError
		decodedFrames = 0
		decodeErrors = 0
		decodedLock.unlock()

		let s = stats
		logger.logInfo("Apple High Performance video: \(s.packets) packets, \(s.frames) frames, "
					   + "\(String(format: "%.1f", Double(decoded) / seconds)) decoded per s, \(s.keyframes) keyframes, "
					   + "\(s.dropped) dropped, \(s.lost) lost, \(s.recovered) holes filled, \(s.nacks) NACKs, "
					   + "\(s.frameLossReports) loss reports, \(s.repairsWithoutKeyframe) repaired without FIR, "
					   + "\(s.keyframeRequests) FIRs, \(s.ltrAcks) LTR acks, "
					   + "\(s.rctl) RCTL, bandwidth \(bandwidth.wireValue) kbps, cap \(Int(rateCap.capacity / 1000)) kbps, delay rise \(String(format: "%.1f", owrd.value * 1000)) ms, "
					   + "\(s.authenticationFailures) SRTP failures, "
					   + "\(errors) decode errors\(errors > 0 ? " (last \(lastError))" : "") in \(String(format: "%.1f", seconds)) s")

		windowStart = now
		stats = Statistics()
	}

	deinit {
		if let session {
			VTDecompressionSessionInvalidate(session)
		}
	}
}

// MARK: - Estimators

/// Loss-driven capacity limit after rootshell-vnc's AppleMediaRateController: back off on
/// congestion (at most every 250 ms), grow 15% a second after 2 s without one. Bits per second.
struct RateCap {
	/// The encoder's range: 20 to 60 Mbps in the full profile (it never goes below 20, whatever
	/// the cap says), 333 kbps to 6 Mbps in the low-bandwidth one (per rootshell-vnc).
	let minimum: Double
	let maximum: Double

	private(set) var capacity: Double

	init(lowBandwidth: Bool = false) {
		minimum = lowBandwidth ? 333_000 : 6_000_000
		maximum = lowBandwidth ? 6_000_000 : 60_000_000
		capacity = lowBandwidth ? 6_000_000 : 20_000_000
	}
	private var lastBackoff: Double = -.infinity
	private var lastRamp: Double = 0
	private var windowStart: Double?
	private var windowBytes = 0
	private var windowReceived = 0
	private var windowLost = 0
	private var throughput: Double = 0

	mutating func addReceived(bytes: Int, received: Int, now: Double) {
		if windowStart == nil { windowStart = now; lastRamp = now }
		windowBytes += bytes
		windowReceived += received
	}

	/// Only congestion backs off: a burst of more than 10 packets, or 2% of the window lost. Wi-Fi
	/// drops the odd packet at any rate, and backing off for those only blurred the picture (the
	/// low-bandwidth stream sank to 1.7 Mbps over single lost packets).
	mutating func addLoss(_ count: Int, now: Double) {
		windowLost += count

		let fraction = Double(windowLost) / Double(max(1, windowLost + windowReceived))

		guard count > 10 || (windowLost + windowReceived >= 100 && fraction >= 0.02),
			  now - lastBackoff >= 0.25 else { return }

		capacity = max(minimum, capacity * max(0.5, 0.75 - min(0.25, fraction)))
		lastBackoff = now
	}

	/// 15% a second back up after 2 s without a back-off, whether or not the stream uses the cap:
	/// a still screen sends little, and waiting for it to fill the cap kept motion soft after it.
	mutating func update(now: Double) {
		guard let start = windowStart, now - start >= 0.5 else { return }

		throughput = Double(windowBytes) * 8 / (now - start)
		windowStart = now
		windowBytes = 0
		windowReceived = 0
		windowLost = 0

		guard now - lastBackoff >= 2, now - lastRamp >= 1 else { return }

		capacity = min(maximum, capacity * 1.15)
		lastRamp = now
	}
}

/// One-way delay rise (rootshell-vnc's OWRD): the lag of each new frame's first packet against
/// its RTP timestamp, a fast average minus a slow one. Zero while the path is not queueing.
struct OneWayDelay {
	private var firstArrival: Double?
	private var firstTimestamp: UInt32 = 0
	private var short: Double?
	private var long: Double?
	private(set) var value: Double = 0

	mutating func add(arrivalSeconds: Double, timestamp: UInt32, clockRate: Double) {
		guard let firstArrival else {
			self.firstArrival = arrivalSeconds
			firstTimestamp = timestamp
			return
		}

		let lag = (arrivalSeconds - firstArrival) - Double(Int32(bitPattern: timestamp &- firstTimestamp)) / clockRate
		let newShort = short.map { $0 + 0.1 * (lag - $0) } ?? lag
		var newLong = long.map { $0 + 0.0001 * (lag - $0) } ?? lag

		if newShort - newLong < 0 { newLong = newShort }

		short = newShort
		long = newLong
		value = newShort - newLong
	}
}

/// Packet-train bandwidth estimate (rootshell-vnc's port of native "statistics collector mode 8"):
/// one frame's packets after the first, over their arrival spread, at most one train per 2 s.
struct BandwidthEstimator {
	private var estimate: Double = 0
	private var stable = false
	private var lastProbeEnd: Double = -.infinity
	private var train: (timestamp: UInt32, first: Double, last: Double, bytes: Int)?
	private var divergent: [Double] = []
	private var divergentUp = false
	private var divergentSince: Double = 0

	/// `((kbps) & 0x7ffff8) + stable`, as a u16; 0 until the first train.
	var wireValue: UInt16 {
		guard estimate > 0 else { return 0 }
		let kbps = (Int(estimate / 1000) & 0x7f_fff8) + (stable ? 1 : 0)
		return UInt16(min(kbps, 65_535))
	}

	mutating func add(arrivalSeconds: Double, timestamp: UInt32, size: Int, marker: Bool, startsProbe: Bool) {
		if let current = train {
			if current.timestamp == timestamp {
				train = (current.timestamp, current.first, arrivalSeconds, current.bytes + size)
				if marker { complete() }
				return
			}
			complete()
		}

		guard arrivalSeconds - lastProbeEnd >= 2, startsProbe else { return }

		// The first packet only sets the start time.
		train = (timestamp, arrivalSeconds, arrivalSeconds, 0)
		if marker { train = nil }
	}

	private mutating func complete() {
		guard let current = train else { return }
		train = nil

		let duration = current.last - current.first
		guard current.bytes > 250, duration > 0 else { return }

		lastProbeEnd = current.last
		update(sample: min(Double(current.bytes) * 8 / duration, 60_000_000), now: current.last)
	}

	private mutating func update(sample: Double, now: Double) {
		guard estimate > 0 else {
			estimate = max(sample, 100_000)
			return
		}

		let below = sample <= estimate * 0.5 || sample < estimate - 200_000
		let above = sample >= estimate * 1.5 || sample > estimate + 200_000

		guard below || above else {
			estimate = 0.9 * estimate + 0.1 * sample
			stable = true
			divergent.removeAll()
			return
		}

		if divergent.isEmpty || divergentUp != above {
			divergent = [sample]
			divergentUp = above
			divergentSince = now
		} else {
			divergent.append(sample)
		}

		if (divergent.count >= 4 && now - divergentSince >= 4) || divergent.count >= 10 {
			estimate = divergent.reduce(0, +) / Double(divergent.count)
			stable = false
			divergent.removeAll()
		}
	}
}
#endif
