#if canImport(VideoToolbox) && canImport(CommonCrypto)
import CoreMedia
import CoreVideo
import Foundation
import VideoToolbox

/// High Performance video, one picture per frame: SRTP packets in, decoded pixel buffers out.
/// RTP carries HEVC per RFC 7798 without DONL in this mode (single NAL units, aggregation packets
/// with VPS/SPS/PPS, fragmentation units), and the marker bit ends an access unit. Ported in spirit
/// from rootshell-vnc (MIT): RTPDemuxer, SequentialHEVCAccessUnitAssembler, HEVCDecoder and its
/// FIR recovery at ab8403d. Fed from one UDP queue; `invalidate()` may come from anywhere.
///
/// After a lost packet the frames that follow reference a picture the decoder does not have, and
/// the Mac does not send a keyframe on its own (seen 2026-12-13: errors until the end). So the
/// receiver stops decoding, asks for a keyframe (RTCP FIR over SRTCP) once a second, and starts
/// again from the keyframe.
final class AppleMediaVideoReceiver: @unchecked Sendable {
	static let payloadType: UInt8 = 100

	/// Packets held back to put a late one in its place; past this a missing packet counts as lost.
	private static let reorderDepth = 32

	private let logger: VNCLogger
	private let frameHandler: (CVPixelBuffer) -> Void
	private let keys: [Data]
	private let localSSRC: UInt32

	/// Decryption candidates: the server-to-viewer video key first, the other one in case the slots
	/// are the other way round. The first that authenticates is kept, and the other key protects
	/// the feedback.
	private var contexts: [(index: Int, context: AppleSRTPContext)]
	private var activeContext: AppleSRTPContext?
	private var feedbackSender: AppleSRTCPSender?
	private weak var channel: AppleMediaUDPChannel?

	// Reordering, by RTP sequence number.
	private var expectedSequence: UInt16?
	private var heldPackets: [UInt16: [UInt8]] = [:]

	// Access units.
	private var remoteSSRC: UInt32 = 0
	private var fragment: Data?
	private var accessUnit: [Data] = []
	private var accessUnitBroken = false
	private var parameterSets: (vps: Data?, sps: Data?, pps: Data?)
	private var parameterSetsChanged = false

	// Decoding.
	private var session: VTDecompressionSession?
	private var formatDescription: CMVideoFormatDescription?
	private var needsKeyframe = true
	private var lastKeyframeRequest: UInt64 = 0
	private var keyframeRequestSequence: UInt8 = 0

	private let invalidatedLock = NSLock()
	private var invalidated = false

	// Shared with the decoder's callback.
	private let decodedLock = NSLock()
	private var decodedFrames = 0
	private var decodeErrors = 0
	private var decoderFailed = false
	private var lastDecodeError: OSStatus = noErr

	// Statistics, logged every 5 s.
	private var windowStart = DispatchTime.now().uptimeNanoseconds
	private var packets = 0
	private var authenticationFailures = 0
	private var lostPackets = 0
	private var reordered = 0
	private var accessUnits = 0
	private var droppedAccessUnits = 0
	private var keyframes = 0
	private var keyframeRequests = 0

	/// `keys`: the four keys of the media configuration (audio send, audio receive, video send,
	/// video receive). `localSSRC`: the viewer's video SSRC from its offer.
	init(keys: [Data], localSSRC: UInt32, logger: VNCLogger, frameHandler: @escaping (CVPixelBuffer) -> Void) {
		self.logger = logger
		self.frameHandler = frameHandler
		self.keys = keys
		self.localSSRC = localSSRC
		self.contexts = [3, 2].compactMap { index in
			guard keys.indices.contains(index), let context = try? AppleSRTPContext(mediaKey: keys[index]) else { return nil }
			return (index, context)
		}
	}

	func invalidate() {
		invalidatedLock.lock()
		invalidated = true
		invalidatedLock.unlock()
	}

	private var isInvalidated: Bool {
		invalidatedLock.lock()
		defer { invalidatedLock.unlock() }
		return invalidated
	}

	// MARK: - Packets

	func receive(_ datagram: Data, from channel: AppleMediaUDPChannel) {
		guard !isInvalidated, datagram.count >= 12 else { return }

		let type = datagram[datagram.startIndex + 1]

		// RTCP sender reports are not used yet; only video RTP here.
		guard !(192...223).contains(type), type & 0x7f == Self.payloadType else { return }

		self.channel = channel
		packets += 1
		logStatisticsIfDue()

		guard let packet = decrypt(datagram) else { return }

		reorder([UInt8](packet))
	}

	private func decrypt(_ datagram: Data) -> Data? {
		if let activeContext {
			if let packet = try? activeContext.unprotect(datagram) { return packet }
			authenticationFailures += 1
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

		authenticationFailures += 1
		return nil
	}

	/// Puts packets in sequence order. A packet that is still missing once `reorderDepth` newer ones
	/// wait counts as lost.
	private func reorder(_ packet: [UInt8]) {
		let sequence = UInt16(packet[2]) << 8 | UInt16(packet[3])

		guard let expected = expectedSequence else {
			expectedSequence = sequence &+ 1
			parse(packet)
			return
		}

		let distance = sequence &- expected

		if distance >= 0x8000 {
			return // older than what was already handled: a duplicate or too late
		}

		if distance != 0 {
			if heldPackets[sequence] == nil { reordered += 1 }
			heldPackets[sequence] = packet

			guard heldPackets.count > Self.reorderDepth else { return }

			// Give up on the missing ones: continue from the oldest held packet.
			let next = heldPackets.keys.min { ($0 &- expected) < ($1 &- expected) }!
			lostPackets += Int(next &- expected)
			reordered -= 1
			expectedSequence = next
			fragment = nil
			accessUnitBroken = true
			drainHeld()
			return
		}

		expectedSequence = sequence &+ 1
		parse(packet)
		drainHeld()
	}

	private func drainHeld() {
		while let expected = expectedSequence, let packet = heldPackets.removeValue(forKey: expected) {
			expectedSequence = expected &+ 1
			parse(packet)
		}
	}

	private func parse(_ bytes: [UInt8]) {
		guard let headerLength = try? AppleSRTPContext.payloadOffset(bytes, total: bytes.count) else { return }

		var end = bytes.count
		if bytes[0] & 0x20 != 0, let padding = bytes.last { end = max(headerLength, end - Int(padding)) }

		let marker = bytes[1] & 0x80 != 0
		remoteSSRC = bytes[8..<12].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }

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
		}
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
		accessUnits += 1

		if parameterSetsChanged {
			parameterSetsChanged = false
			makeSession()
		}

		decodedLock.lock()
		let failed = decoderFailed
		decoderFailed = false
		decodedLock.unlock()

		if failed || accessUnitBroken {
			needsKeyframe = true
		}

		let isKeyframe = !accessUnitBroken
			&& accessUnit.contains { (16...21).contains(($0[$0.startIndex] >> 1) & 0x3f) }

		if isKeyframe {
			keyframes += 1
			if needsKeyframe { needsKeyframe = false }
		}

		guard !needsKeyframe, let session, let formatDescription else {
			droppedAccessUnits += 1
			requestKeyframeIfDue()
			return
		}

		var sample = Data(capacity: accessUnit.reduce(0) { $0 + $1.count + 4 })
		for nal in accessUnit {
			var length = UInt32(nal.count).bigEndian
			withUnsafeBytes(of: &length) { sample.append(contentsOf: $0) }
			sample.append(nal)
		}

		guard let sampleBuffer = Self.makeSampleBuffer(sample, formatDescription: formatDescription) else {
			droppedAccessUnits += 1
			return
		}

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
		decoderFailed = true
		lastDecodeError = status
		decodedLock.unlock()
	}

	/// RTCP FIR (RFC 5104): `84 ce 0004 | sender SSRC | 0 | media SSRC | seq 000000`, at most once a
	/// second while waiting.
	private func requestKeyframeIfDue() {
		let now = DispatchTime.now().uptimeNanoseconds
		guard now &- lastKeyframeRequest >= 1_000_000_000, remoteSSRC != 0,
			  let feedbackSender, let channel else { return }

		lastKeyframeRequest = now
		keyframeRequestSequence &+= 1

		var packet = Data([0x84, 0xce, 0x00, 0x04])
		packet.append(localSSRC, bigEndian: true)
		packet.append(UInt32(0), bigEndian: true)
		packet.append(remoteSSRC, bigEndian: true)
		packet.append(contentsOf: [keyframeRequestSequence, 0, 0, 0])

		guard let protected = try? feedbackSender.protect(packet, senderSSRC: localSSRC) else { return }

		channel.send(protected)
		keyframeRequests += 1
		logger.logDebug("Apple High Performance video: asked for a keyframe (FIR \(keyframeRequestSequence))")
	}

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
		let now = DispatchTime.now().uptimeNanoseconds
		guard now &- windowStart >= 5_000_000_000 else { return }

		let seconds = Double(now &- windowStart) / 1e9
		decodedLock.lock()
		let decoded = decodedFrames
		let errors = decodeErrors
		let lastError = lastDecodeError
		decodedFrames = 0
		decodeErrors = 0
		decodedLock.unlock()

		logger.logInfo("Apple High Performance video: \(packets) packets, \(accessUnits) frames, "
					   + "\(String(format: "%.1f", Double(decoded) / seconds)) decoded per s, \(keyframes) keyframes, "
					   + "\(droppedAccessUnits) dropped, \(lostPackets) lost, \(reordered) reordered, "
					   + "\(keyframeRequests) keyframe requests, \(authenticationFailures) SRTP failures, "
					   + "\(errors) decode errors\(errors > 0 ? " (last \(lastError))" : "") in \(String(format: "%.1f", seconds)) s")

		windowStart = now
		packets = 0
		accessUnits = 0
		droppedAccessUnits = 0
		lostPackets = 0
		reordered = 0
		keyframes = 0
		keyframeRequests = 0
		authenticationFailures = 0
	}

	deinit {
		if let session {
			VTDecompressionSessionInvalidate(session)
		}
	}
}
#endif
