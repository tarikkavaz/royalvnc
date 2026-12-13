#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

#if canImport(CoreVideo)
import CoreVideo
#endif

#if canImport(VideoToolbox)
import CoreGraphics
import VideoToolbox
#endif

// Apple's High Performance Screen Sharing: HEVC video and system audio over SRTP/UDP, negotiated
// inside the encrypted RFB session. Ported from rootshell-vnc (MIT), mainly
// Sources/RFBTransport/Session/TransportSession.swift at ab8403d:
// https://github.com/kitknox/rootshell-vnc. Nothing here is documented by Apple.
//
// Sequence, keyed Apple sign-in (Diffie-Hellman, type 30) only:
// 1. SetEncodings in clear with 1010 (appleH264, selects HEVC over UDP) first, plus -267, 1103, -302.
// 2. Viewer info (0x21), SetEncryption level 1 and SetMode 1, then an update request.
// 3. The Mac's 1103 rectangle carries the record-layer key; SetEncryption command 2 accepts it.
// 4. Inside records: SetEncodings again (the post-accept list) and viewer info again.
// 5. The Mac's 1010 rectangle, message 1, offers UDP ports. The viewer binds the same local ports,
//    sends keepalives and the media configuration (0x1c: audio and screen offers, SRTP keys).
// 6. 1010 message 2 answers it; media flows to the TCP peer's address.
//
// Phase 1 stops there: the datagrams are counted and logged, not decrypted or decoded.

// MARK: - Public API
public extension VNCConnection {
	/// High Performance is being negotiated for this session (Apple dialect with the record layer).
	var isAppleHighPerformanceActive: Bool { state.appleHighPerformance }

#if canImport(VideoToolbox) && canImport(CommonCrypto)
	/// The picture as last shown: the newest decoded video frame in High Performance mode (its
	/// pixels never reach the framebuffer), else the framebuffer. For thumbnails and still frames.
	var pictureImage: CGImage? {
		guard state.appleHighPerformance, let pixelBuffer = state.appleLatestVideoFrame.current else {
			return framebuffer?.cgImage
		}

		var image: CGImage?
		VTCreateCGImageFromCVPixelBuffer(pixelBuffer, options: nil, imageOut: &image)
		return image ?? framebuffer?.cgImage
	}
#endif
}

/// A value shared between the receive loop and the media queues.
final class LockedValue<Value>: @unchecked Sendable {
	private let lock = NSLock()
	private var value: Value

	init(_ value: Value) {
		self.value = value
	}

	var current: Value {
		lock.lock()
		defer { lock.unlock() }
		return value
	}

	/// Sets a new value and returns the old one.
	@discardableResult
	func swap(_ newValue: Value) -> Value {
		lock.lock()
		defer { lock.unlock() }
		let old = value
		value = newValue
		return old
	}
}

// MARK: - Constants
enum AppleMediaEncoding {
	/// Apple's "H.264" encoding, which selects HEVC over UDP and carries AVC media messages.
	static let avcMedia: Int32 = 1010
	/// CursorImageAlpha: 8 bytes with a u32 length at 4, then that many bytes.
	static let cursorImageAlpha: Int32 = 1104
	/// Status the Mac sends once it has the viewer's media setup; it answers with the configuration.
	static let mediaReady: Int32 = 1110
	static let mediaStatus: Int32 = 1109
	/// Apple encryption info (8 bytes) and media stream answer (empty), as rootshell-vnc lists them.
	static let encryptionInfo: Int32 = -267
	static let mediaStreamAnswer: Int32 = -302

	/// Server messages a High Performance viewer accepts (Apple's list, per rootshell-vnc).
	static let acceptedServerMessages: [UInt8] = [0, 2, 3, 0x14, 0x15, 0x1e, 0x1f, 0x20, 0x22, 0x23, 0x49]

	/// Auto update interval: a frame rate cap, 16 ms is about 60 fps.
	static let autoUpdateIntervalMilliseconds: Int32 = 16
}

extension VNCProtocol {
	/// A media rectangle with a u16 length: the payload goes to the handler.
	struct AppleMediaRectEncoding: VNCReceivablePseudoEncoding {
		let encodingType: VNCEncodingType
		let handler: (Int32, Data) -> Void

		func receive(_ rectangle: VNCProtocol.Rectangle,
					 framebuffer: VNCFramebuffer,
					 connection: NetworkConnectionReading,
					 logger: VNCLogger) async throws {
			let length = Int(try await connection.readUInt16())
			let payload = length > 0 ? try await connection.readBuffered(length: length) : Data()
			handler(Int32(truncatingIfNeeded: encodingType.rawValue), payload)
		}
	}
}

// MARK: - Encodings
extension VNCConnection {
	/// The first SetEncodings, in clear (rootshell's High Performance list, limited to what we frame).
	func appleHighPerformanceEncodingTypes() -> [VNCEncodingType] {
		let adaptiveDCT = isAppleAdaptiveDCTEnabled ? [ VNCProtocol.AppleAdaptiveDCTEncoding.type ] : []

		return [ VNCEncodingType(AppleMediaEncoding.avcMedia) ] + adaptiveDCT + [
			VNCFrameEncodingType.zlib.rawValue,
			VNCFrameEncodingType.raw.rawValue,
			AppleMessageType.displayInfo2Encoding,
			VNCEncodingType(Int32(1100)),
			VNCEncodingType(Int32(1101)),
			VNCEncodingType(Int32(1107)),
			VNCEncodingType(AppleMediaEncoding.mediaStatus),
			VNCEncodingType(AppleMediaEncoding.mediaReady),
			VNCPseudoEncodingType.desktopSize.rawValue,
			VNCPseudoEncodingType.lastRect.rawValue,
			VNCEncodingType(AppleMediaEncoding.encryptionInfo),
			VNCEncodingType(Int32(-300)),
			VNCEncodingType(AppleMessageType.rekeyEncoding),
			VNCEncodingType(AppleMediaEncoding.mediaStreamAnswer)
		]
	}

	/// SetEncodings inside the record layer, once the Mac's key is accepted. No cursor encodings:
	/// the Mac draws the pointer into the video.
	func appleHighPerformancePostAcceptEncodingTypes() -> [VNCEncodingType] {
		let adaptiveDCT = isAppleAdaptiveDCTEnabled ? [ VNCProtocol.AppleAdaptiveDCTEncoding.type ] : []

		return [ VNCEncodingType(AppleMediaEncoding.avcMedia) ] + adaptiveDCT + [
			VNCFrameEncodingType.zlib.rawValue,
			VNCFrameEncodingType.raw.rawValue,
			VNCFrameEncodingType.copyRect.rawValue,
			VNCPseudoEncodingType.desktopSize.rawValue,
			VNCEncodingType(Int32(1101)),
			AppleMessageType.displayInfo2Encoding,
			VNCEncodingType(Int32(1107)),
			VNCEncodingType(AppleMediaEncoding.mediaStatus),
			VNCEncodingType(AppleMediaEncoding.mediaReady)
		]
	}
}

// MARK: - Negotiation
extension VNCConnection {
	/// Step 2: viewer info, SetEncryption level 1 and SetMode 1 (the media stream request).
	func sendAppleMediaStreamRequest() async throws {
		var request = Self.appleViewerInfo(acceptedServerMessages: AppleMediaEncoding.acceptedServerMessages)
		request.append(Data([AppleMessageType.setEncryption, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1]))
		request.append(Data([AppleMessageType.setMode, 0, 0, 1]))
		try await connection.write(data: request)
		logger.logDebug("Apple High Performance: sent viewer info, SetEncryption and SetMode")
	}

	/// Step 4, right after the record layer is on.
	func sendAppleMediaPostAccept() async throws {
		let encodings = appleHighPerformancePostAcceptEncodingTypes()
		try await VNCProtocol.SetEncodings(encodingTypes: encodings).send(connection: connection)
		try await connection.write(data: Self.appleViewerInfo(acceptedServerMessages: AppleMediaEncoding.acceptedServerMessages))

		if settings.isClipboardRedirectionEnabled {
			try await connection.write(data: Data([AppleMessageType.autoPasteboard, 0, 0, 1, 0, 0, 0, 0]))
		}

		logger.logDebug("Apple High Performance: sent post-accept encodings \(encodings.map { $0.rawValue }) and viewer info")
	}

	/// Media rectangles of the update just read, in order.
	func handlePendingAppleMediaRects() async throws {
		guard !state.applePendingMediaRects.isEmpty else { return }

		let rects = state.applePendingMediaRects
		state.applePendingMediaRects.removeAll()

		guard state.appleHighPerformance else { return }

		for rect in rects {
			switch rect.encoding {
				case AppleMediaEncoding.avcMedia:
					try await handleAppleAVCMediaMessage(rect.payload)
				case AppleMediaEncoding.mediaStatus:
					logger.logDebug("Apple High Performance: status 1109, \(rect.payload.count) bytes")
					try await sendAppleMediaAutoUpdateIfNeeded()
				case AppleMediaEncoding.mediaReady:
					logger.logDebug("Apple High Performance: status 1110, \(rect.payload.count) bytes")
					try await sendAppleMediaAutoUpdateIfNeeded()
					try await sendAppleMediaConfigurationIfNeeded()
				default:
					break
			}
		}
	}

	/// Encoding 1010: u16 version, u16 message type, then per stream a port and flags.
	private func handleAppleAVCMediaMessage(_ body: Data) async throws {
		guard body.count >= 4 else {
			logger.logDebug("Apple High Performance: short AVC media message (\(body.count) bytes)")
			return
		}

		let type = UInt16(body[body.startIndex + 2]) << 8 | UInt16(body[body.startIndex + 3])
		logger.logInfo("Apple High Performance: AVC media message \(type), \(body.count) bytes: \(Self.hex(body.prefix(64)))")

		switch type {
			case 1:
				let ports = Self.appleMediaServerPorts(from: body)
				logger.logInfo("Apple High Performance: Mac offers UDP ports \(ports)")
				openAppleMediaChannels(ports: ports)
				try await sendAppleMediaConfigurationIfNeeded()
			case 2:
				state.appleMediaAwaitingAnswer = false
				// Apple's viewer sends its viewer info again once the configuration is answered.
				try await connection.write(data: Self.appleViewerInfo(acceptedServerMessages: AppleMediaEncoding.acceptedServerMessages))
				logger.logInfo("Apple High Performance: media configuration accepted (message 2)")
			default:
				break
		}
	}

	/// Message 1 variants put u16 ports at two strides; every value of 1024 or more is taken
	/// (rootshell-vnc's reading).
	static func appleMediaServerPorts(from body: Data) -> [UInt16] {
		var ports = [UInt16]()

		for offset in [0x08, 0x0a, 0x0e, 0x10, 0x14, 0x16] where offset + 1 < body.count {
			let index = body.startIndex + offset
			let port = UInt16(body[index]) << 8 | UInt16(body[index + 1])

			if port >= 1024, !ports.contains(port) {
				ports.append(port)
			}
		}

		return ports
	}

	private func sendAppleMediaAutoUpdateIfNeeded() async throws {
		guard !state.appleAutoUpdateActive else { return }
		try await sendAppleAutoUpdate()
		startAppleAutoUpdateRefresh()
	}

	/// Step 5: the 0x1c media configuration. Once per message 1 (or 1110), until message 2.
	private func sendAppleMediaConfigurationIfNeeded() async throws {
		guard !state.appleMediaAwaitingAnswer else { return }

#if canImport(Compression) && canImport(Darwin)
		let (message, keys, ssrcs) = try Self.appleMediaConfiguration(width: Int(state.framebufferWidth),
																	  height: Int(state.framebufferHeight),
																	  lowBandwidth: isAppleLowBandwidthEnabled)
		state.appleMediaKeys = keys
		state.appleMediaAwaitingAnswer = true
#if canImport(VideoToolbox) && canImport(CommonCrypto)
		startAppleVideoReceiver(keys: keys, localSSRC: ssrcs.video, lowBandwidth: isAppleLowBandwidthEnabled)
#endif
#if canImport(AVFoundation) && canImport(CommonCrypto)
		startAppleAudioReceiver(keys: keys, localSSRC: ssrcs.audio)
#endif
		try await connection.write(data: message)
		logger.logInfo("Apple High Performance: sent media configuration (\(message.count) bytes)")
#else
		logger.logWarning("Apple High Performance needs Apple's Compression framework")
#endif
	}

#if canImport(Compression) && canImport(Darwin)
	/// `1c 00 u16 length-4 | u16 3 | u32 receiver flags | u16 audio offer | u16 video offer |
	/// u16 second video offer | 4 zero | 16 UUID | 46 audio send key | 46 audio receive key | audio
	/// offer | 46 video send key | 46 video receive key | video offer`. The audio slot is mandatory:
	/// without it the Mac rejects the whole configuration, video included.
	/// Also returns the viewer's own audio and video SSRCs, the senders of its feedback.
	/// `lowBandwidth` offers screen mode 5 instead of 7; the Mac then always sends one picture.
	static func appleMediaConfiguration(width: Int, height: Int,
										lowBandwidth: Bool = false) throws -> (Data, [Data], (audio: UInt32, video: UInt32)) {
		let ntp = AppleMediaNegotiationProfile.ntpTimestamp()
		let tiles = lowBandwidth ? 1 : AppleMediaNegotiationProfile.tilesPerFrame(width: width, height: height)
		let profile = AppleMediaNegotiationProfile(supportsHDR: false, tilesPerFrame: tiles)
		let screenMode = lowBandwidth ? AppleMediaNegotiationProfile.constrainedScreenMode : AppleMediaNegotiationProfile.fullScreenMode
		let videoSSRC = try randomSSRC()
		let audioSSRC = try randomSSRC()
		let audioOffer = try profile.makeOffer(kind: .audio, mode: AppleMediaNegotiationProfile.audioMode,
											   ssrc: audioSSRC, ntpTimestamp: ntp)
		let videoOffer = try profile.makeOffer(kind: .screen, mode: screenMode,
											   ssrc: videoSSRC, ntpTimestamp: ntp)
		let keys = try (0..<4).map { _ in try AppleMediaNegotiationProfile.randomBytes(46) }

		let total = 0xdc + audioOffer.count + videoOffer.count

		guard total <= Int(UInt16.max) else { throw VNCError.protocol(.invalidData) }

		var message = Data([0x1c, 0])
		message.append(UInt16(total - 4), bigEndian: true)
		message.append(UInt16(3), bigEndian: true)
		message.append(appleMediaReceiverFlags(displayCount: 1, supports60FPS: true, serverDrawsCursor: true), bigEndian: true)
		message.append(UInt16(audioOffer.count), bigEndian: true)
		message.append(UInt16(videoOffer.count), bigEndian: true)
		message.append(UInt16(0), bigEndian: true)
		message.append(Data(count: 4))
		message.append(withUnsafeBytes(of: UUID().uuid) { Data($0) })
		message.append(keys[0])
		message.append(keys[1])
		message.append(audioOffer)
		message.append(keys[2])
		message.append(keys[3])
		message.append(videoOffer)

		assert(message.count == total)
		return (message, keys, (audioSSRC, videoSSRC))
	}

	private static func randomSSRC() throws -> UInt32 {
		let value = try AppleMediaNegotiationProfile.randomBytes(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
		return value == 0 ? 1 : value
	}
#endif

	static func hex(_ data: Data) -> String {
		data.map { String(format: "%02x", $0) }.joined()
	}
}

// MARK: - UDP
extension VNCConnection {
	/// Local port = remote port, to the address the TCP session is connected to.
	func openAppleMediaChannels(ports: [UInt16]) {
#if canImport(Darwin)
		let remote = connection.remoteAddress ?? settings.hostname

		for port in ports where !state.appleMediaChannels.contains(where: { $0.port == port }) {
			do {
				let channel = try AppleMediaUDPChannel(remoteAddress: remote, port: port, logger: logger)
				// Video comes on one port, audio on another; each receiver takes only its own RTP.
#if canImport(VideoToolbox) && canImport(CommonCrypto)
				let videoReceiver = state.appleVideoReceiver
#endif
#if canImport(AVFoundation) && canImport(CommonCrypto)
				let audioReceiver = state.appleAudioReceiver
#endif
				channel.datagramHandler = { datagram, channel in
#if canImport(VideoToolbox) && canImport(CommonCrypto)
					videoReceiver.current?.receive(datagram, from: channel)
#endif
#if canImport(AVFoundation) && canImport(CommonCrypto)
					audioReceiver.current?.receive(datagram, from: channel)
#endif
				}
				channel.start()
				state.appleMediaChannels.append(channel)
				logger.logInfo("Apple High Performance: UDP port \(port) open to \(remote)")
			} catch {
				logger.logError("Apple High Performance: could not open UDP port \(port) to \(remote): \(error)")
			}
		}
#endif
	}

	func closeAppleMediaChannels() {
#if canImport(Darwin)
		state.appleMediaChannels.forEach { $0.close() }
		state.appleMediaChannels.removeAll()
#endif
#if canImport(VideoToolbox) && canImport(CommonCrypto)
		state.appleVideoReceiver.swap(nil)?.invalidate()
#endif
#if canImport(AVFoundation) && canImport(CommonCrypto)
		state.appleAudioReceiver.swap(nil)?.invalidate()
#endif
	}
}

// MARK: - Virtual display
// Apple's viewer always asks for a virtual display in High Performance mode (client message 29,
// per rootshell-vnc's AppleDisplayConfiguration). screensharingd mutes the Mac's own speakers only
// for such a session (`InitializeUDPVideoStream` calls its AudioMuteController when the session's
// virtual display count is above 0), and the Mac's real screen goes dark while it lasts.
public extension VNCConnection {
	/// Asks the Mac for a virtual display of this size once High Performance video runs. Pixels
	/// over points sets the scale (twice the points is HiDPI). Set before connecting.
	func setAppleVirtualDisplay(pixelWidth: Int, pixelHeight: Int, pointWidth: Int, pointHeight: Int) {
		state.appleVirtualDisplayRequest = (pixelWidth, pixelHeight, pointWidth, pointHeight)
	}
}

extension VNCConnection {
	static let appleDisplayConfigurationMessage: UInt8 = 29

	/// `1d 00 u16 length-4 | u16 version 1 | 0 | display count | u32 0`, then per display: u16 record
	/// size, 120-byte name, u32 flags (1: follows later requests), u32 attributes, f32 width and
	/// height in mm, u32 maximum pixel width and height, u16 origin x and y, u32 id, u16 mode count,
	/// then per mode: u32 pixel width and height, u32 point width and height, f64 refresh, u32 flags.
	static func appleDisplayConfiguration(pixelWidth: Int, pixelHeight: Int, pointWidth: Int, pointHeight: Int) -> Data {
		let recordSize = 156 + 28
		var message = Data([appleDisplayConfigurationMessage, 0])
		message.append(UInt16(12 + recordSize - 4), bigEndian: true)
		message.append(UInt16(1), bigEndian: true)
		message.append(contentsOf: [0, 1])
		message.append(UInt32(0), bigEndian: true)

		// 110 points per inch gives the display a plausible physical size.
		let millimetersPerPoint = Float(25.4 / 110)
		var name = Data("Subspace".utf8)
		name.append(Data(count: 120 - name.count))

		message.append(UInt16(recordSize), bigEndian: true)
		message.append(name)
		message.append(UInt32(1), bigEndian: true)
		message.append(UInt32(0), bigEndian: true)
		message.append((Float(pointWidth) * millimetersPerPoint).bitPattern, bigEndian: true)
		message.append((Float(pointHeight) * millimetersPerPoint).bitPattern, bigEndian: true)
		message.append(UInt32(8_192), bigEndian: true)
		message.append(UInt32(8_192), bigEndian: true)
		message.append(UInt16(0), bigEndian: true)
		message.append(UInt16(0), bigEndian: true)
		message.append(UInt32(7), bigEndian: true)
		message.append(UInt16(1), bigEndian: true)

		message.append(UInt32(pixelWidth), bigEndian: true)
		message.append(UInt32(pixelHeight), bigEndian: true)
		message.append(UInt32(pointWidth), bigEndian: true)
		message.append(UInt32(pointHeight), bigEndian: true)
		let refresh = Double(60).bitPattern
		message.append(UInt32(refresh >> 32), bigEndian: true)
		message.append(UInt32(refresh & 0xffff_ffff), bigEndian: true)
		message.append(UInt32(0), bigEndian: true)

		return message
	}

	/// After the first video frame, as rootshell-vnc does (350 ms later, so the stream settles).
	func sendAppleVirtualDisplayIfRequested() {
		guard let request = state.appleVirtualDisplayRequest, !state.appleVirtualDisplaySent else { return }

		guard let bitmap = state.appleCommandBitmap,
			  VNCProtocol.AppleServerCapabilities.bitmap(bitmap, accepts: Self.appleDisplayConfigurationMessage) else {
			logger.logWarning("Apple High Performance: the Mac does not take display configurations; no virtual display")
			return
		}

		state.appleVirtualDisplaySent = true

		Task { [weak self] in
			try? await Task.sleep(nanoseconds: 350_000_000)
			guard let self, !self.state.disconnectRequested else { return }

			let message = Self.appleDisplayConfiguration(pixelWidth: request.pixelWidth, pixelHeight: request.pixelHeight,
														 pointWidth: request.pointWidth, pointHeight: request.pointHeight)
			do {
				try await self.connection.write(data: message)
				self.logger.logInfo("Apple High Performance: asked for a virtual display of \(request.pixelWidth)x\(request.pixelHeight) "
									+ "pixels, \(request.pointWidth)x\(request.pointHeight) points")
			} catch {
				self.logger.logError("Apple High Performance: could not ask for a virtual display: \(error)")
			}
		}
	}

	/// The Mac removes the virtual display when the connection closes, but one removed while its
	/// display sleeps can leave the real screen dark (it did on the M2 mini). SetEncodings wakes it;
	/// rootshell-vnc then waits 400 ms.
	func wakeAppleDisplayBeforeRelease() async {
		let encodings = VNCProtocol.SetEncodings(encodingTypes: appleHighPerformancePostAcceptEncodingTypes())

		do {
			try await encodings.send(connection: connection)
			try await Task.sleep(nanoseconds: 400_000_000)
			logger.logInfo("Apple High Performance: woke the Mac's display before releasing the virtual display")
		} catch {
			logger.logWarning("Apple High Performance: could not wake the Mac's display before disconnecting: \(error)")
		}
	}
}

// MARK: - Audio
#if canImport(AVFoundation) && canImport(CommonCrypto)
public extension VNCConnection {
	/// Mutes the Mac's sound in High Performance mode without stopping it.
	func setAppleAudioMuted(_ muted: Bool) {
		state.appleAudioMuted.swap(muted)
		state.appleAudioReceiver.current?.setMuted(muted)
	}
}

extension VNCConnection {
	/// A new media configuration brings new keys: the receiver starts over with them.
	func startAppleAudioReceiver(keys: [Data], localSSRC: UInt32) {
		let receiver = AppleMediaAudioReceiver(keys: keys, localSSRC: localSSRC, logger: logger)
		receiver.setMuted(state.appleAudioMuted.current)
		state.appleAudioReceiver.swap(receiver)?.invalidate()
	}
}
#endif

// MARK: - Video
#if canImport(VideoToolbox) && canImport(CommonCrypto)
extension VNCConnection {
	/// A new media configuration brings new keys: the receiver starts over with them.
	func startAppleVideoReceiver(keys: [Data], localSSRC: UInt32, lowBandwidth: Bool) {
		let receiver = AppleMediaVideoReceiver(keys: keys, localSSRC: localSSRC, lowBandwidth: lowBandwidth,
											   logger: logger) { [weak self] pixelBuffer in
			self?.deliverAppleVideoFrame(pixelBuffer)
		}

		state.appleVideoReceiver.swap(receiver)?.invalidate()
	}

	/// From the decoder's thread. The first frame counts as the session's first picture.
	private func deliverAppleVideoFrame(_ pixelBuffer: CVPixelBuffer) {
		state.appleVideoFrameHandler.current?(pixelBuffer)
		state.appleLatestVideoFrame.swap(pixelBuffer)
		recordPictureForStatistics(encodingType: AppleMediaEncoding.avcMedia)

		if !state.firstPictureReceived {
			state.firstPictureReceived = true
			logger.logInfo("Apple High Performance: first video frame "
						   + "\(CVPixelBufferGetWidth(pixelBuffer))x\(CVPixelBufferGetHeight(pixelBuffer))")
			firstPictureReceived?(self)
			sendAppleVirtualDisplayIfRequested()
		}
	}

	/// The framebuffer view shows decoded video through this (from the decoder's thread).
	func setAppleVideoFrameHandler(_ handler: ((CVPixelBuffer) -> Void)?) {
		state.appleVideoFrameHandler.swap(handler)
	}
}
#endif
