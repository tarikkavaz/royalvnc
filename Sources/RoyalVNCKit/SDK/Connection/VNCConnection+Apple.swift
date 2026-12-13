#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

// Apple's RFB 3.889 extensions to Screen Sharing: pasteboard sync and curtain mode.
// Reverse-engineered by others; nothing here is documented by Apple. Sources:
// - iShareScreen's notes on screensharingd: https://github.com/renegadelink/iShareScreen/blob/main/docs/apple_vnc_rfc.md
// - rootshell-vnc (MIT): https://github.com/kitknox/rootshell-vnc
// - Marionette (Apache-2.0): https://github.com/TuringSoftware/Marionette

// MARK: - Public API
public extension VNCConnection {
	/// The Apple server accepts curtain mode for this session. Needs Remote Management on the Mac
	/// (with plain Screen Sharing the server never offers it). Can change during a session.
	var isAppleCurtainAvailable: Bool { state.isAppleDialect && state.appleCurtainAvailable }

	/// The remote session is curtained: the Mac's own display shows a lock screen.
	var isAppleCurtained: Bool { state.isAppleDialect && !state.appleOnConsole }

	/// The Mac's displays and where each one sits in the combined desktop, in the server's order.
	/// Empty until the Mac has sent its layout. Changes arrive through `appleSessionStateDidChange`.
	var appleDisplays: [VNCAppleDisplay] { state.isAppleDialect ? state.appleDisplays : [] }

	/// The Mac accepts SetDisplay (0x0d), which shows one of its displays instead of all of them.
	var canSelectAppleDisplay: Bool {
		guard state.isAppleDialect, let bitmap = state.appleCommandBitmap else { return false }
		return VNCProtocol.AppleServerCapabilities.bitmap(bitmap, accepts: AppleMessageType.setDisplay)
	}

	/// Asks the Mac to show only the display with this ID (from `appleDisplays`), or all of them
	/// side by side with nil. The Mac answers with a new layout; the picture follows it.
	func selectAppleDisplay(id: UInt32?) {
		guard canSelectAppleDisplay else { return }

		// Byte 1 is the "global" flag: all displays, with the ID 0xFFFFFFFF (per rootshell-vnc).
		var data = Data([AppleMessageType.setDisplay, id == nil ? 1 : 0, 0, 0])
		data.append(id ?? UInt32.max, bigEndian: true)

		state.applePendingDisplayID = id ?? UInt32.max
		logger.logDebug("Apple SetDisplay \(id.map(String.init) ?? "all")")
		enqueueClientToServerMessage(VNCProtocol.AppleRawMessage(messageType: AppleMessageType.setDisplay,
																data: data))
	}

	/// Turns curtain mode on (with an optional note shown on the Mac's screen) or off. The result
	/// arrives later through `appleSessionStateDidChange`, after the Mac has switched sessions.
	func setAppleCurtain(enabled: Bool, message: String = "") {
		guard state.isAppleDialect else { return }

		// The server closes the connection past 512 bytes; cut on a character boundary.
		var note = Data()

		for character in message {
			let encoded = Data(String(character).utf8)
			guard note.count + encoded.count <= 512 else { break }
			note.append(encoded)
		}

		var data = Data([AppleMessageType.sessionVisibility, 0])
		data.append(UInt16(enabled ? 0 : 1), bigEndian: true)
		data.append(UInt16(enabled ? note.count : 0), bigEndian: true)

		if enabled {
			data.append(note)
		}

		enqueueClientToServerMessage(VNCProtocol.AppleRawMessage(messageType: AppleMessageType.sessionVisibility,
																data: data))
	}
}

// MARK: - Auto Updates
extension VNCConnection {
	/// Message 9: `09 00 0001 i32 interval_ms u16 x u16 y u16 width u16 height` (per rootshell-vnc).
	/// Interval 0 means as fast as changes come. Covers the whole current framebuffer.
	static func appleAutoUpdateMessage(width: UInt16, height: UInt16, intervalMilliseconds: Int32 = 0) -> Data {
		var data = Data([AppleMessageType.autoFrameUpdate, 0, 0, 1])
		data.append(intervalMilliseconds, bigEndian: true)
		data.append(Data(count: 4))
		data.append(width, bigEndian: true)
		data.append(height, bigEndian: true)
		return data
	}

	/// High Performance caps auto updates at about 60 fps, as Apple's viewer does (per rootshell-vnc).
	var appleAutoUpdateInterval: Int32 {
		state.appleHighPerformance ? AppleMediaEncoding.autoUpdateIntervalMilliseconds : 0
	}

	/// Turns auto updates on, or points them at a new framebuffer size. From the receive loop.
	func sendAppleAutoUpdate() async throws {
		guard let framebuffer, state.isAppleDialect, let bitmap = state.appleCommandBitmap,
			  VNCProtocol.AppleServerCapabilities.bitmap(bitmap, accepts: AppleMessageType.autoFrameUpdate) else { return }

		try await connection.write(data: Self.appleAutoUpdateMessage(width: framebuffer.size.width,
																	  height: framebuffer.size.height,
																	  intervalMilliseconds: appleAutoUpdateInterval))
		state.appleAutoUpdateActive = true
		logger.logDebug("Apple auto updates on for \(framebuffer.size.width)x\(framebuffer.size.height)")
	}

	/// The Mac lets auto updates lapse; rootshell-vnc renews them every 10 seconds.
	func startAppleAutoUpdateRefresh() {
		guard state.appleAutoUpdateActive, !state.appleAutoUpdateRefreshRunning else { return }
		state.appleAutoUpdateRefreshRunning = true

		Task { [weak self] in
			while true {
				try? await Task.sleep(nanoseconds: 10_000_000_000)

				guard let self, !self.state.disconnectRequested, let framebuffer = self.framebuffer else { return }

				let message = Self.appleAutoUpdateMessage(width: framebuffer.size.width, height: framebuffer.size.height,
														  intervalMilliseconds: self.appleAutoUpdateInterval)
				self.enqueueClientToServerMessage(VNCProtocol.AppleRawMessage(messageType: AppleMessageType.autoFrameUpdate,
																			  data: message))
			}
		}
	}

	/// A Mac sometimes drops the update request after connecting and never sends a picture, while
	/// input still works (seen on an M2 mini; another viewer connecting brought it back). We only
	/// ask again after an update, so the window would stay black. If no update has come 2 seconds
	/// after connecting, ask again for the whole screen and, on a Mac, turn on auto updates (the
	/// fix for the same stall after SetDisplay). Up to 3 tries.
	func startFirstPictureWatchdog() {
		Task { [weak self] in
			for attempt in 1...3 {
				try? await Task.sleep(nanoseconds: 2_000_000_000)

				guard let self, !self.state.disconnectRequested, !self.state.firstPictureReceived,
					  let framebuffer = self.framebuffer else { return }

				self.logger.logInfo("No picture \(attempt * 2) s after connecting, asking again")

				self.enqueueClientToServerMessage(VNCProtocol.FramebufferUpdateRequest(incremental: false,
																						xPosition: 0, yPosition: 0,
																						width: framebuffer.size.width,
																						height: framebuffer.size.height))

				if self.state.isAppleDialect, let bitmap = self.state.appleCommandBitmap,
				   VNCProtocol.AppleServerCapabilities.bitmap(bitmap, accepts: AppleMessageType.autoFrameUpdate) {
					let message = Self.appleAutoUpdateMessage(width: framebuffer.size.width, height: framebuffer.size.height,
															  intervalMilliseconds: self.appleAutoUpdateInterval)
					self.enqueueClientToServerMessage(VNCProtocol.AppleRawMessage(messageType: AppleMessageType.autoFrameUpdate,
																				  data: message))
					self.state.appleAutoUpdateActive = true
					self.startAppleAutoUpdateRefresh()
				}
			}
		}
	}
}

/// One display of a Mac, placed in the combined desktop (pixels, top left origin).
public struct VNCAppleDisplay: Sendable, Equatable {
	/// The Mac's display ID, used by `selectAppleDisplay(id:)`.
	public let id: UInt32
	public let x: Int
	public let y: Int
	public let width: Int
	public let height: Int
	public let flags: UInt32
}

// MARK: - Message Types
enum AppleMessageType {
	static let autoFrameUpdate: UInt8 = 0x09
	static let setMode: UInt8 = 0x0a
	static let setEncryption: UInt8 = 0x12
	/// The rectangle carrying the wrapped record-layer keys.
	static let rekeyEncoding: Int32 = 1103
	static let sessionVisibility: UInt8 = 0x0c
	static let setDisplay: UInt8 = 0x0d
	static let pasteboardRequest: UInt8 = 0x0b
	static let pasteboardNotice: UInt8 = 0x14
	static let autoPasteboard: UInt8 = 0x15
	/// Precise scroll, gesture and magnify events.
	static let inputEvent: UInt8 = 0x17
	static let packedScrap: UInt8 = 0x1f
	static let viewerInfo: UInt8 = 0x21

	/// DisplayInfo2, a pseudo-encoding whose screen flags tell the curtain state.
	static let displayInfo2Encoding = VNCEncodingType(Int32(1105))

	/// Text flavour in packed pasteboard data.
	static let utf8PlainText = "public.utf8-plain-text"
	static let utf16PlainText = "public.utf16-plain-text"
	/// Finder puts this next to the plain text flavours when files are copied.
	static let utf16ExternalPlainText = "public.utf16-external-plain-text"

	/// Apple's viewer refuses to send more than this, compressed.
	static let maximumSendSize = 7 * 1024 * 1024
	static let maximumReceiveSize = 100 * 1024 * 1024
}

extension VNCProtocol {
	/// A client message whose bytes are already laid out.
	struct AppleRawMessage: VNCSendableMessage {
		let messageType: UInt8
		let data: Data

		func send(connection: NetworkConnectionWriting) async throws {
			try await connection.write(data: data)
		}
	}
}

// MARK: - Handshake
extension VNCConnection {
	/// Runs right after ServerInit in the Apple dialect, before SetPixelFormat and SetEncodings.
	func completeAppleHandshake(_ capabilities: VNCProtocol.AppleServerCapabilities) async throws {
		state.appleServerFlags = capabilities.serverFlags
		state.appleCommandBitmap = capabilities.commandBitmap

		logger.logDebug("Apple ServerInit flags: 0x\(String(capabilities.serverFlags, radix: 16)) commands: \(capabilities.commandBitmap.map { String(format: "%02x", $0) }.joined())")

		if capabilities.serverFlags & VNCProtocol.AppleServerCapabilities.sessionSelectionFlag != 0 {
			try await selectAppleConsoleSession()
		}

		state.appleWantsRecordLayer = state.appleWrapKey != nil
			&& capabilities.accepts(AppleMessageType.setEncryption)
			&& isAppleEncryptionEnabled

		// High Performance needs the record layer: its media keys travel inside it. Viewer info and
		// SetMode then go out with SetEncryption, after SetEncodings (VNCConnection+AppleMedia.swift).
		state.appleHighPerformance = isAppleHighPerformanceEnabled && state.appleWantsRecordLayer

		if isAppleHighPerformanceEnabled, !state.appleHighPerformance {
			logger.logInfo("Apple High Performance needs the Diffie-Hellman sign-in and encryption; using Standard")
		}

		guard !state.appleHighPerformance else { return }

		// Without viewer info the server never sends pasteboard notices.
		if capabilities.accepts(AppleMessageType.viewerInfo) {
			try await connection.write(data: Self.appleViewerInfo(acceptedServerMessages: [
				VNCProtocol.FramebufferUpdate.messageType,
				VNCProtocol.Bell.messageType,
				VNCProtocol.ServerCutText.messageType,
				AppleMessageType.pasteboardNotice,
				AppleMessageType.packedScrap,
				AppleFileMessageType.uploadRequest,
				// The Mac runs its file drag helper only for viewers that also take its drag
				// replies (as rootshell-vnc lists them); they are read and dropped for now.
				AppleFileMessageType.drag,
				AppleFileMessageType.fileCopy
			]))
			logger.logDebug("Sent Apple viewer info")
		}

		// SetMode 1 (control). The Mac sends status (DisplayInfo2, pasteboard notices) only after it
		// has seen viewer info, mode and the pasteboard request, in that order.
		try await connection.write(data: Data([AppleMessageType.setMode, 0, 0, 1]))

		if settings.isClipboardRedirectionEnabled {
			// Ask for a notice (0x14) whenever the Mac's pasteboard changes.
			try await connection.write(data: Data([AppleMessageType.autoPasteboard, 0, 0, 1, 0, 0, 0, 0]))
		}
	}

#if canImport(CommonCrypto) && canImport(CryptoKit)
	/// Asks for Apple's encrypted record layer and switches to it, in rootshell's Standard-mode
	/// order: after SetPixelFormat and SetEncodings (sent in clear, with 1103 listed), SetEncryption
	/// command 1 and a full update request; the key comes in the first update; then command 2 in
	/// clear, and everything after it in records.
	func startAppleRecordLayerIfWanted(framebufferWidth: UInt16, framebufferHeight: UInt16) async throws {
		guard state.appleWantsRecordLayer, let wrapKey = state.appleWrapKey else { return }

		if state.appleHighPerformance {
			try await sendAppleMediaStreamRequest()
		} else {
			try await connection.write(data: Data([AppleMessageType.setEncryption, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1]))
		}

		try await VNCProtocol.FramebufferUpdateRequest(incremental: false,
													   xPosition: 0, yPosition: 0,
													   width: framebufferWidth, height: framebufferHeight).send(connection: connection)

		// The answer is a framebuffer update with one rekey rectangle; status notices may come first.
		while true {
			let type = try await connection.readUInt8()

			switch type {
				case AppleMessageType.pasteboardNotice:
					_ = try await connection.readBuffered(length: 7)
				case VNCProtocol.Bell.messageType:
					continue
				case VNCProtocol.FramebufferUpdate.messageType:
					try await connection.readPadding()
					let count = try await connection.readUInt16()

					// Standard mode gets the key alone. High Performance may put status rectangles
					// around it; they are stepped over and logged.
					guard count == 1 || (state.appleHighPerformance && count > 0 && count < 64) else {
						throw VNCError.protocol(.invalidData)
					}

					var keys: AppleRecordKeys?

					for _ in 0..<count {
						_ = try await connection.readBuffered(length: 8) // x, y, width, height
						let encoding = try await connection.readInt32()

						guard encoding == AppleMessageType.rekeyEncoding else {
							guard state.appleHighPerformance else {
								throw VNCError.protocol(.unsupportedEncoding(encodingType: .init(encoding)))
							}

							try await stepOverAppleSetupRect(encoding: encoding)
							continue
						}

						let body = try await connection.readBuffered(length: AppleRecordKeys.rekeyBodyLength)

						if state.appleHighPerformance {
							logger.logDebug("Apple High Performance: 1103 offer \(Self.hex(body))")
						}

						guard let unwrapped = AppleRecordKeys(rekeyBody: body, wrapKey: wrapKey) else {
							throw VNCError.protocol(.invalidData)
						}

						keys = unwrapped
					}

					guard let keys else { continue }

					// SetEncryption command 2, in clear: the Mac decrypts everything after it.
					try await connection.write(data: Data([AppleMessageType.setEncryption, 0, 0, 2, 0, 1, 0, 0]))

					guard connection.enableAppleRecordLayer(keys: keys) else {
						throw VNCError.protocol(.invalidData)
					}

					logger.logDebug("Apple record layer on")

					return
				default:
					throw VNCError.protocol(.unsupportedServerToClientMessage(messageType: type))
			}
		}
	}
#endif

	/// A rectangle that arrives before the record layer in High Performance mode, when the regular
	/// encodings table (it needs a framebuffer) is not in use yet. Media rectangles are kept.
	private func stepOverAppleSetupRect(encoding: Int32) async throws {
		switch encoding {
			case AppleMediaEncoding.avcMedia, AppleMediaEncoding.mediaStatus, AppleMediaEncoding.mediaReady,
				 1105, 1107:
				let length = Int(try await connection.readUInt16())
				let payload = length > 0 ? try await connection.readBuffered(length: length) : Data()

				if [AppleMediaEncoding.avcMedia, AppleMediaEncoding.mediaStatus, AppleMediaEncoding.mediaReady].contains(encoding) {
					state.applePendingMediaRects.append((encoding, payload))
				}
			case 1101:
				try await connection.readPadding(length: 8)
				let count = Int(try await connection.readUInt16())
				if count > 0 { try await connection.readPadding(length: count * 0x1c) }
			case 1100, AppleMediaEncoding.mediaStreamAnswer, -223: // -223 DesktopSize
				break
			case AppleMediaEncoding.encryptionInfo:
				let body = try await connection.readBuffered(length: 8)
				logger.logDebug("Apple High Performance: encryption info \(Self.hex(body))")
			case -300:
				try await connection.readPadding(length: 24)
			default:
				throw VNCError.protocol(.unsupportedEncoding(encodingType: .init(encoding)))
		}

		logger.logDebug("Apple High Performance: rectangle \(encoding) before the key")
	}

	/// ViewerInfo: who we are, and which server messages we can parse (any other one the server
	/// sent would end the session, so only those are listed).
	static func appleViewerInfo(acceptedServerMessages: [UInt8]) -> Data {
		var data = Data(count: 66)
		data[0] = AppleMessageType.viewerInfo
		data[3] = 62 // u16 length of what follows
		data[5] = 1  // u16 version
		// App id 2, app version 6.2.0, OS version 26.3.1, as Apple's viewer sends them.
		for (index, value) in [UInt32]([2, 6, 2, 0, 26, 3, 1]).enumerated() {
			let offset = 6 + index * 4
			data[offset + 2] = UInt8((value >> 8) & 0xFF)
			data[offset + 3] = UInt8(value & 0xFF)
		}
		for type in acceptedServerMessages {
			data[34 + Int(type >> 3)] |= 0x80 >> (type & 7)
		}
		return data
	}

	/// The server lists the session actions it allows and expects a 74-byte choice. We connect to
	/// the console session (action 1 if offered, else 0).
	private func selectAppleConsoleSession() async throws {
		let length = Int(try await connection.readUInt16())

		guard length >= 10, length <= 64 * 1024 else {
			throw VNCError.protocol(.invalidData)
		}

		let payload = try await connection.readBuffered(length: length)
		let start = payload.startIndex

		guard payload[start] == 0, payload[start + 1] == 1 else { // version 1
			throw VNCError.protocol(.invalidData)
		}

		let actions = payload[start + 2..<start + 6].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
		let selection: UInt8

		if actions & 0x2 != 0 {
			selection = 1
		} else if actions & 0x1 != 0 {
			selection = 0
		} else {
			throw VNCError.protocol(.invalidData)
		}

		var request = Data(count: 74)
		request[1] = 0x48 // 72 bytes follow
		request[3] = 0x01 // version
		request[8] = selection
		let clientName = Data("RoyalVNC".utf8)
		request.replaceSubrange(10..<(10 + clientName.count), with: clientName)
		try await connection.write(data: request)

		let resultLength = Int(try await connection.readUInt16())

		guard resultLength >= 3, resultLength <= 64 * 1024 else {
			throw VNCError.protocol(.invalidData)
		}

		let result = try await connection.readBuffered(length: resultLength)

		guard result[result.startIndex + 2] == 0 else { // status
			throw VNCError.protocol(.invalidData)
		}

		logger.logDebug("Selected Apple console session (action \(selection))")
	}
}

// MARK: - Receiving
extension VNCConnection {
	/// 0x14 after the type byte: `00 0004 0001 u16 command`. Command 2 means the pasteboard changed.
	func handleApplePasteboardNotice() async throws {
		let body = try await connection.readBuffered(length: 7)
		let command = UInt16(body[body.startIndex + 5]) << 8 | UInt16(body[body.startIndex + 6])

		guard command == 2, settings.isClipboardRedirectionEnabled || clipboardTextReceived != nil else { return }

		state.appleClipboardRequestID &+= 1

		var request = Data([AppleMessageType.pasteboardRequest, 0, 0, 0])
		request.append(state.appleClipboardRequestID, bigEndian: true)

		enqueueClientToServerMessage(VNCProtocol.AppleRawMessage(messageType: AppleMessageType.pasteboardRequest,
																data: request))
	}

	/// 0x1f after the type byte: `00 promise 00 | u32 requestID | u32 uncompressedLength |
	/// u32 compressedLength`, then a zlib stream of the packed pasteboard.
	func handleApplePackedScrap() async throws {
		let header = try await connection.readBuffered(length: 15)
		let uncompressedLength = Int(Self.uint32(header, at: 7))
		let compressedLength = Int(Self.uint32(header, at: 11))

		guard uncompressedLength <= AppleMessageType.maximumReceiveSize,
			  compressedLength <= AppleMessageType.maximumReceiveSize else {
			throw VNCError.protocol(.invalidData)
		}

		let compressed = compressedLength > 0 ? try await connection.readBuffered(length: compressedLength) : Data()

		// The framing is consumed; a scrap we cannot read must not end the session.
		guard settings.isClipboardRedirectionEnabled || clipboardTextReceived != nil,
			  uncompressedLength > 0, !compressed.isEmpty,
			  let scrap = try? ZlibOneShot.inflate(compressed, maxOutput: uncompressedLength) else {
			return
		}

		if logger.isDebugLoggingEnabled {
			logger.logDebug("Apple pasteboard flavours: \(Self.flavorSummary(ofPackedScrap: scrap))")
		}

		guard let text = Self.plainText(fromPackedScrap: scrap) else { return }

		// Files copied in Finder arrive as their names only (tested 2026-12-10: four text flavours,
		// no file URL), marked by the external UTF-16 flavour plain text copies lack. As text they
		// would paste as a text clipping here, so they stay off this Mac's pasteboard.
		if Self.scrapHasFlavor(AppleMessageType.utf16ExternalPlainText, scrap) {
			logger.logDebug("Apple pasteboard holds Finder items: \(text)")
			appleRemoteFilesCopied?(self, text.components(separatedBy: "\r").flatMap { $0.components(separatedBy: "\n") })
			return
		}

		appleRemoteTextCopied?(self, text)
		state.appleLastRemoteText = text
		guard settings.isClipboardRedirectionEnabled else {
			clipboardTextReceived?(self, text)
			return
		}
		clipboard.text = text
	}

	/// Each flavour's type, tags and the start of its data, for the debug log.
	static func flavorSummary(ofPackedScrap scrap: Data) -> String {
		var cursor = scrap.startIndex
		var parts = [String]()

		func readUInt32() -> UInt32? {
			guard cursor + 4 <= scrap.endIndex else { return nil }
			defer { cursor += 4 }
			return uint32(scrap, at: cursor - scrap.startIndex)
		}

		func readBytes() -> Data? {
			guard let length = readUInt32().map(Int.init), length <= scrap.endIndex - cursor else { return nil }
			defer { cursor += length }
			return Data(scrap[cursor..<cursor + length])
		}

		while cursor < scrap.endIndex, parts.count < 40 {
			guard let flavorCount = readUInt32(), flavorCount <= 4096 else { break }
			parts.append("item:")
			for _ in 0..<flavorCount {
				guard let typeData = readBytes(), readUInt32() != nil,
					  let tagCount = readUInt32(), tagCount <= 4096 else { return parts.joined(separator: " ") }
				var tags = [String]()
				for _ in 0..<tagCount {
					guard let name = readBytes(), let value = readBytes() else { return parts.joined(separator: " ") }
					tags.append("\(String(decoding: name, as: UTF8.self))=\(String(decoding: value, as: UTF8.self))")
				}
				guard let data = readBytes() else { return parts.joined(separator: " ") }
				// Printable ASCII only: a zero byte (UTF-16 text) would end the log line there.
				let preview = String(data.prefix(80).map { (0x20..<0x7f).contains($0) ? Character(UnicodeScalar($0)) : "." })
				parts.append("[\(String(decoding: typeData, as: UTF8.self)) \(tags.joined(separator: ",")) \(data.count)B \"\(preview)\"]")
			}
		}

		return parts.joined(separator: " ")
	}

	/// Whether any item in the scrap has a flavour of this type.
	static func scrapHasFlavor(_ type: String, _ scrap: Data) -> Bool {
		var cursor = scrap.startIndex

		func readUInt32() -> UInt32? {
			guard cursor + 4 <= scrap.endIndex else { return nil }
			defer { cursor += 4 }
			return uint32(scrap, at: cursor - scrap.startIndex)
		}

		func readBytes() -> Data? {
			guard let length = readUInt32().map(Int.init), length <= scrap.endIndex - cursor else { return nil }
			defer { cursor += length }
			return Data(scrap[cursor..<cursor + length])
		}

		while cursor < scrap.endIndex {
			guard let flavorCount = readUInt32(), flavorCount <= 4096 else { return false }
			for _ in 0..<flavorCount {
				guard let typeData = readBytes(), readUInt32() != nil,
					  let tagCount = readUInt32(), tagCount <= 4096 else { return false }
				for _ in 0..<tagCount {
					guard readBytes() != nil, readBytes() != nil else { return false }
				}
				guard readBytes() != nil else { return false }
				if String(decoding: typeData, as: UTF8.self) == type { return true }
			}
		}
		return false
	}

	/// Packed pasteboard: items back to back, each `u32 flavorCount`, then per flavour
	/// `u32 len, UTI, u32 flags, u32 tagCount, (u32 len, name, u32 len, value) * tagCount, u32 len, data`.
	static func plainText(fromPackedScrap scrap: Data) -> String? {
		var cursor = scrap.startIndex

		func readUInt32() -> UInt32? {
			guard cursor + 4 <= scrap.endIndex else { return nil }
			defer { cursor += 4 }
			return uint32(scrap, at: cursor - scrap.startIndex)
		}

		func readBytes() -> Data? {
			guard let length = readUInt32().map(Int.init), length <= scrap.endIndex - cursor else { return nil }
			defer { cursor += length }
			return Data(scrap[cursor..<cursor + length])
		}

		var utf16Text: String?

		while cursor < scrap.endIndex {
			guard let flavorCount = readUInt32(), flavorCount <= 4096 else { return nil }

			for _ in 0..<flavorCount {
				guard let typeData = readBytes(),
					  readUInt32() != nil, // flags
					  let tagCount = readUInt32(), tagCount <= 4096 else { return nil }

				var names = [String(decoding: typeData, as: UTF8.self)]

				for _ in 0..<tagCount {
					guard readBytes() != nil, let value = readBytes() else { return nil }
					names.append(String(decoding: value, as: UTF8.self))
				}

				guard let data = readBytes() else { return nil }

				if names.contains(AppleMessageType.utf8PlainText), !data.isEmpty,
				   let text = String(data: data, encoding: .utf8) {
					return text
				}

				if utf16Text == nil, names.contains(AppleMessageType.utf16PlainText), !data.isEmpty {
					utf16Text = String(data: data, encoding: .utf16)
						?? String(data: data, encoding: .utf16LittleEndian)
				}
			}
		}

		return utf16Text
	}

	static func uint32(_ data: Data, at offset: Int) -> UInt32 {
		let start = data.startIndex + offset
		return data[start..<start + 4].reduce(0) { ($0 << 8) | UInt32($1) }
	}

	/// DisplayInfo2's screen flags (offset 16 of the payload, after its u16 length). macOS has sent
	/// them in both byte orders; the defined bits are in the low byte, so both readings are combined.
	func handleAppleDisplayInfo2(_ payload: Data) {
		guard payload.count >= 20 else { return }

		let big = Self.uint32(payload, at: 16)
		let little = big.byteSwapped
		let flags = big | little

		let curtainAvailable = flags & 0x02 != 0
		let onConsole = flags & 0x04 != 0
		let displays = Self.appleDisplays(fromDisplayInfo2: payload) ?? state.appleDisplays

		// The layout that follows SetDisplay is its answer. The Mac sends no new desktop size: the
		// viewer adopts the chosen display's size and asks for the whole picture again (per
		// rootshell-vnc's display selection tests).
		if let pendingID = state.applePendingDisplayID {
			state.applePendingDisplayID = nil

			let size: (width: Int, height: Int)? = if pendingID == UInt32.max {
				displays.isEmpty ? nil : (displays.map { $0.x + $0.width }.max()!, displays.map { $0.y + $0.height }.max()!)
			} else {
				displays.first(where: { $0.id == pendingID }).map { ($0.width, $0.height) }
			}

			if let size, let framebuffer,
			   let width = UInt16(exactly: size.width), let height = UInt16(exactly: size.height) {
				logger.logDebug("Apple display \(pendingID == UInt32.max ? "all" : String(pendingID)) shown: \(width)x\(height)")
				framebuffer.resize(to: VNCSize(width: width, height: height))
				state.incrementalUpdatesEnabled = false
				state.appleResendPixelFormat = true
			}
		}

		guard curtainAvailable != state.appleCurtainAvailable
				|| onConsole != state.appleOnConsole
				|| displays != state.appleDisplays else { return }

		state.appleCurtainAvailable = curtainAvailable
		state.appleOnConsole = onConsole
		state.appleDisplays = displays

		logger.logDebug("Apple session state: curtainAvailable=\(curtainAvailable) onConsole=\(onConsole) displays=\(displays)")

		appleSessionStateDidChange?(self)
	}

	/// The display records in DisplayInfo2 (layout per rootshell-vnc): after the u16 length, a u16
	/// display count at offset 20, then 56-byte records from offset 22, each with the u32 display ID
	/// at 16, its bounds at 28 as u16 top, left, bottom, right, and u32 flags at 36.
	static func appleDisplays(fromDisplayInfo2 payload: Data) -> [VNCAppleDisplay]? {
		guard payload.count >= 22 else { return nil }

		func uint16(_ offset: Int) -> Int {
			let start = payload.startIndex + offset
			return Int(payload[start]) << 8 | Int(payload[start + 1])
		}

		let count = uint16(20)
		let recordSize = 56

		guard count > 0, count <= 16, payload.count >= 22 + count * recordSize else { return nil }

		var displays = [VNCAppleDisplay]()

		for index in 0..<count {
			let record = 22 + index * recordSize
			let top = uint16(record + 28)
			let left = uint16(record + 30)
			let bottom = uint16(record + 32)
			let right = uint16(record + 34)

			guard right > left, bottom > top else { return nil }

			displays.append(VNCAppleDisplay(id: uint32(payload, at: record + 16),
											x: left, y: top,
											width: right - left, height: bottom - top,
											flags: uint32(payload, at: record + 36)))
		}

		return displays
	}
}

// MARK: - Sending the Pasteboard
extension VNCConnection {
	/// Sends text as Apple packed pasteboard data (0x1f), which modern Mac apps can paste. The
	/// standard ClientCutText only reaches a legacy pasteboard on the Mac.
	func enqueueApplePasteboardText(_ text: String) {
		guard text != state.appleLastRemoteText else { return } // it just came from the Mac

		let type = Data(AppleMessageType.utf8PlainText.utf8)
		let textData = Data(text.utf8)

		var scrap = Data(capacity: textData.count + type.count + 20)
		scrap.append(UInt32(1), bigEndian: true) // one flavour
		scrap.append(UInt32(type.count), bigEndian: true)
		scrap.append(type)
		scrap.append(UInt32(0), bigEndian: true) // flags
		scrap.append(UInt32(0), bigEndian: true) // no tags
		scrap.append(UInt32(textData.count), bigEndian: true)
		scrap.append(textData)

		guard let compressed = try? ZlibOneShot.deflateSyncFlush(scrap),
			  compressed.count <= AppleMessageType.maximumSendSize else {
			logger.logDebug("Apple pasteboard text too large to send")
			return
		}

		var message = Data([AppleMessageType.packedScrap, 0, 0, 0, 0, 0, 0, 0])
		message.append(UInt32(scrap.count), bigEndian: true)
		message.append(UInt32(compressed.count), bigEndian: true)
		message.append(compressed)

		enqueueClientToServerMessage(VNCProtocol.AppleRawMessage(messageType: AppleMessageType.packedScrap,
																data: message))
	}
}

// MARK: - Apple Metadata Encodings We Only Step Over
extension VNCProtocol {
	/// Apple's viewer lists these; a Mac may send DisplayInfo2 only to viewers that list them too.
	/// Framing per Marionette's parser.
	struct AppleSkippedEncoding: VNCReceivablePseudoEncoding {
		enum Framing {
			case none                 // 1100 cursor position
			case displayInfo          // 1101: 8 bytes, u16 count, 0x1c per screen
			case lengthPrefixed16     // 1107 vendor keysyms, 1109 keyboard source
			case fixed(Int)           // -300 ServerDisplayInfo: 24 bytes per display
			case length32At4          // 1104 CursorImageAlpha: 8 bytes, u32 length at 4, then data
		}

		let encodingType: VNCEncodingType
		let framing: Framing

		func receive(_ rectangle: VNCProtocol.Rectangle,
					 framebuffer: VNCFramebuffer,
					 connection: NetworkConnectionReading,
					 logger: VNCLogger) async throws {
			switch framing {
				case .none:
					break
				case .displayInfo:
					try await connection.readPadding(length: 8)
					let count = Int(try await connection.readUInt16())
					if count > 0 { try await connection.readPadding(length: count * 0x1c) }
				case .lengthPrefixed16:
					let length = Int(try await connection.readUInt16())
					if length > 0 { try await connection.readPadding(length: length) }
				case .fixed(let length):
					try await connection.readPadding(length: length)
				case .length32At4:
					try await connection.readPadding(length: 4)
					let length = Int(try await connection.readUInt32())
					if length > 0 { try await connection.readPadding(length: length) }
			}

			if encodingType.rawValue < 0 || encodingType.rawValue == AppleMediaEncoding.cursorImageAlpha {
				logger.logDebug("Apple rectangle \(encodingType.rawValue) stepped over")
			}
		}
	}

	static let appleSkippedEncodings: [AppleSkippedEncoding] = [
		.init(encodingType: VNCEncodingType(Int32(1100)), framing: .none),
		.init(encodingType: VNCEncodingType(Int32(1101)), framing: .displayInfo),
		.init(encodingType: VNCEncodingType(Int32(1107)), framing: .lengthPrefixed16),
		.init(encodingType: VNCEncodingType(Int32(1109)), framing: .lengthPrefixed16),
		// u32 display ID, i32 x, i32 y, u32 width, u32 height, u32 flags (per rootshell-vnc).
		// DisplayInfo2 carries the same layout, so this one is only stepped over.
		.init(encodingType: VNCEncodingType(Int32(-300)), framing: .fixed(24)),
		// High Performance (VNCConnection+AppleMedia.swift). Framing per rootshell-vnc's clear-text
		// parser; its record parser reads -267 as empty, so the log notes each one that arrives.
		.init(encodingType: VNCEncodingType(AppleMediaEncoding.encryptionInfo), framing: .fixed(8)),
		.init(encodingType: VNCEncodingType(AppleMediaEncoding.mediaStreamAnswer), framing: .none),
		.init(encodingType: VNCEncodingType(AppleMediaEncoding.cursorImageAlpha), framing: .length32At4)
	]
}

// MARK: - Rekey Encoding
extension VNCProtocol {
	/// A new record-layer key (encoding 1103) in a later framebuffer update: u32 generation, wrapped
	/// key, wrapped IV. The Mac renews the key on its own, for example when a display is released
	/// (per rootshell-vnc); the new key applies to the records after the update that carried it.
	/// A viewer must not ask for one: a second SetEncryption mid-session makes the Mac close the
	/// connection (tested 2026-12-09 on the M2 mini).
	struct AppleRekeyEncoding: VNCReceivablePseudoEncoding {
		let encodingType = VNCEncodingType(AppleMessageType.rekeyEncoding)
		let handler: (Data) -> Void

		func receive(_ rectangle: VNCProtocol.Rectangle,
					 framebuffer: VNCFramebuffer,
					 connection: NetworkConnectionReading,
					 logger: VNCLogger) async throws {
			handler(try await connection.readBuffered(length: 36))
		}
	}
}

extension VNCConnection {
	/// Switches the record layer to a key that came in the update just read.
	func applyPendingAppleRekey() throws {
		guard let body = state.applePendingRekeyBody else { return }
		state.applePendingRekeyBody = nil

#if canImport(CommonCrypto) && canImport(CryptoKit)
		guard connection.isAppleRecordLayerEnabled else {
			logger.logDebug("Ignoring an Apple rekey while the record layer is off")
			return
		}

		guard let wrapKey = state.appleWrapKey,
			  let keys = AppleRecordKeys(rekeyBody: body, wrapKey: wrapKey),
			  connection.rekeyAppleRecordLayer(keys: keys) else {
			throw VNCError.protocol(.invalidData)
		}

		logger.logDebug("Apple record layer key renewed")
#endif
	}
}

// MARK: - DisplayInfo2 Encoding
extension VNCProtocol {
	/// A u16 byte count, then the display layout. Only the session flags are used.
	struct AppleDisplayInfo2Encoding: VNCReceivablePseudoEncoding {
		let encodingType = AppleMessageType.displayInfo2Encoding
		let handler: (Data) -> Void

		func receive(_ rectangle: VNCProtocol.Rectangle,
					 framebuffer: VNCFramebuffer,
					 connection: NetworkConnectionReading,
					 logger: VNCLogger) async throws {
			let length = try await connection.readUInt16()
			var payload = Data()
			payload.append(length, bigEndian: true)

			if length > 0 {
				payload.append(try await connection.readBuffered(length: Int(length)))
			}

			handler(payload)
		}
	}
}
