#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

// Apple Screen Sharing file upload (RFB 3.889): drop files on the remote screen and the Mac copies
// them into the folder under the drop. Layout from rootshell-vnc (MIT, AppleFileTransferProtocol and
// VNCFileTransfers), checked against a Mac. Big-endian unless noted.
//
// 1. The viewer presses at the drop point and sends a drag message (0x20) with the file names. The
//    Mac's helper starts a drag there and holds it while the button stays down.
// 2. Pointer moves carry the drag; the release drops it. The Mac answers 0x1e: the folder.
// 3. One 0x22 file-copy session per top-level item: start upload, summary, items (depth-first,
//    with their level), data in 32 KiB chunks, end. The Mac confirms each session (completion).

enum AppleFileMessageType {
	static let uploadRequest: UInt8 = 0x1e
	static let drag: UInt8 = 0x20
	static let fileCopy: UInt8 = 0x22

	static let fileCopyVersion: UInt16 = 1
	static let maximumFileCopyLength = 0x100000
	static let dataChunkSize = 32 * 1024
	static let maximumPathLength = 64 * 1024
	/// Seconds between 1904-01-01 and 1970-01-01.
	static let macEpochOffset: Double = 2_082_844_800

	enum Command: UInt16 {
		case startUpload = 2
		case summary = 0x64
		case item = 0x65
		case fileData = 0x66
		case endSession = 0x68
		case completion = 0xc8
		case progress = 0x12c
	}
}

public extension VNCConnection {
	/// The Mac takes dropped files (Remote Management or Screen Sharing with file copy).
	var isAppleFileUploadAvailable: Bool {
		state.isAppleDialect && [AppleFileMessageType.uploadRequest, AppleFileMessageType.drag,
								 AppleFileMessageType.fileCopy].allSatisfy(appleServerAccepts)
	}

	/// A file drag entered the remote screen at framebuffer `x`, `y`: start the Mac's drag there.
	/// Only the names matter now; the files are read after the drop. Returns false if the Mac does
	/// not take files.
	@discardableResult
	func beginAppleUploadDrag(fileURLs: [URL], x: UInt16, y: UInt16) -> Bool {
		// Only the names travel, under a folder that cannot exist on the Mac (as rootshell-vnc does):
		// a real path such as /Users/me/Desktop/a.txt may exist there too, and the Mac then treats
		// the drag as one of its own files and never asks for the upload.
		let placeholder = FileManager.default.temporaryDirectory
			.appendingPathComponent("SubspaceUpload-\(UUID().uuidString)", isDirectory: true)
		let names = fileURLs.map { placeholder.appendingPathComponent($0.lastPathComponent) }
		guard isAppleFileUploadAvailable, !fileURLs.isEmpty,
			  let message = Self.appleDragInMessage(handle: nextAppleUploadHandle(), fileURLs: names) else {
			logger.logDebug("Apple upload drag refused: available=\(isAppleFileUploadAvailable) files=\(fileURLs.count)")
			return false
		}
		logger.logDebug("Apple upload drag starts at \(x),\(y) with \(fileURLs.count) files (handle \(appleUploadHandle))")
		appleUpload = AppleUpload(handle: appleUploadHandle, urls: fileURLs)
		lastAppleUploadPoint = (x, y)
		// The helper starts its drag at the pointer and drops on the next release; hold the button.
		mouseMove(x: x, y: y)
		enqueueClientToServerMessage(VNCProtocol.AppleRawMessage(messageType: AppleFileMessageType.drag, data: message))
		mouseButtonDown(.left, x: x, y: y)
		return true
	}

	func moveAppleUploadDrag(x: UInt16, y: UInt16) {
		guard appleUpload != nil else { return }
		lastAppleUploadPoint = (x, y)
		mouseMove(x: x, y: y)
	}

	/// Drops the files at `x`, `y`; the Mac then names the folder (0x1e) and the copy starts.
	/// `fileURLs` replaces the drag's URLs: read at the drop, they carry the App Sandbox's access.
	func dropAppleUpload(fileURLs: [URL]? = nil, x: UInt16, y: UInt16) {
		guard let upload = appleUpload else { return }
		if let fileURLs, !fileURLs.isEmpty { appleUpload = AppleUpload(handle: upload.handle, urls: fileURLs) }
		logger.logDebug("Apple upload drop at \(x),\(y)")
		mouseMove(x: x, y: y)
		mouseButtonUp(.left, x: x, y: y)
	}

	/// The drag left the remote screen without a drop: Escape cancels it on the Mac first.
	func cancelAppleUploadDrag() {
		guard appleUpload != nil else { return }
		appleUpload = nil
		logger.logDebug("Apple upload drag cancelled")
		let point = lastAppleUploadPoint
		keyDown(.escape)
		keyUp(.escape)
		mouseButtonUp(.left, x: point.x, y: point.y)
	}
}

fileprivate extension Data {
	mutating func append(_ uint64: UInt64, bigEndian: Bool) {
		append(UInt32(truncatingIfNeeded: uint64 >> 32), bigEndian: bigEndian)
		append(UInt32(truncatingIfNeeded: uint64), bigEndian: bigEndian)
	}
}

/// The upload between drag and completion.
struct AppleUpload {
	let handle: UInt32
	let urls: [URL]
}

extension VNCConnection {
	func appleServerAccepts(_ command: UInt8) -> Bool {
		guard let bitmap = state.appleCommandBitmap, Int(command >> 3) < bitmap.count else { return false }
		return bitmap[bitmap.startIndex + Int(command >> 3)] & (0x80 >> (command & 7)) != 0
	}

	func nextAppleUploadHandle() -> UInt32 {
		appleUploadHandle &+= 1
		return appleUploadHandle
	}

	// MARK: Server messages

	/// 0x1e: the folder the files were dropped into. Header: type, 3 padding, u32 handle, u32 path length.
	func handleAppleUploadRequest() async throws {
		let header = try await connection.readBuffered(length: 11)
		let handle = Self.uint32(header, at: 3)
		let length = Int(Self.uint32(header, at: 7))
		guard length <= AppleFileMessageType.maximumPathLength else { throw VNCError.protocol(.invalidData) }
		let path = length > 0 ? try await connection.readBuffered(length: length) : Data()
		let folder = String(decoding: path.prefix { $0 != 0 }, as: UTF8.self)

		guard let upload = appleUpload, upload.handle == handle, !folder.isEmpty else {
			logger.logDebug("Apple upload request for an unknown drag (handle \(handle))")
			return
		}
		appleUpload = nil
		logger.logDebug("Apple upload into \(folder)")
		Task { [weak self] in await self?.streamAppleUpload(upload, to: folder) }
	}

	/// 0x20 from the Mac: what is being dragged on its screen (for downloads, not supported yet).
	/// Header: type, 3 padding, u32 handle, u32 uncompressed size, u32 compressed size.
	func handleAppleDragReply() async throws {
		let header = try await connection.readBuffered(length: 15)
		let compressed = Int(Self.uint32(header, at: 11))
		guard compressed <= AppleMessageType.maximumReceiveSize else { throw VNCError.protocol(.invalidData) }
		if compressed > 0 { _ = try await connection.readBuffered(length: compressed) }
		logger.logDebug("Apple drag reply (\(compressed) bytes) ignored")
	}

	/// 0x22 from the Mac: progress and completion of our uploads (downloads are not supported yet).
	func handleAppleFileCopy() async throws {
		let prefix = try await connection.readBuffered(length: 5)
		let length = Int(Self.uint32(prefix, at: 1))
		guard length >= 8, length <= AppleFileMessageType.maximumFileCopyLength else {
			throw VNCError.protocol(.invalidData)
		}
		let payload = try await connection.readBuffered(length: length)
		let command = UInt16(payload[payload.startIndex + 2]) << 8 | UInt16(payload[payload.startIndex + 3])
		let session = Self.uint32(payload, at: 4)

		if command == AppleFileMessageType.Command.completion.rawValue, payload.count >= 10 {
			let status = Int16(bitPattern: UInt16(payload[payload.startIndex + 8]) << 8 | UInt16(payload[payload.startIndex + 9]))
			logger.logDebug("Apple upload session \(session) finished with status \(status)")
			appleUploadDidFinish?(self, status == 0)
		}
	}

	// MARK: Streaming

	private struct UploadItem {
		let url: URL
		let name: String
		let level: UInt16
		let isFolder: Bool
		let size: UInt64
		let mode: UInt16
		let modified: Date?
		let created: Date?
	}

	/// Depth-first, the top-level item first. Symbolic links and special files are skipped.
	private static func uploadItems(at url: URL, level: UInt16 = 0) -> [UploadItem] {
		let keys: Set<URLResourceKey> = [.isDirectoryKey, .isRegularFileKey, .fileSizeKey,
										  .contentModificationDateKey, .creationDateKey]
		guard let values = try? url.resourceValues(forKeys: keys) else { return [] }
		let isFolder = values.isDirectory ?? false
		guard isFolder || (values.isRegularFile ?? false) else { return [] }
		let posix = (try? FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? NSNumber)?.uint16Value
		let item = UploadItem(url: url, name: url.lastPathComponent, level: level, isFolder: isFolder,
							  size: isFolder ? 0 : UInt64(values.fileSize ?? 0),
							  mode: (isFolder ? 0o040000 : 0o100000) | (posix ?? (isFolder ? 0o755 : 0o644)),
							  modified: values.contentModificationDate, created: values.creationDate)
		guard isFolder else { return [item] }
		let children = (try? FileManager.default.contentsOfDirectory(at: url, includingPropertiesForKeys: Array(keys)))?
			.sorted { $0.lastPathComponent < $1.lastPathComponent } ?? []
		return [item] + children.flatMap { uploadItems(at: $0, level: level + 1) }
	}

	func streamAppleUpload(_ upload: AppleUpload, to folder: String) async {
		do {
			let roots = upload.urls.map { Self.uploadItems(at: $0) }.filter { !$0.isEmpty }
			var sessions: [UInt32] = []
			for _ in roots {
				appleUploadSession &+= 1
				sessions.append(appleUploadSession)
			}
			for session in sessions {
				let path = Data(folder.utf8)
				var body = Data(count: 6)
				body.append(UInt32(path.count), bigEndian: true)
				body.append(path)
				body.append(0)
				try await connection.write(data: Self.fileCopyMessage(.startUpload, session: session, body: body))
			}
			for (items, session) in zip(roots, sessions) {
				let bytes = items.reduce(UInt64(0)) { $0 + $1.size }
				let files = UInt64(items.filter { !$0.isFolder }.count)
				let folders = UInt64(items.count) - files
				var summary = Data(count: 8)
				for value in [bytes, bytes, files, files, folders] { summary.append(value, bigEndian: true) }
				summary.append(UInt32(0), bigEndian: true)
				try await connection.write(data: Self.fileCopyMessage(.summary, session: session, body: summary))

				for item in items {
					try await connection.write(data: Self.fileCopyMessage(.item, session: session, body: Self.itemBody(item)))
					guard !item.isFolder, item.size > 0 else { continue }
					let handle = try FileHandle(forReadingFrom: item.url)
					defer { try? handle.close() }
					var remaining = item.size
					while remaining > 0 {
						let count = Int(min(UInt64(AppleFileMessageType.dataChunkSize), remaining))
						guard let chunk = try handle.read(upToCount: count), !chunk.isEmpty else {
							throw VNCError.protocol(.invalidData)
						}
						var body = Data(capacity: 4 + chunk.count)
						body.append(UInt32(chunk.count), bigEndian: true)
						body.append(chunk)
						try await connection.write(data: Self.fileCopyMessage(.fileData, session: session, body: body))
						remaining -= UInt64(chunk.count)
					}
				}
				try await connection.write(data: Self.fileCopyMessage(.endSession, session: session, body: Data()))
			}
			logger.logDebug("Apple upload sent \(roots.count) items")
		} catch {
			logger.logDebug("Apple upload failed: \(error)")
			appleUploadDidFinish?(self, false)
		}
	}

	private static func itemBody(_ item: UploadItem) -> Data {
		// Mac names cannot contain ':'; the catalog spells it '/'.
		let name = Data(item.name.replacingOccurrences(of: ":", with: "/").utf8)
		var body = Data([item.isFolder ? 2 : 1, 0])
		body.append(Data(count: 32)) // Finder info
		body.append(UInt64(0), bigEndian: true) // resource fork
		body.append(item.size, bigEndian: true)
		for date in [item.created ?? item.modified, item.modified, item.modified, item.modified, nil] {
			appendMacDate(date, to: &body)
		}
		body.append(UInt16(item.isFolder ? 0x10 : 0), bigEndian: true)
		body.append(item.level, bigEndian: true)
		body.append(item.mode, bigEndian: true)
		body.append(UInt32(0), bigEndian: true)
		body.append(UInt16(truncatingIfNeeded: name.count), bigEndian: true)
		body.append(UInt16(0), bigEndian: true) // symbolic link target length
		body.append(name)
		body.append(0)
		return body
	}

	/// Mac UTCDateTime: u16 high seconds, u32 low seconds, u16 1/65536 fraction.
	private static func appendMacDate(_ date: Date?, to data: inout Data) {
		guard let date else {
			data.append(Data(count: 8))
			return
		}
		let seconds = max(0, date.timeIntervalSince1970 + AppleFileMessageType.macEpochOffset)
		let whole = UInt64(seconds)
		data.append(UInt16(truncatingIfNeeded: whole >> 32), bigEndian: true)
		data.append(UInt32(truncatingIfNeeded: whole), bigEndian: true)
		data.append(UInt16(min((seconds - Double(whole)) * 65_536, 65_535)), bigEndian: true)
	}

	private static func fileCopyMessage(_ command: AppleFileMessageType.Command, session: UInt32, body: Data) -> Data {
		var message = Data(capacity: 14 + body.count)
		message.append(AppleFileMessageType.fileCopy)
		message.append(0)
		message.append(UInt32(8 + body.count), bigEndian: true)
		message.append(AppleFileMessageType.fileCopyVersion, bigEndian: true)
		message.append(command.rawValue, bigEndian: true)
		message.append(session, bigEndian: true)
		message.append(body)
		return message
	}

	/// The drag message: the files as a packed scrap (public.file-url flavors), zlib sync-flushed.
	static func appleDragInMessage(handle: UInt32, fileURLs: [URL]) -> Data? {
		func appendString(_ string: String, to data: inout Data) {
			let bytes = Data(string.utf8)
			data.append(UInt32(bytes.count), bigEndian: true)
			data.append(bytes)
		}
		var scrap = Data()
		for url in fileURLs {
			let urlBytes = Data(url.absoluteString.utf8)
			scrap.append(UInt32(1), bigEndian: true)
			appendString("public.file-url", to: &scrap)
			scrap.append(UInt32(0), bigEndian: true)
			scrap.append(UInt32(1), bigEndian: true)
			appendString("com.apple.ostype", to: &scrap)
			appendString("furl", to: &scrap)
			scrap.append(UInt32(urlBytes.count), bigEndian: true)
			scrap.append(urlBytes)
		}
		guard let compressed = try? ZlibOneShot.deflateSyncFlush(scrap),
			  compressed.count <= AppleMessageType.maximumSendSize else { return nil }
		var message = Data([AppleFileMessageType.drag, 0, 0, 0])
		message.append(handle, bigEndian: true)
		message.append(UInt32(scrap.count), bigEndian: true)
		message.append(UInt32(compressed.count), bigEndian: true)
		message.append(compressed)
		return message
	}
}
