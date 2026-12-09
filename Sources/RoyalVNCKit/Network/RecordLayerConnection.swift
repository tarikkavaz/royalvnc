#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

import Dispatch

/// Passes bytes straight through until Apple's record layer is switched on, then seals every write
/// and opens every read (see AppleRecordLayer.swift). The protocol code above never notices.
final class RecordLayerConnection<Inner: NetworkConnection>: NetworkConnection {
	private let inner: Inner

	/// Writes go out strictly in the order they were sealed: each waits for the one before.
	private let writeLock = NSLock()
	private var lastWrite: Task<Void, Error>?

	/// Plaintext opened from records but not yet read. Only the single reader touches it.
	private var readBuffer = Data()

#if canImport(CommonCrypto) && canImport(CryptoKit)
	private var sealer: AppleRecordSealer?
	private var opener: AppleRecordOpener?
#endif

	init(settings: NetworkConnectionSettings) {
		inner = Inner(settings: settings)
	}

	var status: NetworkConnectionStatus { inner.status }
	var isReady: Bool { inner.isReady }

	func setStatusUpdateHandler(_ statusUpdateHandler: NetworkConnectionStatusUpdateHandler?) {
		inner.setStatusUpdateHandler(statusUpdateHandler)
	}

	func cancel() { inner.cancel() }
	func start(queue: DispatchQueue) { inner.start(queue: queue) }

	/// Switches both directions to records. Call between messages, with no read or write in flight.
	/// Returns false where the platform has no AES (the session then stays unencrypted).
	func enableAppleRecordLayer(keys: AppleRecordKeys) -> Bool {
#if canImport(CommonCrypto) && canImport(CryptoKit)
		guard let sealer = AppleRecordSealer(keys: keys),
			  let opener = AppleRecordOpener(keys: keys) else {
			return false
		}

		writeLock.lock()
		self.sealer = sealer
		writeLock.unlock()

		self.opener = opener

		return true
#else
		return false
#endif
	}

	/// Starts both directions over with new keys after a mid-session rekey (encoding 1103): fresh
	/// CBC chains from the new IV and sequence numbers from 0, as rootshell-vnc does. Call on the
	/// reader, between messages, once the framebuffer update that carried the key has ended:
	/// records after it use the new key. Writes sealed before the swap still go out first.
	func rekeyAppleRecordLayer(keys: AppleRecordKeys) -> Bool {
#if canImport(CommonCrypto) && canImport(CryptoKit)
		guard opener != nil,
			  let sealer = AppleRecordSealer(keys: keys),
			  let opener = AppleRecordOpener(keys: keys) else {
			return false
		}

		writeLock.lock()
		self.sealer = sealer
		writeLock.unlock()

		self.opener = opener

		return true
#else
		return false
#endif
	}

	var isAppleRecordLayerEnabled: Bool {
#if canImport(CommonCrypto) && canImport(CryptoKit)
		opener != nil
#else
		false
#endif
	}

	// MARK: Reading

	func read(minimumLength: Int,
			  maximumLength: Int) async throws -> Data {
#if canImport(CommonCrypto) && canImport(CryptoKit)
		if let opener {
			while readBuffer.count < max(minimumLength, 1) {
				let lengthBytes = try await readInner(exactly: 2)
				let length = Int(lengthBytes[lengthBytes.startIndex]) << 8 | Int(lengthBytes[lengthBytes.startIndex + 1])
				let record = try await readInner(exactly: length)
				readBuffer.append(try opener.open(record))
			}
		}
#endif

		guard !readBuffer.isEmpty else {
			return try await inner.read(minimumLength: minimumLength, maximumLength: maximumLength)
		}

		let count = min(readBuffer.count, maximumLength)
		let chunk = Data(readBuffer.prefix(count))
		readBuffer.removeFirst(count)

		return chunk
	}

	private func readInner(exactly length: Int) async throws -> Data {
		var data = Data(capacity: length)

		while data.count < length {
			data.append(try await inner.read(minimumLength: 1, maximumLength: length - data.count))
		}

		return data
	}

	// MARK: Writing

	func write(data: Data) async throws {
		writeLock.lock()

		let bytes: Data
#if canImport(CommonCrypto) && canImport(CryptoKit)
		if let sealer {
			do {
				bytes = try sealer.seal(data)
			} catch {
				writeLock.unlock()
				throw error
			}
		} else {
			bytes = data
		}
#else
		bytes = data
#endif

		let previous = lastWrite
		let inner = self.inner
		let task = Task {
			_ = try? await previous?.value
			try await inner.write(data: bytes)
		}
		lastWrite = task

		writeLock.unlock()

		try await task.value
	}
}
