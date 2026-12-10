#if canImport(CommonCrypto) && canImport(CryptoKit)
import Foundation
import CommonCrypto
import CryptoKit

// Apple Screen Sharing's encrypted record layer (RFB 3.889). After SetEncryption, the server sends
// a rekey rectangle (encoding 1103) whose body holds an AES-128 key and IV, each wrapped (one AES
// block, ECB) with the MD5 of the Diffie-Hellman shared secret. From then on every message in both
// directions travels in records:
//
//     u16 ciphertextLength
//     AES-128-CBC( u16 bodyLength || body || zero filler || SHA1(u32 sequence || everything before) )
//
// The CBC chain and the sequence number run on across records, separately per direction.
// Layout from Marionette (Apache-2.0, checked against screensharingd) and rootshell-vnc (MIT).

struct AppleRecordKeys {
	let key: Data
	let iv: Data

	static let rekeyBodyLength = 36

	/// A rekey body: u32 generation, wrapped key (16), wrapped IV (16).
	init?(rekeyBody body: Data, wrapKey: Data) {
		guard body.count == Self.rekeyBodyLength, wrapKey.count == kCCKeySizeAES128,
			  let key = Self.decryptBlockECB(Data(body.dropFirst(4).prefix(16)), key: wrapKey),
			  let iv = Self.decryptBlockECB(Data(body.dropFirst(20).prefix(16)), key: wrapKey) else {
			return nil
		}

		self.key = key
		self.iv = iv
	}

	private static func decryptBlockECB(_ block: Data, key: Data) -> Data? {
		var output = Data(count: block.count)
		var moved = 0

		let status = output.withUnsafeMutableBytes { outputBytes in
			block.withUnsafeBytes { inputBytes in
				key.withUnsafeBytes { keyBytes in
					CCCrypt(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
							keyBytes.baseAddress, key.count, nil,
							inputBytes.baseAddress, block.count,
							outputBytes.baseAddress, outputBytes.count, &moved)
				}
			}
		}

		return status == kCCSuccess && moved == block.count ? output : nil
	}
}

/// One direction's AES-128-CBC chain, kept across calls.
final class AppleCBCStream {
	private var cryptor: CCCryptorRef?

	init?(encrypt: Bool, keys: AppleRecordKeys) {
		let status = keys.key.withUnsafeBytes { keyBytes in
			keys.iv.withUnsafeBytes { ivBytes in
				CCCryptorCreate(CCOperation(encrypt ? kCCEncrypt : kCCDecrypt), CCAlgorithm(kCCAlgorithmAES),
								0, // CBC, no padding: records are whole blocks
								keyBytes.baseAddress, keys.key.count, ivBytes.baseAddress, &cryptor)
			}
		}

		guard status == kCCSuccess, cryptor != nil else { return nil }
	}

	deinit {
		if let cryptor { CCCryptorRelease(cryptor) }
	}

	/// `input` must be a whole number of blocks.
	func update(_ input: Data) throws -> Data {
		var output = Data(count: input.count)
		var moved = 0

		let status = output.withUnsafeMutableBytes { outputBytes in
			input.withUnsafeBytes { inputBytes in
				CCCryptorUpdate(cryptor, inputBytes.baseAddress, input.count,
								outputBytes.baseAddress, outputBytes.count, &moved)
			}
		}

		guard status == kCCSuccess, moved == input.count else {
			throw VNCError.protocol(.invalidData)
		}

		return output
	}
}

enum AppleRecordFormat {
	static let block = kCCBlockSizeAES128
	static let trailerLength = 20 // SHA-1
	static let maximumBody = Int(UInt16.max) / block * block - 2 - trailerLength

	static func filler(forBody length: Int) -> Int {
		(block - (2 + length + trailerLength) % block) % block
	}

	static func trailer(sequence: UInt32, covering plaintext: Data) -> Data {
		var input = Data(capacity: 4 + plaintext.count)
		withUnsafeBytes(of: sequence.bigEndian) { input.append(contentsOf: $0) }
		input.append(plaintext)
		return Data(Insecure.SHA1.hash(data: input))
	}
}

/// Seals outgoing messages into records. Callers serialize: records only decrypt in order.
final class AppleRecordSealer: RecordSealer {
	private let cipher: AppleCBCStream
	private var sequence: UInt32 = 0

	init?(keys: AppleRecordKeys) {
		guard let cipher = AppleCBCStream(encrypt: true, keys: keys) else { return nil }
		self.cipher = cipher
	}

	func seal(_ message: Data) throws -> Data {
		var output = Data(capacity: message.count + 64)
		var offset = message.startIndex

		repeat {
			let length = min(AppleRecordFormat.maximumBody, message.endIndex - offset)
			let body = message.subdata(in: offset..<offset + length)

			var plaintext = Data(capacity: 2 + length + AppleRecordFormat.block + AppleRecordFormat.trailerLength)
			plaintext.append(UInt8(length >> 8))
			plaintext.append(UInt8(truncatingIfNeeded: length))
			plaintext.append(body)
			plaintext.append(Data(count: AppleRecordFormat.filler(forBody: length)))
			plaintext.append(AppleRecordFormat.trailer(sequence: sequence, covering: plaintext))
			sequence &+= 1

			let ciphertext = try cipher.update(plaintext)
			output.append(UInt8(ciphertext.count >> 8))
			output.append(UInt8(truncatingIfNeeded: ciphertext.count))
			output.append(ciphertext)

			offset += length
		} while offset < message.endIndex

		return output
	}
}

/// Opens incoming records. Single reader.
final class AppleRecordOpener {
	private let cipher: AppleCBCStream
	private var sequence: UInt32 = 0

	init?(keys: AppleRecordKeys) {
		guard let cipher = AppleCBCStream(encrypt: false, keys: keys) else { return nil }
		self.cipher = cipher
	}

	/// The body of one record, given its ciphertext (without the length prefix).
	func open(_ record: Data) throws -> Data {
		guard record.count % AppleRecordFormat.block == 0,
			  record.count >= AppleRecordFormat.block * 2 else {
			throw VNCError.protocol(.invalidData)
		}

		let clear = try cipher.update(record)
		let current = sequence
		sequence &+= 1

		let covered = clear.count - AppleRecordFormat.trailerLength
		let bodyLength = Int(clear[clear.startIndex]) << 8 | Int(clear[clear.startIndex + 1])

		guard bodyLength <= covered - 2,
			  AppleRecordFormat.trailer(sequence: current, covering: clear.prefix(covered)) == clear.suffix(AppleRecordFormat.trailerLength) else {
			throw VNCError.protocol(.invalidData)
		}

		return clear.subdata(in: clear.startIndex + 2..<clear.startIndex + 2 + bodyLength)
	}
}

extension AppleRecordOpener: RecordOpener {
	/// The SHA-1 trailer sits inside the ciphertext, so nothing follows a record.
	var trailerLength: Int { 0 }

	func open(lengthHeader: Data, record: Data) throws -> Data {
		try open(record)
	}
}
#endif
