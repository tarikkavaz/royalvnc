#if canImport(CommonCrypto) && canImport(CryptoKit)
import Foundation
import CommonCrypto

// The RSA-AES (RA2) record layer from rfbproto, as TigerVNC speaks it. Once the RSA exchange has
// produced a key per direction, every message in both directions travels in records:
//
//     u16 length || AES-EAX ciphertext (length bytes) || 16-byte tag
//
// The length prefix is the associated data. The nonce is a 16-byte little-endian message counter
// that starts at 0 and counts separately per direction (checked against TigerVNC 1.15, 2026-12-10).
// RA2 uses AES-128 keys, RA2_256 AES-256 keys.

enum RA2RecordFormat {
	static let tagLength = 16
	static let block = kCCBlockSizeAES128

	/// Bodies are split to stay within the u16 length; TigerVNC's own records are smaller still.
	static let maximumBody = 8192
}

/// AES-EAX (Bellare, Rogaway, Wagner) on top of CommonCrypto: CTR for the data and a CBC pass for
/// each CMAC, so large framebuffer records stay fast.
struct RA2EAX {
	private let key: Data
	private let k1: Data
	private let k2: Data

	init?(key: Data) {
		guard key.count == kCCKeySizeAES128 || key.count == kCCKeySizeAES256,
			  let l = Self.cbcEncrypt(Data(count: RA2RecordFormat.block), key: key) else {
			return nil
		}

		self.key = key
		k1 = Self.double(l)
		k2 = Self.double(k1)
	}

	func seal(nonce: Data, header: Data, plaintext: Data) throws -> (ciphertext: Data, tag: Data) {
		let n = try omac(0, nonce)
		let h = try omac(1, header)
		let ciphertext = try ctr(iv: n, plaintext)
		let c = try omac(2, ciphertext)

		return (ciphertext, Self.xor(Self.xor(n, h), c))
	}

	func open(nonce: Data, header: Data, ciphertext: Data, tag: Data) throws -> Data {
		let n = try omac(0, nonce)
		let h = try omac(1, header)
		let c = try omac(2, ciphertext)

		guard Self.constantTimeEqual(Self.xor(Self.xor(n, h), c), tag) else {
			throw VNCError.protocol(.invalidData)
		}

		return try ctr(iv: n, ciphertext)
	}

	// MARK: CMAC with a tweak block in front (OMAC^t)

	private func omac(_ tweak: UInt8, _ data: Data) throws -> Data {
		var message = Data(count: RA2RecordFormat.block - 1)
		message.append(tweak)
		message.append(data)

		let block = RA2RecordFormat.block
		let isComplete = message.count % block == 0
		let lastStart = isComplete ? message.count - block : message.count - message.count % block

		var last = Data(message[lastStart...])

		if isComplete {
			last = Self.xor(last, k1)
		} else {
			last.append(0x80)
			last.append(Data(count: block - last.count))
			last = Self.xor(last, k2)
		}

		message.replaceSubrange(lastStart..., with: last)

		guard let encrypted = Self.cbcEncrypt(message, key: key) else {
			throw VNCError.authentication(.encryptionFailed)
		}

		return Data(encrypted.suffix(block))
	}

	// MARK: Primitives

	private func ctr(iv: Data, _ input: Data) throws -> Data {
		var cryptor: CCCryptorRef?

		let status = key.withUnsafeBytes { keyBytes in
			iv.withUnsafeBytes { ivBytes in
				CCCryptorCreateWithMode(CCOperation(kCCEncrypt), CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES),
										CCPadding(ccNoPadding), ivBytes.baseAddress,
										keyBytes.baseAddress, key.count, nil, 0, 0,
										CCModeOptions(kCCModeOptionCTR_BE), &cryptor)
			}
		}

		guard status == kCCSuccess, let cryptor else {
			throw VNCError.authentication(.encryptionFailed)
		}

		defer { CCCryptorRelease(cryptor) }

		guard !input.isEmpty else { return Data() }

		var output = Data(count: input.count)
		var moved = 0

		let updateStatus = output.withUnsafeMutableBytes { outputBytes in
			input.withUnsafeBytes { inputBytes in
				CCCryptorUpdate(cryptor, inputBytes.baseAddress, input.count,
								outputBytes.baseAddress, outputBytes.count, &moved)
			}
		}

		guard updateStatus == kCCSuccess, moved == input.count else {
			throw VNCError.authentication(.encryptionFailed)
		}

		return output
	}

	/// AES-CBC with a zero IV and no padding; the input is a whole number of blocks.
	private static func cbcEncrypt(_ input: Data, key: Data) -> Data? {
		var output = Data(count: input.count)
		var moved = 0
		let iv = Data(count: RA2RecordFormat.block)

		let status = output.withUnsafeMutableBytes { outputBytes in
			input.withUnsafeBytes { inputBytes in
				key.withUnsafeBytes { keyBytes in
					iv.withUnsafeBytes { ivBytes in
						CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), 0,
								keyBytes.baseAddress, key.count, ivBytes.baseAddress,
								inputBytes.baseAddress, input.count,
								outputBytes.baseAddress, outputBytes.count, &moved)
					}
				}
			}
		}

		return status == kCCSuccess && moved == input.count ? output : nil
	}

	/// Doubling in GF(2^128), for the CMAC subkeys.
	private static func double(_ block: Data) -> Data {
		var bytes = [UInt8](block)
		let carry = bytes[0] & 0x80

		for index in 0..<bytes.count {
			let next = index + 1 < bytes.count ? bytes[index + 1] >> 7 : 0
			bytes[index] = bytes[index] << 1 | next
		}

		if carry != 0 {
			bytes[bytes.count - 1] ^= 0x87
		}

		return Data(bytes)
	}

	private static func xor(_ a: Data, _ b: Data) -> Data {
		Data(zip(a, b).map { $0 ^ $1 })
	}

	private static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
		guard a.count == b.count else { return false }

		return zip(a, b).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
	}
}

/// The 16-byte little-endian message counter used as the EAX nonce.
private func ra2Nonce(_ counter: UInt64) -> Data {
	var nonce = Data(count: 16)
	withUnsafeBytes(of: counter.littleEndian) { nonce.replaceSubrange(0..<8, with: $0) }
	return nonce
}

/// Seals outgoing messages into records. Callers serialize: records only open in order.
final class RA2RecordSealer: RecordSealer {
	private let eax: RA2EAX
	private var counter: UInt64 = 0

	init?(key: Data) {
		guard let eax = RA2EAX(key: key) else { return nil }
		self.eax = eax
	}

	func seal(_ message: Data) throws -> Data {
		var output = Data(capacity: message.count + 32)
		var offset = message.startIndex

		repeat {
			let length = min(RA2RecordFormat.maximumBody, message.endIndex - offset)
			let header = Data([UInt8(length >> 8), UInt8(truncatingIfNeeded: length)])
			let sealed = try eax.seal(nonce: ra2Nonce(counter),
									  header: header,
									  plaintext: message.subdata(in: offset..<offset + length))
			counter &+= 1

			output.append(header)
			output.append(sealed.ciphertext)
			output.append(sealed.tag)

			offset += length
		} while offset < message.endIndex

		return output
	}
}

/// Opens incoming records. Single reader.
final class RA2RecordOpener: RecordOpener {
	private let eax: RA2EAX
	private var counter: UInt64 = 0

	let trailerLength = RA2RecordFormat.tagLength

	init?(key: Data) {
		guard let eax = RA2EAX(key: key) else { return nil }
		self.eax = eax
	}

	func open(lengthHeader: Data, record: Data) throws -> Data {
		guard record.count >= RA2RecordFormat.tagLength else {
			throw VNCError.protocol(.invalidData)
		}

		let ciphertext = Data(record.dropLast(RA2RecordFormat.tagLength))
		let tag = Data(record.suffix(RA2RecordFormat.tagLength))
		let plaintext = try eax.open(nonce: ra2Nonce(counter), header: lengthHeader, ciphertext: ciphertext, tag: tag)
		counter &+= 1

		return plaintext
	}
}
#endif
