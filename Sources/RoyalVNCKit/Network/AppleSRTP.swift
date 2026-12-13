#if canImport(CommonCrypto)
import CommonCrypto
import Foundation

/// Receive-side SRTP for Apple's High Performance media: AES_256_CM_HMAC_SHA1_80 (RFC 3711 with
/// RFC 6188's 256-bit key). A 46-byte media key is a 32-byte master key and a 14-byte master salt.
/// Ported from rootshell-vnc (MIT, Sources/RFBTransport/Crypto/AppleSRTPContext.swift at ab8403d).
/// Used from one queue only.
final class AppleSRTPContext {
	enum Failure: Error {
		case invalidKey
		case malformed
		case authentication
		case crypto(Int32)
	}

	private struct SourceState {
		var rolloverCounter: UInt32 = 0
		var highestSequence: UInt16?
	}

	private static let tagLength = 10

	private var hmacTemplate = CCHmacContext()
	private let salt: [UInt8]
	private var cryptor: CCCryptorRef?
	private var sources: [UInt32: SourceState] = [:]

	init(mediaKey: Data) throws {
		guard mediaKey.count >= 46 else { throw Failure.invalidKey }

		let masterKey = Data(mediaKey.prefix(32))
		let masterSalt = Data(mediaKey.dropFirst(32).prefix(14))
		let encryptionKey = try Self.deriveSessionKey(masterKey: masterKey, masterSalt: masterSalt, label: 0, length: 32)
		let authenticationKey = try Self.deriveSessionKey(masterKey: masterKey, masterSalt: masterSalt, label: 1, length: 20)
		salt = [UInt8](try Self.deriveSessionKey(masterKey: masterKey, masterSalt: masterSalt, label: 2, length: 14))

		authenticationKey.withUnsafeBytes {
			CCHmacInit(&hmacTemplate, CCHmacAlgorithm(kCCHmacAlgSHA1), $0.baseAddress, authenticationKey.count)
		}

		let zeroIV = [UInt8](repeating: 0, count: kCCBlockSizeAES128)
		var cryptorRef: CCCryptorRef?
		let status = zeroIV.withUnsafeBytes { iv in
			encryptionKey.withUnsafeBytes { key in
				CCCryptorCreateWithMode(CCOperation(kCCEncrypt), CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES),
										CCPadding(ccNoPadding), iv.baseAddress, key.baseAddress, key.count,
										nil, 0, 0, CCModeOptions(kCCModeOptionCTR_BE), &cryptorRef)
			}
		}

		guard status == kCCSuccess, let cryptorRef else { throw Failure.crypto(status) }
		cryptor = cryptorRef
	}

	deinit {
		if let cryptor { CCCryptorRelease(cryptor) }
	}

	/// The RTP packet with its payload decrypted and the tag removed.
	func unprotect(_ packet: Data) throws -> Data {
		let bytes = [UInt8](packet)
		let total = bytes.count

		guard total >= 12 + Self.tagLength, bytes[0] >> 6 == 2 else { throw Failure.malformed }

		let sequence = UInt16(bytes[2]) << 8 | UInt16(bytes[3])
		let ssrc = bytes[8..<12].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
		var state = sources[ssrc] ?? SourceState()
		let rolloverCounter = Self.estimatedRolloverCounter(sequence: sequence, state: state)
		let authenticated = total - Self.tagLength

		// HMAC-SHA1 over the packet and the rollover counter; the first 10 bytes are the tag.
		var context = hmacTemplate
		CCHmacUpdate(&context, bytes, authenticated)
		var counterBE = rolloverCounter.bigEndian
		withUnsafeBytes(of: &counterBE) { CCHmacUpdate(&context, $0.baseAddress, 4) }
		var mac = [UInt8](repeating: 0, count: 20)
		CCHmacFinal(&context, &mac)

		var difference: UInt8 = 0
		for index in 0..<Self.tagLength {
			difference |= mac[index] ^ bytes[authenticated + index]
		}

		guard difference == 0 else { throw Failure.authentication }

		let headerLength = try Self.payloadOffset(bytes, total: total)
		guard headerLength <= authenticated else { throw Failure.malformed }

		var output = Array(bytes[0..<authenticated])
		let payloadCount = authenticated - headerLength

		if payloadCount > 0, let cryptor {
			// AES-CM: AES-CTR from IV = salt ^ (SSRC << 64) ^ (index << 16).
			let index = (UInt64(rolloverCounter) << 16) | UInt64(sequence)
			var iv = salt + [0, 0]
			for shift in 0..<4 { iv[4 + shift] ^= UInt8((ssrc >> (24 - 8 * shift)) & 0xff) }
			for shift in 0..<6 { iv[8 + shift] ^= UInt8((index >> (40 - 8 * shift)) & 0xff) }

			let reset = CCCryptorReset(cryptor, iv)
			guard reset == kCCSuccess else { throw Failure.crypto(reset) }

			var moved = 0
			let status = bytes.withUnsafeBufferPointer { source in
				output.withUnsafeMutableBufferPointer { target in
					CCCryptorUpdate(cryptor, source.baseAddress! + headerLength, payloadCount,
									target.baseAddress! + headerLength, payloadCount, &moved)
				}
			}
			guard status == kCCSuccess, moved == payloadCount else { throw Failure.crypto(status) }
		}

		// RFC 3711 rollover tracking.
		if let highest = state.highestSequence, highest > 0xf000, sequence < 0x0fff,
		   rolloverCounter == state.rolloverCounter &+ 1 {
			state.rolloverCounter = rolloverCounter
		}

		if let highest = state.highestSequence {
			let distance = sequence &- highest
			if distance != 0, distance < 0x8000 { state.highestSequence = sequence }
		} else {
			state.highestSequence = sequence
		}

		sources[ssrc] = state
		return Data(output)
	}

	private static func estimatedRolloverCounter(sequence: UInt16, state: SourceState) -> UInt32 {
		guard let highest = state.highestSequence else { return state.rolloverCounter }

		let maximum = Int64(highest)
		let current = Int64(sequence)
		let counter = Int64(state.rolloverCounter)

		if maximum < 0x8000 {
			return current - maximum > 0x8000 && counter > 0 ? UInt32(counter - 1) : state.rolloverCounter
		}

		return maximum - current > 0x8000 ? UInt32(min(counter + 1, Int64(UInt32.max))) : state.rolloverCounter
	}

	static func payloadOffset(_ bytes: [UInt8], total: Int) throws -> Int {
		var offset = 12 + Int(bytes[0] & 0x0f) * 4
		guard offset <= total else { throw Failure.malformed }

		if bytes[0] & 0x10 != 0 {
			guard offset + 4 <= total else { throw Failure.malformed }
			offset += 4 + (Int(bytes[offset + 2]) << 8 | Int(bytes[offset + 3])) * 4
			guard offset <= total else { throw Failure.malformed }
		}

		return offset
	}

	/// RFC 3711 key derivation: AES(masterKey, (label << 48 ^ salt) << 16 | counter), key derivation
	/// rate 0.
	static func deriveSessionKey(masterKey: Data, masterSalt: Data, label: UInt8, length: Int) throws -> Data {
		var input = [UInt8](repeating: 0, count: 16)
		input[7] = label
		for (index, byte) in masterSalt.enumerated() { input[index] ^= byte }

		var output = Data()
		var counter: UInt16 = 0

		while output.count < length {
			var block = input
			block[14] = UInt8(counter >> 8)
			block[15] = UInt8(counter & 0xff)

			var encrypted = [UInt8](repeating: 0, count: 16)
			var written = 0
			let status = masterKey.withUnsafeBytes { key in
				CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
						key.baseAddress, key.count, nil, block, 16, &encrypted, 16, &written)
			}
			guard status == kCCSuccess, written == 16 else { throw Failure.crypto(status) }

			output.append(contentsOf: encrypted)
			counter &+= 1
		}

		return output.prefix(length)
	}
}

/// Send-side SRTCP (RFC 3711 section 3.4) for the viewer's feedback, such as keyframe requests.
/// Same suite as AppleSRTPContext, with the SRTCP labels 3, 4 and 5. Port of rootshell-vnc's
/// AppleSRTCPContext.protect (MIT, ab8403d). Used from one queue only.
final class AppleSRTCPSender {
	private static let tagLength = 10

	private var hmacTemplate = CCHmacContext()
	private let salt: [UInt8]
	private var cryptor: CCCryptorRef?
	private var index: UInt32 = 0

	init(mediaKey: Data) throws {
		guard mediaKey.count >= 46 else { throw AppleSRTPContext.Failure.invalidKey }

		let masterKey = Data(mediaKey.prefix(32))
		let masterSalt = Data(mediaKey.dropFirst(32).prefix(14))
		let encryptionKey = try AppleSRTPContext.deriveSessionKey(masterKey: masterKey, masterSalt: masterSalt, label: 3, length: 32)
		let authenticationKey = try AppleSRTPContext.deriveSessionKey(masterKey: masterKey, masterSalt: masterSalt, label: 4, length: 20)
		salt = [UInt8](try AppleSRTPContext.deriveSessionKey(masterKey: masterKey, masterSalt: masterSalt, label: 5, length: 14))

		authenticationKey.withUnsafeBytes {
			CCHmacInit(&hmacTemplate, CCHmacAlgorithm(kCCHmacAlgSHA1), $0.baseAddress, authenticationKey.count)
		}

		let zeroIV = [UInt8](repeating: 0, count: kCCBlockSizeAES128)
		var cryptorRef: CCCryptorRef?
		let status = zeroIV.withUnsafeBytes { iv in
			encryptionKey.withUnsafeBytes { key in
				CCCryptorCreateWithMode(CCOperation(kCCEncrypt), CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES),
										CCPadding(ccNoPadding), iv.baseAddress, key.baseAddress, key.count,
										nil, 0, 0, CCModeOptions(kCCModeOptionCTR_BE), &cryptorRef)
			}
		}

		guard status == kCCSuccess, let cryptorRef else { throw AppleSRTPContext.Failure.crypto(status) }
		cryptor = cryptorRef
	}

	deinit {
		if let cryptor { CCCryptorRelease(cryptor) }
	}

	/// The first 8 bytes stay in clear; the rest is encrypted, then the E flag with the index and
	/// the tag follow.
	func protect(_ rtcp: Data, senderSSRC: UInt32) throws -> Data {
		let bytes = [UInt8](rtcp)
		guard bytes.count >= 8, let cryptor else { throw AppleSRTPContext.Failure.malformed }

		index = (index + 1) & 0x7fff_ffff

		var output = Array(bytes[0..<8])
		let body = Array(bytes[8...])

		if !body.isEmpty {
			var iv = salt + [0, 0]
			for shift in 0..<4 { iv[4 + shift] ^= UInt8((senderSSRC >> (24 - 8 * shift)) & 0xff) }
			for shift in 0..<4 { iv[10 + shift] ^= UInt8((index >> (24 - 8 * shift)) & 0xff) }

			let reset = CCCryptorReset(cryptor, iv)
			guard reset == kCCSuccess else { throw AppleSRTPContext.Failure.crypto(reset) }

			var encrypted = [UInt8](repeating: 0, count: body.count)
			var moved = 0
			let status = CCCryptorUpdate(cryptor, body, body.count, &encrypted, encrypted.count, &moved)
			guard status == kCCSuccess, moved == body.count else { throw AppleSRTPContext.Failure.crypto(status) }
			output += encrypted
		}

		let word = index | 0x8000_0000
		output += [UInt8(word >> 24), UInt8((word >> 16) & 0xff), UInt8((word >> 8) & 0xff), UInt8(word & 0xff)]

		var context = hmacTemplate
		CCHmacUpdate(&context, output, output.count)
		var mac = [UInt8](repeating: 0, count: 20)
		CCHmacFinal(&context, &mac)
		output += mac.prefix(Self.tagLength)

		return Data(output)
	}
}
#endif
