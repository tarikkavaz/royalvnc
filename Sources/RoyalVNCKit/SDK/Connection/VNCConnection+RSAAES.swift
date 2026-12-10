#if canImport(Security) && canImport(CommonCrypto) && canImport(CryptoKit)
import Foundation
import Security
import CryptoKit

// RSA-AES security types (rfbproto "RSA-AES Security Type", TigerVNC's RA2 and RA2_256):
//
//     server: u32 bits, modulus, exponent          client: u32 bits, modulus, exponent
//     server: u16 length, RSA(client key, server random)
//     client: u16 length, RSA(server key, client random)
//     -- from here every message is an AES-EAX record (RA2RecordLayer.swift) --
//     server: hash of both key messages            client: hash of both key messages (reversed)
//     server: u8 subtype (1 username and password, 2 password)
//     client: u8 length, username, u8 length, password
//     server: SecurityResult (encrypted, like everything after it)
//
// RA2 uses 16-byte randoms, SHA-1 and AES-128; RA2_256 32-byte randoms, SHA-256 and AES-256
// (the key is the whole digest). Checked against TigerVNC 1.15 on 2026-12-10.

private enum RSAAES {
	static let minimumKeyBits = 1024
	static let maximumKeyBits = 8192
	static let clientKeyBits = 2048

	static let subtypeUsernamePassword: UInt8 = 1
	static let subtypePassword: UInt8 = 2
}

extension VNCConnection {
	func performRSAAESAuthentication(is256: Bool) async throws {
		let randomLength = is256 ? 32 : 16

		// Server key
		let serverBitsData = try await connection.readBuffered(length: 4)
		let serverBits = Int(serverBitsData.reduce(UInt32(0)) { $0 << 8 | UInt32($1) })

		guard (RSAAES.minimumKeyBits...RSAAES.maximumKeyBits).contains(serverBits) else {
			throw VNCError.authentication(.rsaAESHandshakeFailed(reason: "The server's RSA key has an unsupported size (\(serverBits) bits)."))
		}

		let serverKeyBytes = (serverBits + 7) / 8
		let serverModulus = try await connection.readBuffered(length: serverKeyBytes)
		let serverExponent = try await connection.readBuffered(length: serverKeyBytes)
		let serverKeyMessage = serverBitsData + serverModulus + serverExponent

		guard let serverKey = Self.rsaPublicKey(modulus: serverModulus, exponent: serverExponent) else {
			throw VNCError.authentication(.rsaAESHandshakeFailed(reason: "The server's RSA key could not be read."))
		}

		let fingerprint = Data(SHA256.hash(data: serverKeyMessage))
		logger.logDebug("RSA-AES server key: \(serverBits) bits, SHA-256 \(fingerprint.map { String(format: "%02x", $0) }.joined())")

		guard await askToTrustRSAAESServerKey(fingerprint: fingerprint) else {
			throw VNCError.authentication(.serverKeyNotTrusted)
		}

		// Client key
		guard let clientPrivateKey = Self.makeRSAPrivateKey(bits: RSAAES.clientKeyBits),
			  let clientPublicKey = SecKeyCopyPublicKey(clientPrivateKey),
			  let clientKeyMessage = Self.rfbKeyMessage(publicKey: clientPublicKey, bits: RSAAES.clientKeyBits) else {
			throw VNCError.authentication(.encryptionFailed)
		}

		try await connection.write(data: clientKeyMessage)

		// Randoms
		let serverRandomLengthData = try await connection.readBuffered(length: 2)
		let serverRandomLength = Int(serverRandomLengthData[serverRandomLengthData.startIndex]) << 8
			| Int(serverRandomLengthData[serverRandomLengthData.startIndex + 1])
		let encryptedServerRandom = try await connection.readBuffered(length: serverRandomLength)

		guard let serverRandom = Self.rsaDecrypt(encryptedServerRandom, privateKey: clientPrivateKey),
			  serverRandom.count == randomLength else {
			throw VNCError.authentication(.rsaAESHandshakeFailed(reason: "The server's random could not be decrypted."))
		}

		var clientRandom = Data(count: randomLength)
		let randomStatus = clientRandom.withUnsafeMutableBytes {
			SecRandomCopyBytes(kSecRandomDefault, randomLength, $0.baseAddress!)
		}

		guard randomStatus == errSecSuccess,
			  let encryptedClientRandom = Self.rsaEncrypt(clientRandom, publicKey: serverKey) else {
			throw VNCError.authentication(.encryptionFailed)
		}

		var clientRandomMessage = Data([UInt8(encryptedClientRandom.count >> 8), UInt8(truncatingIfNeeded: encryptedClientRandom.count)])
		clientRandomMessage.append(encryptedClientRandom)
		try await connection.write(data: clientRandomMessage)

		// Session keys, then records from here on
		// RA2 keeps the first 16 bytes of the SHA-1 digest (AES-128); RA2_256 the whole SHA-256 one.
		let keyLength = is256 ? 32 : 16
		let clientSessionKey = Self.digest(serverRandom + clientRandom, is256: is256).prefix(keyLength)
		let serverSessionKey = Self.digest(clientRandom + serverRandom, is256: is256).prefix(keyLength)

		guard connection.enableRA2RecordLayer(sendKey: clientSessionKey, receiveKey: serverSessionKey) else {
			throw VNCError.authentication(.encryptionFailed)
		}

		// Hashes prove both sides saw the same keys
		let expectedServerHash = Self.digest(serverKeyMessage + clientKeyMessage, is256: is256)
		let serverHash = try await connection.readBuffered(length: expectedServerHash.count)

		guard serverHash == expectedServerHash else {
			throw VNCError.authentication(.rsaAESHandshakeFailed(reason: "The server's key hash did not match."))
		}

		try await connection.write(data: Self.digest(clientKeyMessage + serverKeyMessage, is256: is256))

		// Credentials
		guard let subtype = try await connection.readBuffered(length: 1).first else {
			throw VNCError.protocol(.invalidData)
		}
		let username: String
		let password: String

		switch subtype {
			case RSAAES.subtypeUsernamePassword:
				let credential = try await askDelegateForUsernamePasswordCredential(authenticationType: .rsaAESUsernamePassword)
				username = credential.username
				password = credential.password
			case RSAAES.subtypePassword:
				let credential = try await askDelegateForPasswordCredential(authenticationType: .rsaAESPassword)
				username = ""
				password = credential.password
			default:
				throw VNCError.protocol(.invalidData)
		}

		let usernameBytes = Data(username.utf8)
		let passwordBytes = Data(password.utf8)

		guard usernameBytes.count <= 255, passwordBytes.count <= 255 else {
			throw VNCError.authentication(.rsaAESHandshakeFailed(reason: "The username or password is too long."))
		}

		var credentials = Data([UInt8(usernameBytes.count)])
		credentials.append(usernameBytes)
		credentials.append(UInt8(passwordBytes.count))
		credentials.append(passwordBytes)

		try await connection.write(data: credentials)

		logger.logDebug("RSA-AES handshake done (\(is256 ? "AES-256" : "AES-128")), credentials sent")
	}
}

private extension VNCConnection {
	func askToTrustRSAAESServerKey(fingerprint: Data) async -> Bool {
		guard let handler = rsaAESServerKeyTrustHandler else { return true }

		return await withCheckedContinuation { continuation in
			handler(self, fingerprint) { trusted in
				continuation.resume(returning: trusted)
			}
		}
	}

	static func digest(_ data: Data, is256: Bool) -> Data {
		is256 ? Data(SHA256.hash(data: data)) : Data(Insecure.SHA1.hash(data: data))
	}

	// MARK: RSA through Security.framework

	static func makeRSAPrivateKey(bits: Int) -> SecKey? {
		let attributes: [CFString: Any] = [
			kSecAttrKeyType: kSecAttrKeyTypeRSA,
			kSecAttrKeySizeInBits: bits
		]

		return SecKeyCreateRandomKey(attributes as CFDictionary, nil)
	}

	static func rsaPublicKey(modulus: Data, exponent: Data) -> SecKey? {
		let der = DER.sequence(DER.integer(modulus) + DER.integer(exponent))
		let attributes: [CFString: Any] = [
			kSecAttrKeyType: kSecAttrKeyTypeRSA,
			kSecAttrKeyClass: kSecAttrKeyClassPublic
		]

		return SecKeyCreateWithData(der as CFData, attributes as CFDictionary, nil)
	}

	/// u32 bits, then modulus and exponent as big-endian numbers of the key's byte length.
	static func rfbKeyMessage(publicKey: SecKey, bits: Int) -> Data? {
		guard let der = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
			  let (modulus, exponent) = DER.rsaPublicKeyNumbers(der) else {
			return nil
		}

		let length = (bits + 7) / 8

		guard modulus.count <= length, exponent.count <= length else { return nil }

		var message = Data()
		withUnsafeBytes(of: UInt32(bits).bigEndian) { message.append(contentsOf: $0) }
		message.append(Data(count: length - modulus.count))
		message.append(modulus)
		message.append(Data(count: length - exponent.count))
		message.append(exponent)

		return message
	}

	static func rsaEncrypt(_ data: Data, publicKey: SecKey) -> Data? {
		SecKeyCreateEncryptedData(publicKey, .rsaEncryptionPKCS1, data as CFData, nil) as Data?
	}

	static func rsaDecrypt(_ data: Data, privateKey: SecKey) -> Data? {
		SecKeyCreateDecryptedData(privateKey, .rsaEncryptionPKCS1, data as CFData, nil) as Data?
	}
}

/// Just enough DER for PKCS#1 RSAPublicKey: SEQUENCE { INTEGER modulus, INTEGER exponent }.
private enum DER {
	static func length(_ count: Int) -> Data {
		guard count >= 0x80 else { return Data([UInt8(count)]) }

		var bytes = [UInt8]()
		var remaining = count

		while remaining > 0 {
			bytes.insert(UInt8(truncatingIfNeeded: remaining), at: 0)
			remaining >>= 8
		}

		return Data([0x80 | UInt8(bytes.count)] + bytes)
	}

	static func integer(_ bigEndian: Data) -> Data {
		var value = Data(bigEndian.drop { $0 == 0 })

		if value.isEmpty || value[value.startIndex] & 0x80 != 0 {
			value.insert(0, at: value.startIndex)
		}

		return Data([0x02]) + length(value.count) + value
	}

	static func sequence(_ content: Data) -> Data {
		Data([0x30]) + length(content.count) + content
	}

	/// Modulus and exponent without leading zeros.
	static func rsaPublicKeyNumbers(_ der: Data) -> (Data, Data)? {
		var reader = Reader(bytes: [UInt8](der))

		guard reader.readTag(0x30) != nil,
			  let modulus = reader.readTag(0x02),
			  let exponent = reader.readTag(0x02) else {
			return nil
		}

		return (Data(modulus.drop { $0 == 0 }), Data(exponent.drop { $0 == 0 }))
	}

	struct Reader {
		let bytes: [UInt8]
		var offset = 0

		/// Reads a tag and its length. A SEQUENCE is entered (its content is read next); other
		/// values are returned and skipped.
		mutating func readTag(_ tag: UInt8) -> [UInt8]? {
			guard offset < bytes.count, bytes[offset] == tag else { return nil }

			offset += 1

			guard let count = readLength(), offset + count <= bytes.count else { return nil }

			if tag == 0x30 { return [] }

			let value = Array(bytes[offset..<offset + count])
			offset += count

			return value
		}

		private mutating func readLength() -> Int? {
			guard offset < bytes.count else { return nil }

			let first = bytes[offset]
			offset += 1

			guard first & 0x80 != 0 else { return Int(first) }

			let byteCount = Int(first & 0x7f)

			guard byteCount <= 4, offset + byteCount <= bytes.count else { return nil }

			var count = 0

			for _ in 0..<byteCount {
				count = count << 8 | Int(bytes[offset])
				offset += 1
			}

			return count
		}
	}
}
#endif
