import XCTest
import CryptoSwift
@testable import RoyalVNCKit

final class MontgomeryModExpTests: XCTestCase {
	/// RFC 2409 Oakley group 2 (1024-bit MODP), the size Apple's Diffie-Hellman sign-in uses.
	private let prime1024 = Array(hex: "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF")

	private func reference(_ base: [UInt8], _ exponent: [UInt8], _ modulus: [UInt8]) -> [UInt8] {
		let result = BigUInteger(Data(base)).power(BigUInteger(Data(exponent)), modulus: BigUInteger(Data(modulus)))
		return [UInt8](result.serialize())
	}

	private func random(_ count: Int) -> [UInt8] {
		(0..<count).map { _ in UInt8.random(in: 0...255) }
	}

	func testMatchesCryptoSwiftFor1024BitDiffieHellman() {
		for _ in 0..<20 {
			var base = random(128)
			base[0] &= 0x7F // below the prime
			let exponent = random(128)
			XCTAssertEqual(MontgomeryModExp.power(base: base, exponent: exponent, modulus: prime1024),
						   reference(base, exponent, prime1024))
		}
	}

	func testGeneratorTwoAndEdgeCases() {
		let exponent = random(128)
		XCTAssertEqual(MontgomeryModExp.power(base: [2], exponent: exponent, modulus: prime1024),
					   reference([2], exponent, prime1024))
		XCTAssertEqual(MontgomeryModExp.power(base: [5], exponent: [], modulus: prime1024), [1])
		XCTAssertEqual(MontgomeryModExp.power(base: [], exponent: [3], modulus: prime1024), [])
		XCTAssertEqual(MontgomeryModExp.power(base: [7], exponent: [0, 0, 1], modulus: [13]), [7])
		XCTAssertNil(MontgomeryModExp.power(base: [3], exponent: [5], modulus: [10]))
	}

	func testRandomOddModuliOfOtherSizes() {
		for size in [8, 9, 31, 64, 256] {
			var modulus = random(size)
			modulus[0] |= 0x80
			modulus[size - 1] |= 1
			var base = random(size)
			base[0] &= 0x3F
			let exponent = random(size)
			XCTAssertEqual(MontgomeryModExp.power(base: base, exponent: exponent, modulus: modulus),
						   reference(base, exponent, modulus), "size \(size)")
		}
	}

	func testSpeed() {
		let base = random(127), exponent = random(128)
		let start = Date()
		for _ in 0..<10 { _ = MontgomeryModExp.power(base: base, exponent: exponent, modulus: prime1024) }
		let each = Date().timeIntervalSince(start) / 10
		print("Montgomery 1024-bit modexp: \(String(format: "%.2f", each * 1000)) ms")
		XCTAssertLessThan(each, 0.05)
	}
}
