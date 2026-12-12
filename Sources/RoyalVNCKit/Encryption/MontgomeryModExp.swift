#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// Subspace: modular exponentiation for an odd modulus with Montgomery multiplication on 64-bit
/// limbs. CryptoSwift's BigUInt took about 0.45 s per 1024-bit exponentiation in a release build,
/// which made Apple's Diffie-Hellman sign-in (two of them) the slowest step of connecting to a Mac.
/// This takes a few milliseconds. Not constant time, like the code it replaces.
enum MontgomeryModExp {
	/// `base ^ exponent mod modulus`, all big-endian. Returns the minimal big-endian bytes (no
	/// leading zeros, empty for zero), or nil for an even or zero modulus or a base not below it.
	static func power(base: [UInt8], exponent: [UInt8], modulus: [UInt8]) -> [UInt8]? {
		let m = limbs(modulus)
		let n = m.count

		guard n > 0, m[0] & 1 == 1 else { return nil }

		var a = limbs(base)

		guard a.count <= n else { return nil }

		a += [UInt64](repeating: 0, count: n - a.count)

		guard compare(a, m) < 0 else { return nil }

		let mInverse = negativeInverse(m[0])

		// R = 2^(64n). oneM = R mod m (1 in Montgomery form), rSquared = R^2 mod m.
		var oneM = [UInt64](repeating: 0, count: n)
		oneM[0] = 1

		for _ in 0..<(64 * n) { doubleMod(&oneM, m) }

		var rSquared = oneM

		for _ in 0..<(64 * n) { doubleMod(&rSquared, m) }

		let aM = multiply(a, rSquared, m, mInverse)
		var x = oneM

		for byte in exponent {
			for bit in (0..<8).reversed() {
				x = multiply(x, x, m, mInverse)

				if (byte >> UInt8(bit)) & 1 == 1 {
					x = multiply(x, aM, m, mInverse)
				}
			}
		}

		var one = [UInt64](repeating: 0, count: n)
		one[0] = 1

		return bytes(multiply(x, one, m, mInverse))
	}

	// MARK: Limbs

	/// Big-endian bytes to little-endian 64-bit limbs, without leading zero limbs.
	static func limbs(_ bytes: [UInt8]) -> [UInt64] {
		var result = [UInt64](repeating: 0, count: (bytes.count + 7) / 8)

		for (index, byte) in bytes.reversed().enumerated() {
			result[index / 8] |= UInt64(byte) << UInt64(8 * (index % 8))
		}

		while let last = result.last, last == 0 { result.removeLast() }

		return result
	}

	/// Little-endian limbs to minimal big-endian bytes.
	static func bytes(_ limbs: [UInt64]) -> [UInt8] {
		var result = [UInt8]()
		result.reserveCapacity(limbs.count * 8)

		for limb in limbs.reversed() {
			for shift in stride(from: 56, through: 0, by: -8) {
				result.append(UInt8(truncatingIfNeeded: limb >> UInt64(shift)))
			}
		}

		let firstNonZero = result.firstIndex { $0 != 0 } ?? result.count

		return Array(result[firstNonZero...])
	}

	// MARK: Arithmetic

	/// -m0^-1 mod 2^64 (Newton's iteration; m0 odd).
	static func negativeInverse(_ m0: UInt64) -> UInt64 {
		var inverse: UInt64 = 1

		for _ in 0..<6 { inverse = inverse &* (2 &- m0 &* inverse) }

		return 0 &- inverse
	}

	/// a * b + c + d as (low, high); never overflows 128 bits.
	@inline(__always)
	static func multiplyAdd(_ a: UInt64, _ b: UInt64, _ c: UInt64, _ d: UInt64) -> (low: UInt64, high: UInt64) {
		var (high, low) = a.multipliedFullWidth(by: b)
		var overflow: Bool

		(low, overflow) = low.addingReportingOverflow(c)
		if overflow { high &+= 1 }

		(low, overflow) = low.addingReportingOverflow(d)
		if overflow { high &+= 1 }

		return (low, high)
	}

	/// Montgomery product a * b * R^-1 mod m (CIOS), for a, b < m.
	static func multiply(_ a: [UInt64], _ b: [UInt64], _ m: [UInt64], _ mInverse: UInt64) -> [UInt64] {
		let n = m.count
		var t = [UInt64](repeating: 0, count: n + 2)

		for i in 0..<n {
			var carry: UInt64 = 0

			for j in 0..<n {
				(t[j], carry) = multiplyAdd(a[j], b[i], t[j], carry)
			}

			var overflow: Bool
			(t[n], overflow) = t[n].addingReportingOverflow(carry)
			t[n + 1] = overflow ? 1 : 0

			let factor = t[0] &* mInverse
			(_, carry) = multiplyAdd(factor, m[0], t[0], 0)

			for j in 1..<n {
				(t[j - 1], carry) = multiplyAdd(factor, m[j], t[j], carry)
			}

			(t[n - 1], overflow) = t[n].addingReportingOverflow(carry)
			t[n] = t[n + 1] &+ (overflow ? 1 : 0)
		}

		var result = Array(t[0..<n])

		if t[n] != 0 || compare(result, m) >= 0 {
			subtract(&result, m)
		}

		return result
	}

	/// value = 2 * value mod m, for value < m.
	static func doubleMod(_ value: inout [UInt64], _ m: [UInt64]) {
		var carry: UInt64 = 0

		for index in value.indices {
			let next = value[index] >> 63
			value[index] = (value[index] << 1) | carry
			carry = next
		}

		if carry != 0 || compare(value, m) >= 0 {
			subtract(&value, m)
		}
	}

	/// value -= m, modulo 2^(64n) (the caller knows the true result is below m).
	static func subtract(_ value: inout [UInt64], _ m: [UInt64]) {
		var borrow = false

		for index in value.indices {
			let (first, overflowA) = value[index].subtractingReportingOverflow(m[index])
			let (second, overflowB) = first.subtractingReportingOverflow(borrow ? 1 : 0)
			value[index] = second
			borrow = overflowA || overflowB
		}
	}

	/// Compares equal-length little-endian limbs.
	static func compare(_ a: [UInt64], _ b: [UInt64]) -> Int {
		for index in stride(from: a.count - 1, through: 0, by: -1) where a[index] != b[index] {
			return a[index] < b[index] ? -1 : 1
		}

		return 0
	}
}
