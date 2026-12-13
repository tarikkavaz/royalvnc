#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

import CoreGraphics

// Subspace: Apple's Adaptive DCT (encoding 1011), the picture format a Mac's Screen Sharing uses
// in its standard (adaptive) mode, and what makes Screens look smooth. The decoder comes from
// rootshell-vnc (MIT, see Sources/AppleDCT/LICENSE-rootshell-vnc); this file connects it to
// RoyalVNCKit's framebuffer.

/// The rectangle the decoder draws into, in framebuffer pixels (rootshell's FramebufferRect).
struct AppleDCTRect {
	let x: UInt16
	let y: UInt16
	let width: UInt16
	let height: UInt16
}

/// A 32-bit BGRA pixel buffer for the decoder (rootshell's Framebuffer). RoyalVNCKit's internal
/// surface already stores blue, green, red, alpha in that byte order.
struct AppleDCTSurface {
	let base: UnsafeMutableRawPointer
	let width: Int
	let height: Int
	let bytesPerRow: Int
	let bytesPerPixel = 4

	func withUnsafeMutablePixelBytes<Result>(
		_ body: (UnsafeMutableRawPointer, Int, Int, Int, Int) throws -> Result
	) rethrows -> Result {
		try body(base, width, height, bytesPerRow, bytesPerPixel)
	}
}

extension VNCProtocol {
	/// Framed as a big-endian u32 byte count and one self-typed message: 0 image commands,
	/// 1 refinement, 2 quantization tables (sent as a 0x0 rectangle). Later messages refer to tiles
	/// of earlier ones, so one decoder lives for the whole connection.
	final class AppleAdaptiveDCTEncoding: VNCFrameEncoding, @unchecked Sendable {
		static let type = VNCEncodingType(Int32(1011))

		let encodingType = AppleAdaptiveDCTEncoding.type

		/// A full-screen picture is well below this; anything larger means the stream is broken.
		private static let maximumMessageLength = 64 * 1024 * 1024

		private let decoder = AppleAdaptiveDCTDecoder()

		func decodeRectangle(_ rectangle: VNCProtocol.Rectangle,
							 framebuffer: VNCFramebuffer,
							 connection: NetworkConnectionReading,
							 logger: VNCLogger) async throws {
			let length = try await connection.readUInt32()

			guard length <= Self.maximumMessageLength else {
				throw VNCError.protocol(.frameDecode(encodingType: encodingType,
													 underlyingError: AppleAdaptiveDCTError.malformed("Apple DCT message of \(length) bytes")))
			}

			var payload = Data(capacity: 4 + Int(length))
			payload.append(length, bigEndian: true)

			if length > 0 {
				payload.append(try await connection.readBuffered(length: Int(length)))
			}

			let rect = AppleDCTRect(x: rectangle.xPosition, y: rectangle.yPosition,
									width: rectangle.width, height: rectangle.height)

			let surface = AppleDCTSurface(base: framebuffer.surfaceAddress,
										  width: Int(framebuffer.size.width),
										  height: Int(framebuffer.size.height),
										  bytesPerRow: framebuffer.destinationProperties.bytesPerRow)

			let changed: CGRect?

			framebuffer.allocator.lockReadWrite()

			do {
				changed = try decoder.render(rect: rect, payload: payload, to: surface)
			} catch {
				framebuffer.allocator.unlockReadWrite()
				throw VNCError.protocol(.frameDecode(encodingType: encodingType, underlyingError: error))
			}

			framebuffer.allocator.unlockReadWrite()

			guard let changed, !changed.isEmpty else { return }

			let region = VNCRegion(location: .init(x: UInt16(changed.minX), y: UInt16(changed.minY)),
								   size: .init(width: UInt16(changed.width), height: UInt16(changed.height)))

			framebuffer.didUpdate(region: region)
		}
	}
}
