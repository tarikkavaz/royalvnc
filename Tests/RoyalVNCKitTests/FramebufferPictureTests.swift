import XCTest
@testable import RoyalVNCKit

/// Encodings that write the surface directly (Adaptive DCT) only call didUpdate(region:). The
/// framebuffer's picture must exist after that, or iOS (which draws cgImage) stays black.
final class FramebufferPictureTests: XCTestCase {
	func testDidUpdateMakesThePictureAvailable() throws {
		let framebuffer = try VNCFramebuffer(logger: VNCOSLogLogger(),
											 size: .init(width: 64, height: 32),
											 screens: [],
											 pixelFormat: .init(depth: 24, trueColor: true),
											 allocator: nil)

		XCTAssertNil(framebuffer.cgImage, "no picture before any update")

		framebuffer.didUpdate(region: framebuffer.fullRegion)

		XCTAssertNotNil(framebuffer.ciImage)
		XCTAssertNotNil(framebuffer.cgImage)
	}
}
