import XCTest
@testable import RoyalVNCKit

final class AppleMediaVideoReceiverTests: XCTestCase {
	/// rootshell-vnc's captured vector (AppleMediaFeedbackTests): version 2, LTR-marked, 60 packets
	/// in the frame, frame sequence 0x77c0.
	func testMediaControlInfo() throws {
		let packet: [UInt8] = [0x90, 0x64, 0x30, 0x9f, 0, 0, 0, 0, 0x07, 0x0d, 0xfa, 0x0e,
							   0x93, 0x11, 0x00, 0x01, 0x00, 0x3c, 0x77, 0xc0]
		let info = try XCTUnwrap(AppleMediaVideoReceiver.mediaControlInfo(packet))
		XCTAssertTrue(info.ltr)
		XCTAssertEqual(info.totalPackets, 60)
		XCTAssertEqual(info.frameSequence, 0x77c0)
	}

	func testNoExtension() {
		let packet: [UInt8] = [0x80, 0x64, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0x40, 0x01]
		XCTAssertNil(AppleMediaVideoReceiver.mediaControlInfo(packet))
	}
}
