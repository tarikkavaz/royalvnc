import XCTest
@testable import RoyalVNCKit

final class AppleMediaNegotiationTests: XCTestCase {
	private func uint16(_ data: Data, _ offset: Int) -> Int {
		Int(data[data.startIndex + offset]) << 8 | Int(data[data.startIndex + offset + 1])
	}

	/// The 0x1c layout rootshell-vnc sends: header, UUID, audio keys at 0x24 and 0x52, the audio
	/// offer at 0x80, then the video keys and offer.
	func testMediaConfigurationLayout() throws {
		let (message, keys, _) = try VNCConnection.appleMediaConfiguration(width: 1920, height: 1080)

		XCTAssertEqual(message[0], 0x1c)
		XCTAssertEqual(uint16(message, 2), message.count - 4)
		XCTAssertEqual(uint16(message, 4), 3)
		XCTAssertEqual(message[6...9].map { $0 }, [0, 0, 0, 1]) // 60 fps for one screen, server cursor

		let audioLength = uint16(message, 10)
		let videoLength = uint16(message, 12)
		XCTAssertEqual(uint16(message, 14), 0)
		XCTAssertEqual(message.count, 0xdc + audioLength + videoLength)

		XCTAssertEqual(keys.count, 4)
		XCTAssertTrue(keys.allSatisfy { $0.count == 46 })
		XCTAssertEqual(message[0x24..<0x52], keys[0])
		XCTAssertEqual(message[0x52..<0x80], keys[1])
		XCTAssertEqual(message[(0x80 + audioLength)..<(0x80 + audioLength + 46)], keys[2])

		let audio = message[0x80..<(0x80 + audioLength)]
		let video = message[(0xdc + audioLength)...]
		let audioPlist = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(audio), format: nil) as? [String: Any])
		let videoPlist = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(video), format: nil) as? [String: Any])
		XCTAssertEqual(audioPlist["avcMediaStreamNegotiatorMode"] as? Int, 8)
		XCTAssertEqual(videoPlist["avcMediaStreamNegotiatorMode"] as? Int, 7)

		let blob = try XCTUnwrap(videoPlist["avcMediaStreamNegotiatorMediaBlob"] as? Data)
		XCTAssertEqual(blob.prefix(2), Data([0x78, 0xda]))
	}

	func testOneTileUpToLevel51() {
		XCTAssertEqual(AppleMediaNegotiationProfile.tilesPerFrame(width: 3840, height: 2160), 1)
		XCTAssertEqual(AppleMediaNegotiationProfile.tilesPerFrame(width: 5120, height: 2880), 4)
	}

	func testServerPorts() {
		var body = Data(count: 24)
		body[3] = 1
		body[8] = 0x17; body[9] = 0x0c   // 5900
		body[14] = 0x17; body[15] = 0x0d // 5901
		XCTAssertEqual(VNCConnection.appleMediaServerPorts(from: body), [5900, 5901])
	}

	func testAutoUpdateInterval() {
		let message = VNCConnection.appleAutoUpdateMessage(width: 100, height: 50, intervalMilliseconds: 16)
		XCTAssertEqual(message.count, 16)
		XCTAssertEqual(message[4...7].map { $0 }, [0, 0, 0, 16])
		XCTAssertEqual(message[12...15].map { $0 }, [0, 100, 0, 50])
	}

	/// Message 29 with one display and one mode, laid out as rootshell-vnc's MessageWriter does.
	func testVirtualDisplayConfigurationLayout() {
		let message = VNCConnection.appleDisplayConfiguration(pixelWidth: 2880, pixelHeight: 1800,
															  pointWidth: 1440, pointHeight: 900)

		XCTAssertEqual(message.count, 12 + 156 + 28)
		XCTAssertEqual(message[0], 29)
		XCTAssertEqual(uint16(message, 2), message.count - 4)
		XCTAssertEqual(uint16(message, 4), 1)
		XCTAssertEqual(message[7], 1)
		XCTAssertEqual(uint16(message, 12), 156 + 28)
		XCTAssertEqual(String(decoding: message[14..<22], as: UTF8.self), "Subspace")
		XCTAssertEqual(message[12 + 122 ..< 12 + 126].map { $0 }, [0, 0, 0, 1]) // follows later requests
		XCTAssertEqual(uint16(message, 12 + 154), 1)                          // one mode

		let mode = 12 + 156
		XCTAssertEqual(uint16(message, mode + 2), 2880)
		XCTAssertEqual(uint16(message, mode + 6), 1800)
		XCTAssertEqual(uint16(message, mode + 10), 1440)
		XCTAssertEqual(uint16(message, mode + 14), 900)
		XCTAssertEqual(message[mode + 16 ..< mode + 24].map { $0 }, [0x40, 0x4e, 0, 0, 0, 0, 0, 0]) // 60.0
	}
}
