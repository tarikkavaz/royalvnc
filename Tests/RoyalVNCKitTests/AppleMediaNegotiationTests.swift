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
}
