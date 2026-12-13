#if canImport(Compression) && canImport(Darwin)
import Compression
import Darwin
import Foundation
import Security

// Apple's High Performance media negotiation: the offers inside the 0x1c media configuration.
// Ported from rootshell-vnc (MIT, Sources/RFBTransport/Session/AppleMediaNegotiation.swift at
// ab8403d), https://github.com/kitknox/rootshell-vnc. Nothing here is documented by Apple.

/// Flags at byte 6 of the 0x1c media configuration. Bits 0 and 1: 60 fps for the first and second
/// screen stream. Bit 2: the viewer draws the pointer itself. Bit 3: Apple Remote Desktop.
func appleMediaReceiverFlags(displayCount: Int, supports60FPS: Bool, serverDrawsCursor: Bool) -> UInt32 {
	let screenCount = max(0, min(displayCount, 2))
	let mask = screenCount > 0 ? (UInt32(1) << UInt32(screenCount)) - 1 : 0
	var flags = supports60FPS ? mask : 0

	if !serverDrawsCursor {
		flags |= 1 << 2
	}

	return flags
}

/// One binary-plist negotiator offer (audio or screen) with a zlib-compressed protobuf media blob.
struct AppleMediaNegotiationProfile {
	enum MediaKind {
		case audio
		case screen
	}

	/// Mode 8: system audio. Mode 7: full screen video. Mode 5: constrained screen video.
	static let audioMode = 8
	static let fullScreenMode = 7
	static let constrainedScreenMode = 5

	/// HEVC level 5.1's largest picture. Up to it the Mac sends one picture; larger desktops come
	/// as four tiles.
	static let level51MaximumLumaSamples = 8_912_896

	static func tilesPerFrame(width: Int, height: Int) -> UInt64 {
		guard width > 0, height > 0, width <= Int.max / height else { return 4 }
		return width * height <= level51MaximumLumaSamples ? 1 : 4
	}

	let supportsHDR: Bool
	let tilesPerFrame: UInt64

	func makeOffer(kind: MediaKind, mode: Int, ssrc: UInt32, ntpTimestamp: UInt64) throws -> Data {
		let blob = mediaBlob(kind: kind, ssrc: ssrc, ntpTimestamp: ntpTimestamp)
		let plist: [String: Any] = [
			"avcMediaStreamNegotiatorMediaBlob": try Self.zlibCompress(blob),
			"avcMediaStreamNegotiatorMode": mode,
			"avcMediaStreamOptionCallID": UUID().uuidString,
			"avcMediaStreamOptionRemoteEndpointInfo": Self.endpointInfo()
		]

		return try PropertyListSerialization.data(fromPropertyList: plist, format: .binary, options: 0)
	}

	func mediaBlob(kind: MediaKind, ssrc: UInt32, ntpTimestamp: UInt64) -> Data {
		var blob = ProtobufEncoder()
		blob.bool(field: 1, true) // allowDynamicMaxBitrate
		blob.bool(field: 2, true) // allowsContentsChangeWithAspectPreservation

		switch kind {
			case .audio:
				blob.message(field: 3, audioSettings(ssrc: ssrc))
			case .screen:
				blob.message(field: 5, screenSettings(ssrc: ssrc))
		}

		blob.string(field: 6, "Viceroy 1.7.0")
		blob.varint(field: 8, 0) // basebandCodecSampleRate

		for setting in Self.bandwidthSettings {
			var value = ProtobufEncoder()
			value.varint(field: 1, setting.legacyMode)
			value.varint(field: 2, setting.maximum)
			if let extended = setting.extendedMode {
				value.varint(field: 3, extended)
			}
			blob.message(field: 9, value.data)
		}

		blob.varint(field: 13, ntpTimestamp)
		blob.varint(field: 14, 2) // blob version
		blob.varint(field: 16, 0) // mediaControlInfoVersion
		blob.varint(field: 18, 1) // access network type, as Screen Sharing sets it

		return blob.data
	}

	private func audioSettings(ssrc: UInt32) -> Data {
		var audio = ProtobufEncoder()
		audio.varint(field: 1, UInt64(ssrc))
		audio.varint(field: 2, 0)      // audioUnitModel
		audio.varint(field: 3, 0)      // supportFlags
		audio.varint(field: 4, 24_191) // payload bitmap
		audio.varint(field: 5, 0)      // secondaryFlags
		audio.bool(field: 6, false)    // useSBR
		return audio.data
	}

	private func screenSettings(ssrc: UInt32) -> Data {
		var screen = ProtobufEncoder()
		screen.varint(field: 1, UInt64(ssrc))
		screen.bool(field: 2, false) // allowRTCPFB
		screen.message(field: 3, primaryScreenPayload())
		screen.message(field: 3, secondaryScreenPayload())
		screen.varint(field: 6, tilesPerFrame)
		screen.bool(field: 7, true)                  // ltrpEnabled
		screen.varint(field: 8, 63)                  // pixel formats
		screen.varint(field: 9, supportsHDR ? 9 : 1) // HDR modes
		screen.bool(field: 12, true)                 // blackFrameOnClearScreenEnabled
		return screen.data
	}

	/// Codec capability aspect ratios, not the framebuffer size.
	private static let aspectRatios = "16/9,5/8"

	private func primaryScreenPayload() -> Data {
		var payload = ProtobufEncoder()
		payload.varint(field: 1, 123)
		for _ in 0..<2 {
			payload.message(field: 2, Self.videoRule(operation: 1))
			payload.message(field: 2, Self.videoRule(operation: 2))
		}
		payload.string(field: 3, "FLS;MS:-1;LF:-1;LTR;CABAC;POS:0;EOD:1;HTS:2;RR:3;"
					   + "AR:\(Self.aspectRatios);XR:\(Self.aspectRatios);")
		payload.varint(field: 4, 1)
		return payload.data
	}

	private func secondaryScreenPayload() -> Data {
		var payload = ProtobufEncoder()
		payload.varint(field: 1, 100)
		payload.message(field: 2, Self.videoRule(operation: 1))
		payload.message(field: 2, Self.videoRule(operation: 2))
		payload.string(field: 3, "FLS;LF:-1;POS:5;EOD:1;HTS:2;RR:3;POSE:4;"
					   + "AR:\(Self.aspectRatios);XR:\(Self.aspectRatios);")
		payload.varint(field: 4, 14)
		return payload.data
	}

	/// Operation 1 encodes, 2 decodes.
	private static func videoRule(operation: UInt64) -> Data {
		var rule = ProtobufEncoder()
		rule.varint(field: 1, 1)      // transport type
		rule.varint(field: 2, operation)
		rule.varint(field: 3, 50_115) // format bitmap
		rule.varint(field: 4, 0)      // preferred format index
		return rule.data
	}

	private static func endpointInfo() -> Data {
		let product = systemString("hw.model") ?? "Mac"
		let softwareVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "1"
		let osBuild = systemString("kern.osversion") ?? ProcessInfo.processInfo.operatingSystemVersionString

		var info = ProtobufEncoder()
		info.varint(field: 1, 0) // role: viewer
		info.varint(field: 2, 1) // schema version
		info.string(field: 3, product)
		info.string(field: 4, softwareVersion)
		info.string(field: 5, osBuild)
		return info.data
	}

	private static func systemString(_ name: String) -> String? {
		var size = 0
		guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 1 else { return nil }
		var bytes = [CChar](repeating: 0, count: size)
		guard sysctlbyname(name, &bytes, &size, nil, 0) == 0 else { return nil }
		if bytes.last == 0 { bytes.removeLast() }
		return String(decoding: bytes.map(UInt8.init(bitPattern:)), as: UTF8.self)
	}

	/// Legacy maxima in kbps, extended in bps. The order matters: the Mac walks the list.
	private static let bandwidthSettings: [(legacyMode: UInt64, maximum: UInt64, extendedMode: UInt64?)] = [
		(4_074, 0, 16_384),           // FaceTime 5G
		(4, 6_500, nil),              // FaceTime Wi-Fi
		(0, 40_000_000, 12_288),      // screen Wi-Fi
		(0, 60_000_000, 262_144),     // low-latency screen wired
		(0, 20_000_000, 98_304),      // low-latency screen Wi-Fi
		(0, 100_000_000, 1_048_576),  // immersive video wired
		(0, 6_000_000, 131_072),      // multiway screen Wi-Fi
		(0, 75_000_000, 524_288),     // immersive video Wi-Fi
		(16, 4_100, nil),             // legacy screen Wi-Fi
		(1, 299, nil)                 // default Wi-Fi
	]

	static func ntpTimestamp(for date: Date = Date()) -> UInt64 {
		let interval = max(0, date.timeIntervalSince1970 + 2_208_988_800)
		let seconds = UInt64(interval.rounded(.down))
		let fraction = UInt64((interval - Double(seconds)) * 4_294_967_296)
		return (seconds << 32) | min(fraction, UInt64(UInt32.max))
	}

	/// A complete RFC 1950 stream: the Compression framework writes raw DEFLATE only.
	static func zlibCompress(_ input: Data) throws -> Data {
		var capacity = max(512, input.count * 2)

		while capacity <= 1_048_576 {
			var output = Data(count: capacity)
			let written = output.withUnsafeMutableBytes { outputBytes in
				input.withUnsafeBytes { inputBytes in
					compression_encode_buffer(outputBytes.bindMemory(to: UInt8.self).baseAddress!, capacity,
											  inputBytes.bindMemory(to: UInt8.self).baseAddress!, input.count,
											  nil, COMPRESSION_ZLIB)
				}
			}

			if written > 0 {
				output.count = written
				var zlib = Data([0x78, 0xda])
				zlib.append(output)
				zlib.append(adler32(input), bigEndian: true)
				return zlib
			}

			capacity *= 2
		}

		throw VNCError.protocol(.invalidData)
	}

	private static func adler32(_ data: Data) -> UInt32 {
		var a: UInt32 = 1
		var b: UInt32 = 0
		for byte in data {
			a = (a + UInt32(byte)) % 65_521
			b = (b + a) % 65_521
		}
		return (b << 16) | a
	}

	static func randomBytes(_ count: Int) throws -> Data {
		var data = Data(count: count)
		let status = data.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
		guard status == errSecSuccess else { throw VNCError.protocol(.invalidData) }
		return data
	}
}

struct ProtobufEncoder {
	private(set) var data = Data()

	mutating func varint(field: UInt64, _ value: UInt64) {
		appendVarint(field << 3)
		appendVarint(value)
	}

	mutating func bool(field: UInt64, _ value: Bool) {
		varint(field: field, value ? 1 : 0)
	}

	mutating func string(field: UInt64, _ value: String) {
		message(field: field, Data(value.utf8))
	}

	mutating func message(field: UInt64, _ value: Data) {
		appendVarint((field << 3) | 2)
		appendVarint(UInt64(value.count))
		data.append(value)
	}

	private mutating func appendVarint(_ value: UInt64) {
		var remaining = value
		while remaining >= 0x80 {
			data.append(UInt8(remaining & 0x7f) | 0x80)
			remaining >>= 7
		}
		data.append(UInt8(remaining))
	}
}
#endif
