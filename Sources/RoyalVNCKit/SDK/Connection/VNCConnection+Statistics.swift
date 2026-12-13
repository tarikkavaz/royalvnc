#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

// Subspace: numbers for an on-screen statistics overlay. Callers take two snapshots a second or so
// apart and divide the differences by the time between them.

/// Totals since the connection started.
public struct VNCConnectionStatistics: Sendable, Equatable {
	/// Framebuffer updates that carried pixels.
	public let pictureUpdates: UInt64
	/// Bytes read from the network, encrypted records included.
	public let bytesReceived: UInt64
	/// The picture format of the latest update, such as "Adaptive DCT" or "Zlib".
	public let pictureFormat: String?
}

public extension VNCConnection {
	var statistics: VNCConnectionStatistics {
		statisticsLock.lock()
		defer { statisticsLock.unlock() }

		return .init(pictureUpdates: statisticsPictureUpdates,
					 bytesReceived: connection.bytesReceived,
					 pictureFormat: statisticsEncodingType.map(Self.pictureFormatName))
	}
}

extension VNCConnection {
	/// From the receive loop, once per update that carried pixels.
	func recordPictureForStatistics(encodingType: Int32) {
		statisticsLock.lock()
		statisticsPictureUpdates &+= 1
		statisticsEncodingType = encodingType
		statisticsLock.unlock()
	}

	static func pictureFormatName(_ encodingType: Int32) -> String {
		switch Int64(encodingType) {
			case VNCProtocol.AppleAdaptiveDCTEncoding.type.rawValue: "Adaptive DCT"
			case Int64(AppleMediaEncoding.avcMedia): "HEVC"
			case VNCFrameEncodingType.zlib.rawValue.rawValue: "Zlib"
			case VNCFrameEncodingType.tight.rawValue.rawValue: "Tight"
			case VNCFrameEncodingType.zrle.rawValue.rawValue: "ZRLE"
			case VNCFrameEncodingType.hextile.rawValue.rawValue: "Hextile"
			case VNCFrameEncodingType.raw.rawValue.rawValue: "Raw"
			case VNCFrameEncodingType.copyRect.rawValue.rawValue: "CopyRect"
			case VNCFrameEncodingType.rre.rawValue.rawValue, VNCFrameEncodingType.coRRE.rawValue.rawValue: "RRE"
			default: "Encoding \(encodingType)"
		}
	}
}
