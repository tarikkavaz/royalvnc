#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

extension VNCProtocol {
	struct ClientInit { }
}

extension VNCProtocol.ClientInit {
	/// `isAppleViewer` sets bit 0x80, which makes an Apple RFB 3.889 server put its capability
	/// prefix in front of the desktop name in ServerInit.
	static func send(connection: NetworkConnectionWriting,
					 isShared: Bool,
					 isAppleViewer: Bool = false) async throws {
		var flags: UInt8 = isShared ? 1 : 0

		if isAppleViewer {
			flags |= 0x80
		}

		try await connection.write(value: flags)
	}
}
