#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

extension VNCProtocol {
	struct ServerInit {
		let framebufferWidth: UInt16
		let framebufferHeight: UInt16

		let pixelFormat: PixelFormat

		let name: String

		/// Apple RFB 3.889 only: the capability prefix that came before the name.
		let appleCapabilities: AppleServerCapabilities?
	}

	/// Apple RFB 3.889 puts this in front of the desktop name: `u16 0`, `u32 serverFlags`, and a
	/// 16-byte bitmap of the client messages the server accepts (bit N, MSB first, is message N).
	struct AppleServerCapabilities {
		static let prefixLength = 2 + 4 + 16

		static let observeOnlyFlag: UInt32 = 0x01
		static let sessionSelectionFlag: UInt32 = 0x04

		let serverFlags: UInt32
		let commandBitmap: Data

		init?(nameField data: Data) {
			guard data.count >= Self.prefixLength,
				  data[data.startIndex] == 0,
				  data[data.startIndex + 1] == 0 else {
				return nil
			}

			let flagsStart = data.startIndex + 2

			serverFlags = data[flagsStart..<flagsStart + 4].reduce(0) { ($0 << 8) | UInt32($1) }
			commandBitmap = Data(data[flagsStart + 4..<flagsStart + 20])
		}

		func accepts(_ command: UInt8) -> Bool {
			Self.bitmap(commandBitmap, accepts: command)
		}

		static func bitmap(_ commandBitmap: Data, accepts command: UInt8) -> Bool {
			let index = Int(command >> 3)
			guard index < commandBitmap.count else { return false }

			let byte = commandBitmap[commandBitmap.startIndex + index]

			return byte & (0x80 >> (command & 7)) != 0
		}
	}
}

extension VNCProtocol.ServerInit {
	static func receive(connection: NetworkConnectionReading,
						isTightSecurityEnabled: Bool,
						isAppleDialect: Bool = false) async throws -> Self {
		guard !isTightSecurityEnabled else {
			// TODO: When Tight Security is enabled there are addtional fields
			// See https://github.com/rfbproto/rfbproto/blob/master/rfbproto.rst#serverinit
			throw VNCError.protocol(.notImplemented(feature: "Tight Security"))
		}

		let frameBufferWidth = try await connection.readUInt16()
		let frameBufferHeight = try await connection.readUInt16()

		let pixelFormat = try await VNCProtocol.PixelFormat.receive(connection: connection)

		let nameLength = Int(try await connection.readUInt32())
		var nameData = nameLength > 0 ? try await connection.readBuffered(length: nameLength) : Data()

		var appleCapabilities: VNCProtocol.AppleServerCapabilities?

		if isAppleDialect,
		   let capabilities = VNCProtocol.AppleServerCapabilities(nameField: nameData) {
			appleCapabilities = capabilities
			nameData = Data(nameData.dropFirst(VNCProtocol.AppleServerCapabilities.prefixLength))
		}

		let name = String(data: nameData, encoding: .utf8)
			?? String(data: nameData, encoding: .isoLatin1)
			?? ""

		return .init(framebufferWidth: frameBufferWidth,
					 framebufferHeight: frameBufferHeight,
					 pixelFormat: pixelFormat,
					 name: name,
					 appleCapabilities: appleCapabilities)
	}
}
