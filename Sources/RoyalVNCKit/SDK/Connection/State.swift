#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

extension VNCConnection {
    final class State {
		var disconnectRequested = false

		var serverProtocolVersion: VNCProtocol.ProtocolVersion?
		var agreedProtocolVersion: VNCProtocol.ProtocolVersion?

		var isTightSecurityEnabled = false

		var framebufferWidth: UInt16 = 0
		var framebufferHeight: UInt16 = 0

		var serverPixelFormat: VNCProtocol.PixelFormat?
		var pixelFormat: VNCProtocol.PixelFormat?

		var desktopName: String?

		var incrementalUpdatesEnabled = false

		var areContinuousUpdatesSupported = false
		var areContinuousUpdatesEnabled = false

		// Apple RFB 3.889 (see VNCConnection+Apple.swift)
		var isAppleDialect = false
		var appleServerFlags: UInt32 = 0
		var appleCommandBitmap: Data?
		var appleCurtainAvailable = false
		var appleOnConsole = true
		/// The Mac's displays, from DisplayInfo2.
		var appleDisplays: [VNCAppleDisplay] = []
		/// Sent with SetDisplay, cleared by the layout that answers it.
		var applePendingDisplayID: UInt32?
		/// Set by a display switch: send the pixel format again before the next request.
		var appleResendPixelFormat = false
		/// Apple's auto updates (message 9) are on: the Mac pushes changes without requests.
		var appleAutoUpdateActive = false
		var appleAutoUpdateRefreshRunning = false
		/// A framebuffer update has arrived since connecting.
		var firstPictureReceived = false
		var appleClipboardRequestID: UInt32 = 0
		/// The last text that came from the server, so it is not sent straight back.
		var appleLastRemoteText: String?
		/// From the Diffie-Hellman login: unwraps the keys of Apple's encrypted record layer.
		var appleWrapKey: Data?
		var appleWantsRecordLayer = false
		/// A rekey body (encoding 1103) read mid-update; applied when that update ends.
		var applePendingRekeyBody: Data?
	}
}

extension VNCConnection.State {
	var isAppleRemoteDesktop: Bool {
		return serverProtocolVersion?.isAppleRemoteDesktop ?? false
	}
}
