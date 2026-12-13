#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

#if canImport(CoreVideo)
import CoreVideo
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

		// Apple High Performance (see VNCConnection+AppleMedia.swift)
		/// Negotiating High Performance this session: asked for, and the record layer will run.
		var appleHighPerformance = false
		/// Media rectangles (encoding, payload) read mid-update; handled when that update ends.
		var applePendingMediaRects: [(encoding: Int32, payload: Data)] = []
		/// A media configuration (0x1c) went out and the Mac's message 2 has not answered it yet.
		var appleMediaAwaitingAnswer = false
		/// SRTP master keys of the last media configuration: audio send, audio receive, video send,
		/// video receive. Kept for decoding (phase 2).
		var appleMediaKeys: [Data] = []
		/// A virtual display to ask for once video runs (pixels, points), and whether it went out.
		var appleVirtualDisplayRequest: (pixelWidth: Int, pixelHeight: Int, pointWidth: Int, pointHeight: Int)?
		var appleVirtualDisplaySent = false
#if canImport(Darwin)
		var appleMediaChannels: [AppleMediaUDPChannel] = []
#endif
#if canImport(VideoToolbox) && canImport(CommonCrypto)
		/// The video receiver of the current media configuration, read from the UDP queues.
		let appleVideoReceiver = LockedValue<AppleMediaVideoReceiver?>(nil)
		/// Set by the framebuffer view, which shows the decoded frames.
		let appleVideoFrameHandler = LockedValue<((CVPixelBuffer) -> Void)?>(nil)
		/// The newest decoded frame, for `pictureImage` (thumbnails).
		let appleLatestVideoFrame = LockedValue<CVPixelBuffer?>(nil)
#endif
#if canImport(AVFoundation) && canImport(CommonCrypto)
		/// The audio receiver of the current media configuration, read from the UDP queues.
		let appleAudioReceiver = LockedValue<AppleMediaAudioReceiver?>(nil)
		let appleAudioMuted = LockedValue(false)
#endif
	}
}

extension VNCConnection.State {
	var isAppleRemoteDesktop: Bool {
		return serverProtocolVersion?.isAppleRemoteDesktop ?? false
	}
}
