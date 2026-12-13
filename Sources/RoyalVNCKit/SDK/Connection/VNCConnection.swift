#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

import Dispatch

#if canImport(Network)
import Network
#endif

#if canImport(ObjectiveC)
@objc(VNCConnection)
#endif
public final class VNCConnection: NSObjectOrAnyObject {
	// MARK: - Public Properties
#if canImport(ObjectiveC)
	@objc
#endif
	public let settings: Settings

    public let context: UnsafeMutableRawPointer?

#if canImport(ObjectiveC)
	@objc
#endif
	public weak var delegate: VNCConnectionDelegate?

#if canImport(ObjectiveC)
	@objc
#endif
	public var framebuffer: VNCFramebuffer?

#if canImport(ObjectiveC)
	@objc
#endif
	public internal(set) var connectionState = ConnectionState.disconnected

#if canImport(ObjectiveC)
	@objc
#endif
	public let logger: VNCLogger
    
    public let framebufferAllocator: VNCFramebufferAllocator?

	/// Speak Apple's RFB 3.889 dialect with Apple Screen Sharing servers: its pasteboard sync and
	/// curtain mode. Set before `connect()`. Other servers are not affected.
	public var isAppleExtensionsEnabled = false

	/// With Apple extensions on, also encrypt the session with Apple's record layer (AES-128),
	/// following the server's key renewals. Off by default.
	public var isAppleEncryptionEnabled = false

	/// With Apple extensions on, ask a Mac for its Adaptive DCT picture (encoding 1011) before Zlib.
	/// Set before `connect()`. On by default.
	public var isAppleAdaptiveDCTEnabled = true

	/// With Apple extensions and encryption on, negotiate Apple's High Performance mode (HEVC and
	/// audio over UDP, VNCConnection+AppleMedia.swift). Experimental: the media is only counted for
	/// now, so the picture stays empty. Set before `connect()`. Off by default.
	public var isAppleHighPerformanceEnabled = false
	/// Subspace: High Performance in Apple's low-bandwidth profile (screen offer mode 5): the Mac
	/// encodes one picture at 333 kbps to 6 Mbps instead of 20 to 60 Mbps, for Wi-Fi or slower
	/// paths that lose packets at the full rate.
	public var isAppleLowBandwidthEnabled = false

	// Subspace: counters for `statistics` (VNCConnection+Statistics.swift).
	let statisticsLock = NSLock()
	var statisticsPictureUpdates: UInt64 = 0
	var statisticsEncodingType: Int32?

	/// Called on a background thread when Apple's session state (curtain availability, curtained) changes.
	public var appleSessionStateDidChange: ((VNCConnection) -> Void)?

	/// Called on a background thread when the Mac confirms a file upload session (true) or it fails.
	public var appleUploadDidFinish: ((VNCConnection, Bool) -> Void)?

	// Apple file upload (VNCConnection+AppleFiles.swift).
	var appleUpload: AppleUpload?
	var appleUploadHandle: UInt32 = 0
	var appleUploadSession: UInt32 = 0
	var lastAppleUploadPoint: (x: UInt16, y: UInt16) = (0, 0)

	/// Called on a background thread with the item names when files are copied in Finder on the
	/// Mac. Their names are not handed on as text, and the Mac does not send the files themselves.
	public var appleRemoteFilesCopied: ((VNCConnection, [String]) -> Void)?

	/// Called on a background thread with text copied on the Mac, before it goes on this Mac's
	/// pasteboard (Finder's Copy as Pathname arrives this way).
	public var appleRemoteTextCopied: ((VNCConnection, String) -> Void)?

	/// Subspace: called on a background thread with text the server copied (ServerCutText, or the
	/// Mac's pasteboard in the Apple dialect) while clipboard redirection is off, for apps that
	/// handle the clipboard themselves (iOS, where reading the pasteboard asks the user). Send text
	/// the other way with `sendClipboardText(_:)`.
	public var clipboardTextReceived: ((VNCConnection, String) -> Void)?

	/// Subspace: called once on a background thread when the first framebuffer update of the
	/// connection has arrived, so the app can cover the window until there is a picture.
	public var firstPictureReceived: ((VNCConnection) -> Void)?

	/// RSA-AES (RA2): called on a background thread with the SHA-256 fingerprint of the server's
	/// public key (its RFB key message), before any credential is sent. Call the completion with
	/// true to go on. Without a handler every key is accepted.
	public var rsaAESServerKeyTrustHandler: ((VNCConnection, Data, @escaping (Bool) -> Void) -> Void)?


	// Apple file download (VNCConnection+AppleFiles.swift): guarded by appleDownloadLock, used
	// from the receive loop and from the caller of downloadAppleFiles.
	let appleDownloadLock = NSLock()
	var appleDownloads: [UInt32: AppleDownloadStream] = [:]

	// MARK: - Private Properties
	private let queue = DispatchQueue(label: "com.royalapps.royalvnc.connectionqueue",
									  attributes: .concurrent)

	private let sharedZStream: ZlibStream
    private let sharedZRLEZStream: ZlibStream

	// MARK: - Internal Properties
    let taskPriority = TaskPriority.high

	var receiveTask: Task<(), Error>?
	var sendTask: Task<(), Error>?

	let maxSupportedProtocolVersion = VNCProtocol.ProtocolVersion(majorVersion: 3,
																  minorVersion: 8)

	let state = State()
	let systemSound = VNCSystemSound()

	let clipboard: VNCClipboard
	let clipboardMonitor: VNCClipboardMonitor

	var clientToServerMessageQueue = Queue<VNCSendableMessage>()

    var mouseButtonState: VNCProtocol.MousePointerButton = [ ]

    // NOTE: To test SocketNetworkConnection on Darwin (macOS, iOS, etc.), comment out the the #if
#if canImport(Network)
    typealias TransportConnection = RecordLayerConnection<NWConnection>
#else
    typealias TransportConnection = RecordLayerConnection<SocketNetworkConnection>
#endif

    /// Wrapped so Apple's encrypted record layer can be switched on mid-stream.
    lazy var connection: TransportConnection = {
        let connectionSettings = NetworkConnectionSettings(connectionTimeout: 15,
                                                           host: settings.hostname,
                                                           port: settings.port)

        let connection = TransportConnection(settings: connectionSettings)

        connection.setStatusUpdateHandler(connectionStatusDidChange)

		return connection
	}()

	lazy var encodings: Encodings = {
		let rawEncoding = VNCProtocol.RawEncoding()
		let hextileEncoding = VNCProtocol.HextileEncoding(rawEncoding: rawEncoding)

		let compressionLevelEncodingType = VNCPseudoEncodingType.compressionLevel6.rawValue
		let compressionLevelEncoding = VNCProtocol.CompressionLevelEncoding(encodingType: compressionLevelEncodingType)

		let jpegQualityLevelEncodingType = VNCPseudoEncodingType.jpegQualityLevel6.rawValue
		let jpegQualityLevelEncoding = VNCProtocol.JPEGQualityLevelEncoding(encodingType: jpegQualityLevelEncodingType)

		var encs: Encodings = [
			// Frame Encodings
			VNCFrameEncodingType.copyRect.rawValue: VNCProtocol.CopyRectEncoding(),
            VNCFrameEncodingType.tight.rawValue: VNCProtocol.TightEncoding(),
            VNCFrameEncodingType.zlib.rawValue: VNCProtocol.ZlibEncoding(zStream: sharedZStream),
			VNCFrameEncodingType.zrle.rawValue: VNCProtocol.ZRLEEncoding(zStream: sharedZRLEZStream),
			VNCFrameEncodingType.hextile.rawValue: hextileEncoding,
			VNCFrameEncodingType.coRRE.rawValue: VNCProtocol.RREEncoding(),
			VNCFrameEncodingType.rre.rawValue: VNCProtocol.RREEncoding(),
			VNCFrameEncodingType.raw.rawValue: rawEncoding,

			// Pseudo Encodings
			VNCPseudoEncodingType.lastRect.rawValue: VNCProtocol.LastRectEncoding(),
			VNCPseudoEncodingType.continuousUpdates.rawValue: VNCProtocol.ContinuousUpdatesEncoding(),
			VNCPseudoEncodingType.extendedDesktopSize.rawValue: VNCProtocol.ExtendedDesktopSizeEncoding(),
			VNCPseudoEncodingType.desktopSize.rawValue: VNCProtocol.DesktopSizeEncoding(),
			VNCPseudoEncodingType.desktopName.rawValue: VNCProtocol.DesktopNameEncoding(),
			VNCPseudoEncodingType.cursor.rawValue: VNCProtocol.CursorEncoding(),
			compressionLevelEncodingType: compressionLevelEncoding,
			jpegQualityLevelEncodingType: jpegQualityLevelEncoding,
			AppleMessageType.displayInfo2Encoding: VNCProtocol.AppleDisplayInfo2Encoding { [weak self] payload in
				self?.handleAppleDisplayInfo2(payload)
			},
			VNCEncodingType(AppleMessageType.rekeyEncoding): VNCProtocol.AppleRekeyEncoding { [weak self] body in
				self?.state.applePendingRekeyBody = body
			},
			// Stateful: one decoder for the whole connection.
			VNCProtocol.AppleAdaptiveDCTEncoding.type: VNCProtocol.AppleAdaptiveDCTEncoding()
		]

		for skipped in VNCProtocol.appleSkippedEncodings {
			encs[skipped.encodingType] = skipped
		}

		// High Performance media rectangles (1109 replaces its skipped entry).
		for encoding in [AppleMediaEncoding.avcMedia, AppleMediaEncoding.mediaStatus, AppleMediaEncoding.mediaReady] {
			encs[VNCEncodingType(encoding)] = VNCProtocol.AppleMediaRectEncoding(encodingType: VNCEncodingType(encoding)) { [weak self] encoding, payload in
				self?.state.applePendingMediaRects.append((encoding, payload))
			}
		}

		// Sanity Check
		do {
			let encodingTypes = encs.values.map({ $0.encodingType })

			try encodingTypes.validate()
		} catch {
            // If the sanity check fails here, it's a programming error
			fatalError(error.debugDescription)
		}

		return encs
	}()

	func orderedEncodingTypes() throws -> [VNCEncodingType] {
		if state.appleHighPerformance {
			return appleHighPerformanceEncodingTypes()
		}

		if state.isAppleDialect {
			// What Apple's own viewer lists in Standard mode, limited to what we decode: Zlib for the
			// picture, plus Apple's metadata pseudo-encodings. A Mac sends DisplayInfo2 (the curtain
			// state) only when the others are listed too (tested 2026-12-09, macOS on an M2 mini).
			// Apple's Adaptive DCT (1011) goes first when wanted: the picture Screen Sharing itself uses.
			let adaptiveDCT = isAppleAdaptiveDCTEnabled ? [ VNCProtocol.AppleAdaptiveDCTEncoding.type ] : []

			return adaptiveDCT + [
				VNCFrameEncodingType.zlib.rawValue,
				VNCFrameEncodingType.raw.rawValue,
				AppleMessageType.displayInfo2Encoding,
				VNCEncodingType(AppleMessageType.rekeyEncoding), // carries the record-layer key
				VNCEncodingType(Int32(1100)),
				VNCEncodingType(Int32(1101)),
				VNCEncodingType(Int32(1107)),
				VNCEncodingType(Int32(1109)),
				// ServerDisplayInfo: per rootshell-vnc, a Mac in Standard mode honours SetDisplay
				// only when the viewer lists it.
				VNCEncodingType(Int32(-300)),
				VNCPseudoEncodingType.desktopSize.rawValue,
				VNCPseudoEncodingType.lastRect.rawValue,
				VNCPseudoEncodingType.cursor.rawValue
			]
		}

		// Frame Encodings (Required)
		var encs: [VNCEncodingType] = [
			VNCFrameEncodingType.copyRect.rawValue
		]

		// Frame Encodings (Customizable)
		var customizedFrameEncodings = settings.frameEncodings.map({ $0.rawValue })

		// TODO: Remove once we support ZRLE for non-24-bit pixel formats
		if let pixelFormat = state.pixelFormat,
		   customizedFrameEncodings.contains(VNCFrameEncodingType.zrle.rawValue),
		   !VNCProtocol.ZRLEEncoding.supportsPixelFormat(pixelFormat) {
			customizedFrameEncodings.removeAll(where: { $0 == VNCFrameEncodingType.zrle.rawValue })
		}

		if let pixelFormat = state.pixelFormat,
		   customizedFrameEncodings.contains(VNCFrameEncodingType.tight.rawValue),
		   !VNCProtocol.TightEncoding.supportsPixelFormat(pixelFormat) {
			customizedFrameEncodings.removeAll(where: { $0 == VNCFrameEncodingType.tight.rawValue })
		}

		let usesTightEncoding = customizedFrameEncodings.contains(VNCFrameEncodingType.tight.rawValue)

		encs.append(contentsOf: customizedFrameEncodings)

		// Frame Encodings (Required)
		encs.append(VNCFrameEncodingType.raw.rawValue)

		// Pseudo Encodings
		encs.append(contentsOf: [
			VNCPseudoEncodingType.lastRect.rawValue,
			VNCPseudoEncodingType.continuousUpdates.rawValue,
			VNCPseudoEncodingType.extendedDesktopSize.rawValue,
			VNCPseudoEncodingType.desktopSize.rawValue,
			VNCPseudoEncodingType.desktopName.rawValue,
			VNCPseudoEncodingType.cursor.rawValue,
			// TODO: Implement
//			VNCPseudoEncodingType.extendedClipboard.rawValue,
            
            // TODO: Make configurable
			VNCPseudoEncodingType.compressionLevel6.rawValue
		])

		if usesTightEncoding {
            // TODO: Make configurable
			encs.append(VNCPseudoEncodingType.jpegQualityLevel6.rawValue)
		}

		if state.isAppleDialect {
			// DisplayInfo2 carries the curtain state.
			encs.append(AppleMessageType.displayInfo2Encoding)
		}

		let uniqueEncs = encs.uniqued()

		// Sanity Check
        // If the sanity check fails here, it could be a programming error, but it could also be an error by the SDK user if he/she specified encodings with invalid values in settings. So we bubble the error up but don't crash.
		try uniqueEncs.validate()

		return uniqueEncs
	}

	// MARK: - Public Initializers
    public init(settings: Settings,
                logger: VNCLogger,
                framebufferAllocator: VNCFramebufferAllocator?,
                context: UnsafeMutableRawPointer?) {
        self.settings = settings

        logger.isDebugLoggingEnabled = settings.isDebugLoggingEnabled

        self.logger = logger
        self.context = context
        
        self.sharedZStream = .init()
        self.sharedZRLEZStream = .init()

        let clipboard = VNCClipboard()

        let clipboardMonitor = VNCClipboardMonitor(clipboard: clipboard,
                                                   monitoringInterval: 0.5,
                                                   tolerance: 0.15)

        self.clipboard = clipboard
        self.clipboardMonitor = clipboardMonitor
        self.framebufferAllocator = framebufferAllocator

        super.init()

        self.clipboardMonitor.delegate = self
    }

#if canImport(ObjectiveC)
	@objc
#endif
    public convenience init(settings: Settings,
                            logger: VNCLogger) {
        self.init(settings: settings,
                  logger: logger,
                  framebufferAllocator: nil,
                  context: nil)
	}

#if canImport(ObjectiveC)
	@objc
#endif
	public convenience init(settings: Settings) {
        self.init(settings: settings,
                  context: nil)
	}
    
    public convenience init(settings: Settings,
                            framebufferAllocator: VNCFramebufferAllocator?) {
        self.init(settings: settings,
                  framebufferAllocator: framebufferAllocator,
                  context: nil)
    }

    public convenience init(settings: Settings,
                            framebufferAllocator: VNCFramebufferAllocator?,
                            context: UnsafeMutableRawPointer?) {
#if canImport(OSLog)
        let logger = VNCOSLogLogger()
#else
        let logger = VNCPrintLogger()
#endif

        self.init(settings: settings,
                  logger: logger,
                  framebufferAllocator: framebufferAllocator,
                  context: context)
    }
    
    public convenience init(settings: Settings,
                            context: UnsafeMutableRawPointer?) {
        self.init(settings: settings,
                  framebufferAllocator: nil,
                  context: context)
    }

	deinit {
		let _self = self

		_self.clipboardMonitor.delegate = nil

		stopMonitoringClipboard()
	}
}

// MARK: - Internal Connection State API
extension VNCConnection {
	func beginConnecting() {
		updateConnectionState(.connecting)

		connection.start(queue: queue)
	}

	func beginDisconnecting(error: Error? = nil) {
		guard !state.disconnectRequested else { return }

		state.disconnectRequested = true
		updateConnectionState(.disconnecting)

		// A Mac showing a virtual display for this viewer needs its real display awake when the
		// connection closes (see VNCConnection+AppleMedia.swift).
		if error == nil, state.appleVirtualDisplaySent {
			Task { [weak self] in
				await self?.wakeAppleDisplayBeforeRelease()
				self?.finishDisconnecting(error: nil)
			}
			return
		}

		finishDisconnecting(error: error)
	}

	private func finishDisconnecting(error: Error?) {
		closeAppleMediaChannels()

		connection.setStatusUpdateHandler(nil)
		connection.cancel()

		if let error = error {
			updateConnectionState(.disconnected(error: error))
		} else {
			updateConnectionState(.disconnected)
		}
	}

	func handleBreakingError(_ error: Error) {
		beginDisconnecting(error: error)
	}

	func updateConnectionState(_ newConnectionState: ConnectionState) {
		self.connectionState = newConnectionState

		switch newConnectionState.status {
			case .connecting:
				break

			case .connected:
				startMonitoringClipboard()

			case .disconnecting:
				stopMonitoringClipboard()

			case .disconnected:
				stopMonitoringClipboard()
		}

		notifyDelegateAboutConnectionStateChange(newConnectionState)
	}
}

// MARK: - Connection State Change Handling
private extension VNCConnection {
	func connectionStatusDidChange(_ newState: NetworkConnectionStatus) {
		switch newState {
			case .setup:
				logger.logDebug("Connection State - Setup")

			case .preparing:
				logger.logDebug("Connection State - Preparing")

			case .ready:
				logger.logDebug("Connection State - Ready")

				connectionDidBecomeReady()

			case .waiting(let error):
				logger.logDebug("Connection State - Waiting with error: \(error)")

				connectionDidFail(error: .connection(.failed(error)))

			case .failed(let error):
				logger.logDebug("Connection State - Failed with error: \(error)")

				connectionDidFail(error: .connection(.failed(error)))

			case .cancelled:
				logger.logDebug("Connection State - Cancelled")

				connectionDidFail(error: .connection(.cancelled))

            case .unknown(let underlyingState):
				logger.logDebug("Connection State - Unknown (\(underlyingState))")
		}
	}

	func connectionDidBecomeReady() {
		Task {
			do {
				try await handshake()
				try await sendFramebufferUpdateRequest()
			} catch {
				handleBreakingError(error)

                return
			}

			updateConnectionState(.connected)

			startReceiveLoop()
			startSendLoop()
			startFirstPictureWatchdog()
		}
	}

	func connectionDidFail(error: VNCError) {
		handleBreakingError(error)
	}
}
