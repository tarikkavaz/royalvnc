#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

// MARK: - Server to Client Messages
extension VNCConnection {
	func startReceiveLoop() {
        logger.logDebug("Starting receive loop")

        receiveTask = Task(priority: taskPriority) {
			while !state.disconnectRequested,
                  connection.isReady {
				do {
					try await receive()
				} catch {
					handleBreakingError(error)
				}
			}
		}
	}
}

private extension VNCConnection {
	func receive() async throws {
		guard !state.disconnectRequested else {
			// Just ignore, since disconnect has already been requested
			return
		}

        guard connection.isReady else {
			throw VNCError.connection(.notReady)
		}

		let serverToClientMessage = try await VNCProtocol.ServerToClientMessage.receive(connection: connection)

		try await didReceive(messageType: serverToClientMessage.messageType)
	}

	func didReceive(messageType: UInt8) async throws {
		switch messageType {
			case VNCProtocol.FramebufferUpdate.messageType:
				try await handleFramebufferUpdateMessage()

			case VNCProtocol.SetColourMapEntries.messageType:
				try await handleSetColourMapEntriesMessage()

			case VNCProtocol.ServerCutText.messageType:
				try await handleServerCutTextMessage()

			case VNCProtocol.Bell.messageType:
				try await handleBellMessage()

			case VNCProtocol.EndOfContinuousUpdates.messageType:
				try await handleEndOfContinuousUpdatesMessage()

			case AppleMessageType.pasteboardNotice where state.isAppleDialect:
				try await handleApplePasteboardNotice()

			case AppleMessageType.packedScrap where state.isAppleDialect:
				try await handleApplePackedScrap()

			case AppleFileMessageType.uploadRequest where state.isAppleDialect:
				try await handleAppleUploadRequest()

			case AppleFileMessageType.fileCopy where state.isAppleDialect:
				try await handleAppleFileCopy()

			case AppleFileMessageType.drag where state.isAppleDialect:
				try await handleAppleDragReply()

			default:
				throw VNCError.protocol(.unsupportedServerToClientMessage(messageType: messageType))
		}
	}

	func handleFramebufferUpdateMessage() async throws {
		guard let framebuffer = framebuffer else {
			throw VNCError.protocol(.framebufferUpdateReceivedWithoutFramebuffer)
		}

		logger.logDebug("Receiving Framebuffer Update")

		let framebufferUpdate = try await VNCProtocol.FramebufferUpdate.receive(connection: connection,
																				framebuffer: framebuffer,
																				encodings: encodings,
																				logger: logger)

		logger.logDebug("Received Framebuffer Update: \(framebufferUpdate)")

		// Only pixels count as a picture: a Mac's first updates carry just status (display layout,
		// curtain state) as pseudo rectangles, and Adaptive DCT starts with its quantization tables
		// in an empty 0x0 rectangle.
		let hasPixels = framebufferUpdate.rectangles.contains { $0.width > 0 && $0.height > 0 }
		let startsAdaptiveDCT = !state.firstPictureReceived && !hasPixels
			&& framebufferUpdate.rectangles.contains { $0.encodingType == VNCProtocol.AppleAdaptiveDCTEncoding.type.rawValue }

		if hasPixels, let pixels = framebufferUpdate.rectangles.first(where: { $0.width > 0 && $0.height > 0 }) {
			recordPictureForStatistics(encodingType: pixels.encodingType)
		}

		if !state.firstPictureReceived, hasPixels || startsAdaptiveDCT {
			// A Mac sometimes answers the first requests and then ignores the next one (seen on an
			// M2 mini: two pictures, often black, then nothing while the screen changed). Its auto
			// updates (message 9) make it push changes itself, as after SetDisplay. Adaptive DCT
			// wants them right after its tables (per rootshell-vnc).
			if !state.appleAutoUpdateActive {
				try await sendAppleAutoUpdate()
				startAppleAutoUpdateRefresh()
			}

			if hasPixels {
				state.firstPictureReceived = true
				firstPictureReceived?(self)
			} else {
				// The tables used up the full request; ask again for the whole picture.
				try await VNCProtocol.FramebufferUpdateRequest(incremental: false,
															   xPosition: 0, yPosition: 0,
															   width: framebuffer.size.width,
															   height: framebuffer.size.height).send(connection: connection)
				logger.logDebug("Apple Adaptive DCT tables received; asked for the whole picture")
			}
		}

		// A rekey in this update applies from the next record on, before our next request.
		try applyPendingAppleRekey()

		// High Performance negotiation (1010 media messages, 1109/1110 status).
		try await handlePendingAppleMediaRects()

		// After SetDisplay the Mac may start the new display with its own pixel format; send ours
		// again before the full request (16-bit inside the record layer came out black otherwise).
		if state.appleResendPixelFormat {
			state.appleResendPixelFormat = false

			if let pixelFormat = state.pixelFormat {
				try await VNCProtocol.SetPixelFormat(pixelFormat: pixelFormat).send(connection: connection)
				logger.logDebug("Sent the pixel format again after a display switch")
			}

			// After SetDisplay the Mac answers update requests no more (seen on an M2 mini: one
			// picture, then nothing). Apple's auto updates (message 9) make it push changes itself.
			try await sendAppleAutoUpdate()
			startAppleAutoUpdateRefresh()
		}

		// With auto updates on, the Mac pushes changes: only the full request after a switch goes out.
		if state.appleAutoUpdateActive, state.incrementalUpdatesEnabled {
			return
		}

		/*
		// Write out the framebuffer for testing purposes
		try framebuffer.writeSurface()
		*/

		try await sendFramebufferUpdateRequest()
	}

	func handleSetColourMapEntriesMessage() async throws {
		guard let framebuffer = framebuffer else {
			throw VNCError.protocol(.setColourMapEntriesReceivedWithoutFramebuffer)
		}

		logger.logDebug("Receiving Colour Map Entries")

		let colourMapEntries = try await VNCProtocol.SetColourMapEntries.receive(connection: connection,
																				 logger: logger)

		logger.logDebug("Received Colour Map Entries")

		framebuffer.updateColorMap(colourMapEntries)
	}

	func handleServerCutTextMessage() async throws {
		logger.logDebug("Receiving Clipboard Text from Server")

		let serverCutText = try await VNCProtocol.ServerCutText.receive(connection: connection,
																		logger: logger)

		let text = serverCutText.text

		logger.logDebug("Received Clipboard Text from Server")

		guard settings.isClipboardRedirectionEnabled else {
			clipboardTextReceived?(self, text)
			return
		}

		clipboardMonitor.setTextFromServer(text)
	}

	func handleBellMessage() async throws {
		logger.logDebug("Receiving Bell Message from Server")

		_ = try await VNCProtocol.Bell.receive(connection: connection,
											   logger: logger)

		logger.logDebug("Received Bell Message from Server")

		systemSound.play()
	}

	func handleEndOfContinuousUpdatesMessage() async throws {
		let first = !state.areContinuousUpdatesSupported

		state.areContinuousUpdatesSupported = true
		state.areContinuousUpdatesEnabled = false

		if first {
			logger.logDebug("Continuous Updates supported (server sent EndOfContinuousUpdates)")
		} else {
			logger.logDebug("Disabling Continuous Updates")
		}

		try await sendFramebufferUpdateRequest()
	}
}
