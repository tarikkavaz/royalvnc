#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

// Apple's precise scrolling (RFB 3.889 message 0x17): one input event carries a whole
// scroll-wheel CGEvent (coarse, fixed-point and point deltas, scroll and momentum phases), so a
// trackpad scrolls a Mac smoothly and with momentum instead of in wheel clicks. A begin/end
// envelope around the finger contact lets the Mac lock the gesture to the view under the pointer.
// Layout per rootshell-vnc (MIT, https://github.com/kitknox/rootshell-vnc), not documented by Apple.

/// One scroll-wheel event in CGEvent terms. Axis 1 is vertical, axis 2 horizontal; positive
/// vertical is up, as in CGEvent. Phases use CGEvent's raw values.
public struct VNCAppleScrollEvent: Sendable, Equatable {
	/// `kCGScrollPhase` bits: began 1, changed 2, ended 4, cancelled 8, may begin 128.
	public enum Phase {
		public static let none: UInt32 = 0
		public static let began: UInt32 = 1
		public static let changed: UInt32 = 2
		public static let ended: UInt32 = 4
		public static let cancelled: UInt32 = 8
		public static let mayBegin: UInt32 = 128
	}

	/// `kCGMomentumScrollPhase` values: none 0, begin 1, continue 2, end 3.
	public enum MomentumPhase {
		public static let none: UInt32 = 0
		public static let began: UInt32 = 1
		public static let changed: UInt32 = 2
		public static let ended: UInt32 = 3
	}

	public var deltaY: Int16
	public var deltaX: Int16
	/// 16.16 fixed point.
	public var fixedDeltaY: Int32
	public var fixedDeltaX: Int32
	public var pointDeltaY: Int32
	public var pointDeltaX: Int32
	public var scrollPhase: UInt32
	public var momentumPhase: UInt32
	public var scrollCount: UInt32
	public var isContinuous: Bool
	public var isDirectionInvertedFromDevice: Bool
	/// Framebuffer position of the pointer.
	public var x: UInt16
	public var y: UInt16

	public init(deltaY: Int16, deltaX: Int16,
				fixedDeltaY: Int32, fixedDeltaX: Int32,
				pointDeltaY: Int32, pointDeltaX: Int32,
				scrollPhase: UInt32, momentumPhase: UInt32, scrollCount: UInt32,
				isContinuous: Bool, isDirectionInvertedFromDevice: Bool,
				x: UInt16, y: UInt16) {
		self.deltaY = deltaY
		self.deltaX = deltaX
		self.fixedDeltaY = fixedDeltaY
		self.fixedDeltaX = fixedDeltaX
		self.pointDeltaY = pointDeltaY
		self.pointDeltaX = pointDeltaX
		self.scrollPhase = scrollPhase
		self.momentumPhase = momentumPhase
		self.scrollCount = scrollCount
		self.isContinuous = isContinuous
		self.isDirectionInvertedFromDevice = isDirectionInvertedFromDevice
		self.x = x
		self.y = y
	}
}

#if os(macOS)
import CoreGraphics

public extension VNCAppleScrollEvent {
	/// Copies the scroll fields of a local scroll-wheel event.
	init(cgEvent: CGEvent, isDirectionInvertedFromDevice: Bool, x: UInt16, y: UInt16) {
		func integer(_ field: CGEventField) -> Int64 { cgEvent.getIntegerValueField(field) }
		func fixed(_ field: CGEventField) -> Int32 {
			Int32(clamping: Int64((cgEvent.getDoubleValueField(field) * 65_536).rounded()))
		}

		self.init(deltaY: Int16(clamping: integer(.scrollWheelEventDeltaAxis1)),
				  deltaX: Int16(clamping: integer(.scrollWheelEventDeltaAxis2)),
				  fixedDeltaY: fixed(.scrollWheelEventFixedPtDeltaAxis1),
				  fixedDeltaX: fixed(.scrollWheelEventFixedPtDeltaAxis2),
				  pointDeltaY: Int32(clamping: integer(.scrollWheelEventPointDeltaAxis1)),
				  pointDeltaX: Int32(clamping: integer(.scrollWheelEventPointDeltaAxis2)),
				  scrollPhase: UInt32(clamping: integer(.scrollWheelEventScrollPhase)),
				  momentumPhase: UInt32(clamping: integer(.scrollWheelEventMomentumPhase)),
				  scrollCount: UInt32(clamping: max(1, integer(.scrollWheelEventScrollCount))),
				  isContinuous: integer(.scrollWheelEventIsContinuous) != 0,
				  isDirectionInvertedFromDevice: isDirectionInvertedFromDevice,
				  x: x, y: y)
	}
}
#endif

// MARK: - Public API
public extension VNCConnection {
	/// The Mac accepts Apple's precise scroll events. Without it, scrolling falls back to wheel
	/// clicks (`mouseWheel`).
	var canSendAppleScroll: Bool {
		guard state.isAppleDialect, let bitmap = state.appleCommandBitmap else { return false }
		return VNCProtocol.AppleServerCapabilities.bitmap(bitmap, accepts: AppleMessageType.inputEvent)
	}

	/// Sends one scroll event. A scroll phase of `began` first moves the pointer there and opens
	/// the gesture envelope; `ended` or `cancelled` closes it after the event. Momentum events
	/// come after the envelope, as on a local trackpad.
	func sendAppleScroll(_ event: VNCAppleScrollEvent) {
		guard canSendAppleScroll, settings.inputMode != .none else { return }

		let position = normalizedMousePosition(x: event.x, y: event.y)
		var event = event
		event.x = position.x
		event.y = position.y

		if event.scrollPhase & VNCAppleScrollEvent.Phase.began != 0 {
			// The record carries coordinates, but the Mac hit-tests some views (WebKit) at its
			// own pointer, so move it first (per rootshell-vnc).
			enqueueMouseEvent(buttons: mouseButtonState, position: position)
			enqueueAppleInputEvent(Self.appleGestureMessage(began: true, x: event.x, y: event.y))
		}

		enqueueAppleInputEvent(Self.appleScrollMessage(event))

		if event.scrollPhase & (VNCAppleScrollEvent.Phase.ended | VNCAppleScrollEvent.Phase.cancelled) != 0 {
			enqueueAppleInputEvent(Self.appleGestureMessage(began: false, x: event.x, y: event.y))
		}
	}

	/// Sends one trackpad pinch step: `magnification` is the change since the last step (NSEvent's
	/// `magnification`), `phase` a scroll phase bit (began 1, changed 2, ended 4, cancelled 8).
	/// Began moves the pointer and opens the gesture envelope; ended or cancelled closes it.
	/// Layout per rootshell-vnc's AppleMagnifyEvent (input event version 2, subtype 3).
	func sendAppleMagnify(magnification: Double, phase: UInt32, x: UInt16, y: UInt16) {
		guard canSendAppleScroll, settings.inputMode != .none else { return }

		let position = normalizedMousePosition(x: x, y: y)

		if phase & VNCAppleScrollEvent.Phase.began != 0 {
			enqueueMouseEvent(buttons: mouseButtonState, position: position)
			enqueueAppleInputEvent(Self.appleGestureMessage(began: true, source: 6, x: position.x, y: position.y))
		}

		enqueueAppleInputEvent(Self.appleMagnifyMessage(magnification: magnification, phase: phase,
														x: position.x, y: position.y))

		if phase & (VNCAppleScrollEvent.Phase.ended | VNCAppleScrollEvent.Phase.cancelled) != 0 {
			enqueueAppleInputEvent(Self.appleGestureMessage(began: false, source: 6, x: position.x, y: position.y))
		}
	}
}

// MARK: - Messages
extension VNCConnection {
	/// `17 00 u16 54` then version 1, subtype 11 (scroll wheel), the three coarse deltas (i16),
	/// fixed-point deltas (i32), point deltas (i32), scroll phase, momentum phase, scroll count,
	/// flags (u32) and the position (u16). Each triple is X, Y, Z: horizontal first, unlike
	/// CGEvent's axis numbering (checked on a Mac: vertical first scrolls the wrong axis).
	static func appleScrollMessage(_ event: VNCAppleScrollEvent) -> Data {
		var data = Data([AppleMessageType.inputEvent, 0])
		data.append(UInt16(54), bigEndian: true)
		data.append(UInt16(1), bigEndian: true)
		data.append(UInt16(11), bigEndian: true)
		data.append(event.deltaX, bigEndian: true)
		data.append(event.deltaY, bigEndian: true)
		data.append(Int16(0), bigEndian: true)
		data.append(event.fixedDeltaX, bigEndian: true)
		data.append(event.fixedDeltaY, bigEndian: true)
		data.append(Int32(0), bigEndian: true)
		data.append(event.pointDeltaX, bigEndian: true)
		data.append(event.pointDeltaY, bigEndian: true)
		data.append(Int32(0), bigEndian: true)
		data.append(event.scrollPhase, bigEndian: true)
		data.append(event.momentumPhase, bigEndian: true)
		data.append(event.scrollCount, bigEndian: true)

		// Flags: bit 1 continuous (trackpad), bit 2 direction inverted from the device.
		var flags: UInt32 = 0
		if event.isContinuous { flags |= 1 << 1 }
		if event.isDirectionInvertedFromDevice { flags |= 1 << 2 }
		data.append(flags, bigEndian: true)

		data.append(event.x, bigEndian: true)
		data.append(event.y, bigEndian: true)
		return data
	}

	/// `17 00 u16 12` then version 1, kind (1 began, 2 ended), source subtype 3 (touch, u32)
	/// and the position.
	static func appleGestureMessage(began: Bool, source: UInt32 = 3, x: UInt16, y: UInt16) -> Data {
		var data = Data([AppleMessageType.inputEvent, 0])
		data.append(UInt16(12), bigEndian: true)
		data.append(UInt16(1), bigEndian: true)
		data.append(UInt16(began ? 1 : 2), bigEndian: true)
		data.append(source, bigEndian: true)
		data.append(x, bigEndian: true)
		data.append(y, bigEndian: true)
		return data
	}

	/// `17 00 u16 32` then version 2, subtype 3 (magnify), the magnification as a big-endian
	/// Float64, the position (u16), the phase (u64) and the gesture mask 4 (u64).
	static func appleMagnifyMessage(magnification: Double, phase: UInt32, x: UInt16, y: UInt16) -> Data {
		var data = Data([AppleMessageType.inputEvent, 0])
		data.append(UInt16(32), bigEndian: true)
		data.append(UInt16(2), bigEndian: true)
		data.append(UInt16(3), bigEndian: true)
		let bits = magnification.bitPattern
		data.append(UInt32(truncatingIfNeeded: bits >> 32), bigEndian: true)
		data.append(UInt32(truncatingIfNeeded: bits), bigEndian: true)
		data.append(x, bigEndian: true)
		data.append(y, bigEndian: true)
		data.append(UInt32(0), bigEndian: true)
		data.append(phase, bigEndian: true)
		data.append(UInt32(0), bigEndian: true)
		data.append(UInt32(4), bigEndian: true)
		return data
	}

	private func enqueueAppleInputEvent(_ data: Data) {
		enqueueClientToServerMessage(VNCProtocol.AppleRawMessage(messageType: AppleMessageType.inputEvent,
																data: data))
	}
}
