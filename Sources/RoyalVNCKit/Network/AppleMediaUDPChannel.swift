#if canImport(Darwin)
import Darwin
import Dispatch
import Foundation

/// One UDP socket of Apple's High Performance media (see VNCConnection+AppleMedia.swift). The Mac
/// sends to the TCP peer's address on the port it offered, so the socket binds that same local
/// port and connects to the Mac's port (symmetric RTP, as rootshell-vnc does it).
///
/// Phase 1 only counts what arrives: datagrams, bytes and RTP/RTCP sources, logged every 5 s.
final class AppleMediaUDPChannel: @unchecked Sendable {
	let port: UInt16

	/// Gets every datagram and the channel it came on, on this channel's queue. Set before `start()`.
	var datagramHandler: ((Data, AppleMediaUDPChannel) -> Void)?

	private let descriptor: Int32
	private let queue: DispatchQueue
	private let logger: VNCLogger
	private var readSource: DispatchSourceRead?
	private var timer: DispatchSourceTimer?

	// Touched only on `queue`.
	private let started = DispatchTime.now().uptimeNanoseconds
	private var lastSend: UInt64 = 0
	private var hasReceived = false
	private var windowStart = DispatchTime.now().uptimeNanoseconds
	private var windowDatagrams = 0
	private var windowBytes = 0
	private var windowSources: [String: Int] = [:]
	private var totalDatagrams = 0
	private var totalBytes = 0

	/// An empty RTCP Receiver Report without an SRTCP trailer: the Mac drops it, but a NAT or
	/// firewall on the way learns the flow (rootshell-vnc's keepalive).
	private static let keepalive = Data([0x80, 0xC9, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00])

	init(remoteAddress: String, port: UInt16, logger: VNCLogger) throws {
		self.port = port
		self.logger = logger
		self.queue = DispatchQueue(label: "com.royalapps.royalvnc.applemedia.\(port)", qos: .userInteractive)

		// Normally numeric (the TCP peer's address); a host name only when that is unknown.
		var hints = addrinfo()
		hints.ai_socktype = SOCK_DGRAM
		hints.ai_protocol = IPPROTO_UDP

		var result: UnsafeMutablePointer<addrinfo>?
		guard getaddrinfo(remoteAddress, String(port), &hints, &result) == 0, let info = result else {
			throw VNCError.protocol(.invalidData)
		}
		defer { freeaddrinfo(result) }

		let family = info.pointee.ai_family
		let fd = socket(family, SOCK_DGRAM, IPPROTO_UDP)
		guard fd >= 0 else { throw VNCError.protocol(.invalidData) }

		var on: Int32 = 1
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, socklen_t(MemoryLayout<Int32>.size))
		setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, socklen_t(MemoryLayout<Int32>.size))
		var bufferSize: Int32 = 8 * 1024 * 1024
		setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufferSize, socklen_t(MemoryLayout<Int32>.size))

		let bound: Int32
		if family == AF_INET6 {
			var address = sockaddr_in6()
			address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
			address.sin6_family = sa_family_t(AF_INET6)
			address.sin6_port = port.bigEndian
			address.sin6_addr = in6addr_any
			bound = withUnsafePointer(to: &address) {
				$0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size)) }
			}
		} else {
			var address = sockaddr_in()
			address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
			address.sin_family = sa_family_t(AF_INET)
			address.sin_port = port.bigEndian
			address.sin_addr.s_addr = INADDR_ANY
			bound = withUnsafePointer(to: &address) {
				$0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
			}
		}

		guard bound == 0, connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 else {
			let code = errno
			Darwin.close(fd)
			logger.logError("Apple media UDP port \(port): bind or connect failed, errno \(code)")
			throw VNCError.protocol(.invalidData)
		}

		_ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
		descriptor = fd
	}

	func start() {
		let source = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: queue)
		source.setEventHandler { [weak self] in self?.drain() }
		source.setCancelHandler { [descriptor] in Darwin.close(descriptor) }
		readSource = source
		source.resume()

		// Every 500 ms until media arrives (for 10 s), then whenever 15 s passed without a send.
		let timer = DispatchSource.makeTimerSource(queue: queue)
		timer.schedule(deadline: .now() + .milliseconds(500), repeating: .milliseconds(500))
		timer.setEventHandler { [weak self] in self?.tick() }
		self.timer = timer
		timer.resume()

		queue.async { [weak self] in self?.sendKeepalive() }
	}

	func close() {
		queue.async { [self] in
			timer?.cancel()
			timer = nil
			readSource?.cancel()
			readSource = nil
			logger.logInfo("Apple media UDP port \(port) closed: \(totalDatagrams) datagrams, \(totalBytes) bytes in all")
		}
	}

	/// Sends one datagram to the Mac (from any thread).
	func send(_ datagram: Data) {
		queue.async { [self] in
			_ = datagram.withUnsafeBytes { Darwin.send(descriptor, $0.baseAddress, $0.count, 0) }
			lastSend = DispatchTime.now().uptimeNanoseconds
		}
	}

	private func sendKeepalive() {
		_ = Self.keepalive.withUnsafeBytes { Darwin.send(descriptor, $0.baseAddress, $0.count, 0) }
		lastSend = DispatchTime.now().uptimeNanoseconds
	}

	private func tick() {
		let now = DispatchTime.now().uptimeNanoseconds
		let opening = !hasReceived && now &- started < 10_000_000_000

		if opening || now &- lastSend >= 15_000_000_000 {
			sendKeepalive()
		}

		if now &- windowStart >= 5_000_000_000 {
			logWindow(now: now)
		}
	}

	private func drain() {
		var buffer = [UInt8](repeating: 0, count: 65_536)

		while true {
			let count = buffer.withUnsafeMutableBytes { recv(descriptor, $0.baseAddress, $0.count, 0) }
			guard count > 0 else { return }

			if !hasReceived {
				hasReceived = true
				let elapsed = Double(DispatchTime.now().uptimeNanoseconds &- started) / 1e9
				logger.logInfo("Apple media UDP port \(port): first datagram after \(String(format: "%.2f", elapsed)) s")
			}

			windowDatagrams += 1
			windowBytes += count
			totalDatagrams += 1
			totalBytes += count
			windowSources[Self.describeSource(buffer, count: count), default: 0] += 1

			datagramHandler?(Data(buffer[0..<count]), self)
		}
	}

	private func logWindow(now: UInt64) {
		let seconds = Double(now &- windowStart) / 1e9
		let megabits = Double(windowBytes) * 8 / seconds / 1e6
		let sources = windowSources.sorted { $0.value > $1.value }.map { "\($0.key)=\($0.value)" }.joined(separator: " ")

		logger.logInfo("Apple media UDP port \(port): \(windowDatagrams) datagrams, \(windowBytes) bytes, "
					   + "\(String(format: "%.2f", megabits)) Mbps in \(String(format: "%.1f", seconds)) s [\(sources)]")

		windowStart = now
		windowDatagrams = 0
		windowBytes = 0
		windowSources.removeAll(keepingCapacity: true)
	}

	/// "RTP pt100 ssrc0x1234abcd", "RTCP pt200 ssrc…", or "other" for anything that is not RTP v2.
	/// SRTP leaves these headers in clear.
	static func describeSource(_ bytes: [UInt8], count: Int) -> String {
		guard count >= 8, bytes[0] >> 6 == 2 else { return "other" }

		func uint32(_ offset: Int) -> UInt32 {
			bytes[offset..<offset + 4].reduce(0) { ($0 << 8) | UInt32($1) }
		}

		let type = bytes[1]

		if (200...206).contains(type) {
			return "RTCP pt\(type) ssrc0x\(String(uint32(4), radix: 16))"
		}

		guard count >= 12 else { return "other" }
		return "RTP pt\(type & 0x7f) ssrc0x\(String(uint32(8), radix: 16))"
	}
}
#endif
