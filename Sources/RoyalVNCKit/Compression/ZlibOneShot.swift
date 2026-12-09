#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

@_implementationOnly import Z

/// Single-message zlib streams, as Apple's pasteboard messages use them: each message is a new
/// zlib stream (with header) that ends at a sync flush instead of a finished stream.
enum ZlibOneShot {
	static func deflateSyncFlush(_ input: Data) throws -> Data {
		var stream = z_stream()
		var status = deflateInit_(&stream, Z_DEFAULT_COMPRESSION, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size))

		guard status == Z_OK else {
			throw ZlibError.unknown(status: status, message: "deflateInit failed")
		}

		defer { deflateEnd(&stream) }

		var output = Data()
		var buffer = [UInt8](repeating: 0, count: 64 * 1024)
		var source = input

		try source.withUnsafeMutableBytes { (inputBytes: UnsafeMutableRawBufferPointer) in
			stream.next_in = inputBytes.bindMemory(to: Bytef.self).baseAddress
			stream.avail_in = uInt(inputBytes.count)

			repeat {
				let produced: Int = buffer.withUnsafeMutableBufferPointer { outputBytes in
					stream.next_out = outputBytes.baseAddress
					stream.avail_out = uInt(outputBytes.count)
					status = deflate(&stream, Z_SYNC_FLUSH)

					return outputBytes.count - Int(stream.avail_out)
				}

				guard status == Z_OK || status == Z_BUF_ERROR else {
					throw ZlibError.unknown(status: status, message: "deflate failed")
				}

				output.append(contentsOf: buffer[0..<produced])
			} while stream.avail_out == 0
		}

		return output
	}

	/// Inflates at most `maxOutput` bytes. Accepts streams that end at a sync flush or finish.
	static func inflate(_ input: Data, maxOutput: Int) throws -> Data {
		var stream = z_stream()
		var status = inflateInit_(&stream, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size))

		guard status == Z_OK else {
			throw ZlibError.unknown(status: status, message: "inflateInit failed")
		}

		defer { inflateEnd(&stream) }

		var output = Data()
		var buffer = [UInt8](repeating: 0, count: 64 * 1024)
		var source = input

		try source.withUnsafeMutableBytes { (inputBytes: UnsafeMutableRawBufferPointer) in
			stream.next_in = inputBytes.bindMemory(to: Bytef.self).baseAddress
			stream.avail_in = uInt(inputBytes.count)

			while true {
				let produced: Int = buffer.withUnsafeMutableBufferPointer { outputBytes in
					stream.next_out = outputBytes.baseAddress
					stream.avail_out = uInt(outputBytes.count)
					status = Z.inflate(&stream, Z_SYNC_FLUSH)

					return outputBytes.count - Int(stream.avail_out)
				}

				output.append(contentsOf: buffer[0..<produced])

				guard output.count <= maxOutput else {
					throw ZlibError.bufferError(message: "inflated data is larger than announced")
				}

				if status == Z_STREAM_END { break }

				guard status == Z_OK || status == Z_BUF_ERROR else {
					throw ZlibError.unknown(status: status, message: "inflate failed")
				}

				// All input used and nothing more pending: the sync-flushed stream is complete.
				if stream.avail_in == 0, produced < buffer.count { break }
			}
		}

		return output
	}
}
