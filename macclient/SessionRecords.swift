import Foundation
import Darwin

// Read whatever is ready on the stream socket. Waiting for a full buffer
// would hide a short status line while the helper waits for user input.
func sessionRecords(_ file: FileHandle) -> AsyncStream<Data> {
    AsyncStream { continuation in
        DispatchQueue.global(qos:.userInitiated).async {
            defer { continuation.finish() }
            var buffer = [UInt8](repeating:0,count:16384)
            var pending = Data()
            while true {
                let count = Darwin.read(file.fileDescriptor,&buffer,buffer.count)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { return }
                pending.append(contentsOf:buffer.prefix(count))
                while let end = pending.firstIndex(of:10) {
                    let record = Data(pending[..<end])
                    pending.removeSubrange(...end)
                    if case .terminated = continuation.yield(record) { return }
                }
                if pending.count > 256 * 1024 {
                    shutdown(file.fileDescriptor,SHUT_RDWR)
                    return
                }
            }
        }
    }
}
