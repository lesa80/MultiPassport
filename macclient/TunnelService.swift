import Foundation

// Both socket pairs originate in the daemon. The client supplies only mode
// flags. The privileged bootstrap namespace excludes user LaunchAgents.
@objc(MPTunnelService) protocol TunnelService {
    @objc(sessionState:) func sessionState(_ reply: @escaping (Int) -> Void)
    @objc(begin:reply:) func begin(_ flags: Int, reply: @escaping (FileHandle?) -> Void)
    @objc(capture:) func capture(_ reply: @escaping (FileHandle?) -> Void)
}

final class TunnelConnection {
    private let connection = NSXPCConnection(machServiceName: "local.multipassport.client2.tun", options: .privileged)

    init() {
        connection.remoteObjectInterface = NSXPCInterface(with: TunnelService.self)
        connection.resume()
    }

    deinit { connection.invalidate() }

    func previousSession() async -> PreviousSession {
        await withCheckedContinuation { continuation in
            let remote = connection.remoteObjectProxyWithErrorHandler { _ in
                continuation.resume(returning: .unavailable)
            } as! TunnelService
            remote.sessionState { code in
                continuation.resume(returning: PreviousSession(rawValue: code) ?? .unavailable)
            }
        }
    }

    func open(flags: Int? = nil) async -> FileHandle? {
        await withCheckedContinuation { continuation in
            let remote = connection.remoteObjectProxyWithErrorHandler { _ in
                continuation.resume(returning: nil)
            } as! TunnelService
            let receive: (FileHandle?) -> Void = { file in
                if let file {
                    var yes: Int32 = 1
                    guard fcntl(file.fileDescriptor,F_SETFD,FD_CLOEXEC) == 0,
                        setsockopt(file.fileDescriptor,SOL_SOCKET,SO_NOSIGPIPE,&yes,socklen_t(MemoryLayout.size(ofValue:yes))) == 0 else {
                        try? file.close()
                        continuation.resume(returning:nil)
                        return
                    }
                }
                continuation.resume(returning: file)
            }
            if let flags { remote.begin(flags,reply:receive) }
            else { remote.capture(receive) }
        }
    }
}
