import Foundation
import Combine

// Link the actual controller to a simulated helper and preflight. No live
// interface, registration, or production preferences are changed.
@MainActor final class TunnelConnection {
    static var states: [PreviousSession] = []
    static var opened = 0
    static var policyFails = false
    static var resume = true
    static var peer: FileHandle?

    func previousSession() async -> PreviousSession {
        Self.states.isEmpty ? .idle : Self.states.removeFirst()
    }
    func open(flags: Int? = nil) async -> FileHandle? {
        precondition(flags == 5 && Self.states.isEmpty)
        Self.opened += 1
        var pair: [Int32] = [-1,-1]
        precondition(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
        Self.peer = FileHandle(fileDescriptor:pair[1],closeOnDealloc:true)
        Self.peer?.write(Data("{\"event\":\"connected\"}\n".utf8))
        return FileHandle(fileDescriptor:pair[0],closeOnDealloc:true)
    }
}

@MainActor func diagnostic(_ tool: String, _ arguments: [String]) async -> (Int32,String) {
    switch tool {
    case "mpclient":
        if TunnelConnection.policyFails { return (1,"Сеть недоступна") }
        return (0,"{\"scope\":\"full\",\"recover\":true,\"resume\":\(TunnelConnection.resume),\"proxy\":false}")
    case "mpcapture":
        return (0,#"{"server":"test","interface":"en0","external":false,"suffixes":[],"checks":[]}"#)
    case "mptun":
        precondition(arguments == ["--verify-routes","--full"])
        return (0,"")
    default: fatalError(tool)
    }
}

@main struct RecoveryTest {
    @MainActor static func main() async {
        alarm(22)
        let suite = CommandLine.arguments[1]
        precondition(suite.hasPrefix("local.multipassport.recovery."))
        let store = UserDefaults(suiteName:suite)!
        let prefs = TUNPreferences(store)
        let controller = TUNController(preferences:prefs)
        controller.recover = true
        let watch = controller.$phase.sink {
            precondition($0 != .external && $0 != .handover)
        }
        defer { watch.cancel() }
        func waitUntil(_ ready: () -> Bool) async {
            while !ready() { try? await Task.sleep(nanoseconds:10_000_000) }
        }
        if CommandLine.arguments[2] == "fail" {
            TunnelConnection.policyFails = true
            controller.plan(compact:true)
            await waitUntil { controller.phase == .waiting }
            precondition(prefs.isPending && !controller.showPlan)
            precondition(store.synchronize())
            print("Первая попытка без сети. Выход до подтверждения TUN")
            return
        }
        defer { store.removePersistentDomain(forName:suite) }
        precondition(prefs.isPending)
        TunnelConnection.states = [.managed, .closing, .idle]
        controller.restoreOnLaunch()
        await waitUntil { controller.phase == .connected }
        precondition(controller.full && prefs.shouldResume && !prefs.isPending)
        precondition(TunnelConnection.opened == 1 && !controller.showPlan)
        controller.stop()
        try? TunnelConnection.peer?.close()
        await waitUntil { controller.phase == .off }
        precondition(!prefs.shouldResume)
        TunnelConnection.policyFails = true
        controller.plan(compact:true)
        await waitUntil { controller.phase == .waiting }
        controller.stop()
        precondition(!prefs.shouldResume && controller.phase == .off)
        TunnelConnection.policyFails = false
        TunnelConnection.resume = false
        prefs.request(recover:true,resumeEnabled:true)
        controller.restoreOnLaunch()
        await waitUntil { !controller.planning }
        precondition(!prefs.shouldResume && controller.phase == .off && TunnelConnection.opened == 1)
        TunnelConnection.resume = true
        controller.plan(compact:true)
        await waitUntil { controller.phase == .connected }
        let peer = TunnelConnection.peer!
        NetworkMonitor.shared.onChange?()
        precondition(peer.readData(ofLength:1) == Data("N".utf8))
        // A late event used to overwrite .stopping and restart recovery.
        controller.stop()
        peer.write(Data("{\"event\":\"checking\"}\n{\"event\":\"waiting\"}\n{\"event\":\"connected\"}\n".utf8))
        try? await Task.sleep(nanoseconds:150_000_000)
        precondition(controller.phase == .stopping && !prefs.shouldResume)
        NetworkMonitor.shared.onChange?()
        // Keep the old helper's socket open. Stop must still complete.
        await waitUntil { controller.phase == .off }
        precondition(!prefs.shouldResume && TunnelConnection.opened == 2)
        try? peer.close()
        controller.plan(compact:true)
        await waitUntil { controller.phase == .connected }
        try? TunnelConnection.peer?.close()
        await waitUntil { controller.phase == .waiting }
        NetworkMonitor.shared.onChange?()
        await waitUntil { controller.phase == .connected }
        precondition(prefs.shouldResume && TunnelConnection.opened == 4)
        controller.stop()
        try? TunnelConnection.peer?.close()
        await waitUntil { controller.phase == .off }
        precondition(!prefs.shouldResume)
        print("Проверены пробуждение, отмена при зависшем помощнике, повторный запуск и восстановление после разрыва")
    }
}
