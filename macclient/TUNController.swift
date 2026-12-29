import Foundation
import OSLog
import AppKit
import SystemConfiguration
import SwiftUI

struct ClientPolicy: Decodable {
    let binding: String?
    let groups: [ClientGroup]?
    var outside: [ClientGroup]? = nil
    let defaultQueue: [String]?
    let queueGroups: [String]?
    var queueOnly: Bool? = nil
    let scope: String
    let recover, proxy, resume: Bool
}

private let storeKey = "State:/Network/Service/MultiPassport2Pilot/DNS" as CFString

private func existingLease() -> Bool? {
    guard let store = SCDynamicStoreCreate(nil, "MultiPassport Client" as CFString, nil, nil),
          let configuration = SCDynamicStoreCopyValue(store, storeKey) as? [String:Any],
          let domains = configuration["SupplementalMatchDomains"] as? [String] else { return nil }
    return domains.contains("")
}

struct TUNReport: Decodable {
    let server, interface: String
    let external: Bool
    let suffixes, checks: [String]
}

@MainActor final class TUNController: ObservableObject {
    var traffic: TunnelTraffic { outlets.traffic }
    let outlets = OutletMonitor()
    typealias Phase = ConnectionPhase
    @Published private(set) var phase: Phase = .off {
        didSet {
            if oldValue != phase {
                if oldValue == .connected { traffic.end(); outlets.setActive(false) }
                if phase == .connected { traffic.begin(after:captureFrame); outlets.setActive(!device.isEmpty) }
                Logger(subsystem:"local.multipassport.client2", category:"session")
                    .notice("TUN \(String(describing: self.phase), privacy: .public)")
            }
        }
    }
    @Published private(set) var detail = ""
    @Published private(set) var device = ""
    @Published private(set) var activeServer = ""
    @Published private(set) var activeEndpoint = ""
    @Published private(set) var remote = false
    @Published private(set) var domains = 0
    @Published private(set) var trial = false
    @Published private(set) var deadline: Date?
    @Published private(set) var connectedAt: Date?
    private let preferences: TUNPreferences
    @Published private var scope = false
    var full: Bool {
        get { scope }
        set {
            guard !busy, !planning, !showPlan, phase != .external else { return }
            scope = newValue
            preferences.select(full:newValue)
        }
    }
    @Published var recover = UserDefaults.standard.object(forKey:"tunRecovery") as? Bool ?? true {
        didSet {
            UserDefaults.standard.set(recover,forKey:"tunRecovery")
            send(recover ? "1":"0")
            if !recover && phase == .waiting { stop() }
        }
    }
    @Published var showPlan = false
    private var compactPlan = false
    func planSheet(compact: Bool) -> Binding<Bool> {
        Binding(get: { self.showPlan && self.compactPlan == compact },
                set: { if self.compactPlan == compact { self.showPlan = $0 } })
    }
    @Published var planning = false
    @Published var report: TUNReport?
    @Published var problem = ""
    private(set) var activeUDP = ""
    private(set) var activeIPv6 = false
    private(set) var proxyEnabled = true
    private(set) var resumeEnabled = true
    var dnsActive: Bool { phase == .connected && existingLease() != nil }

    private var switches = GroupPreferences()
    func useServer(_ id: String, changed: Bool = false) {
        let root = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        let dir = id == "original" ? root.appendingPathComponent("MultiPassport2") :
            root.appendingPathComponent("MultiPassport2.servers").appendingPathComponent(id)
        switches = GroupPreferences(directory:dir)
        guard changed else { return }
        traffic.clear()
        cancelPlan()
        preferences.disconnect()
        binding = ""
        groups = []
        outside = []
        excluded = []
        order = GroupOrder(allowed:[],custom:nil)
        switchProblem = ""
        detail = ""
        activeServer = ""
        remote = false
    }
    private var binding = ""
    @Published private(set) var outside: [ClientGroup] = []
    @Published private(set) var groups: [ClientGroup] = []
    @Published private(set) var order = GroupOrder(allowed:[],custom:nil)
    @Published private(set) var excluded: Set<String> = [] {
        didSet {
            if full && phase == .connected && oldValue.isEmpty != excluded.isEmpty {
                send(excluded.isEmpty ? "g" : "G")
            }
        }
    }
    @Published private(set) var switchProblem = ""

    @Published private(set) var queueOnly = false

    func updateGroups(_ policy: ClientPolicy) {
        queueOnly = policy.queueOnly == true
        binding = policy.binding ?? ""
        groups = binding.isEmpty ? [] : policy.groups ?? []
        outside = binding.isEmpty ? [] : policy.outside ?? []
        do {
            let ids = Set(groups.map(\.id))
            let recommended = (policy.defaultQueue ?? []).filter(ids.contains)
            let allowed = policy.queueGroups?.filter(ids.contains) ?? recommended
            order = try switches.order(for:binding,allowed:allowed,
                recommended:policy.queueGroups == nil ? nil : recommended)
            excluded = try switches.excluded(for:binding).intersection(groups.map(\.id))
            switchProblem = ""
        } catch {
            order = GroupOrder(allowed:[],custom:nil)
            switchProblem = "Не удалось прочитать выбор подключений."
        }
    }

    func moveGroup(_ id: String, to index: Int?) {
        guard !binding.isEmpty, order.allowed.contains(id) else { return }
        let next = order.moving(id,to:index)
        let on = excluded.subtracting([id])
        do {
            try switches.save(on, order:next, for:binding)
            order = next
            excluded = on
            switchProblem = ""
        } catch { switchProblem = "Не удалось переместить интерфейс." }
    }

    func resetOrder() {
        setOrder(order.reset())
    }

    private func setOrder(_ next: GroupOrder) {
        guard !binding.isEmpty, next != order else { return }
        do {
            try switches.saveOrder(next, for:binding)
            order = next
            switchProblem = ""
        } catch { switchProblem = "Не удалось сохранить порядок подключений." }
    }

    func setGroup(_ id: String, enabled: Bool) {
        guard !binding.isEmpty, groups.contains(where:{ $0.id == id }) else { return }
        var next = excluded
        if enabled { next.remove(id) } else { next.insert(id) }
        do {
            try switches.save(next, for:binding)
            excluded = next
            switchProblem = ""
        } catch { switchProblem = "Не удалось сохранить выбор подключений." }
    }

    func updatePolicy(_ policy: ClientPolicy) {
        updateGroups(policy)
        proxyEnabled = policy.proxy
        if recover != policy.recover { recover = policy.recover }
        if resumeEnabled != policy.resume {
            resumeEnabled = policy.resume
            if phase == .connected && !trial {
                if resumeEnabled { preferences.connected(full:plannedFull,trial:false) }
                else { preferences.disconnect() }
            }
        }
    }

    var onNetworkChange: (() -> Void)?
    var onConnection: ((Bool)->Void)?
    private var planID = UUID()
    private var channel: FileHandle?
    private var helper: TunnelConnection?
    private var session = UUID()
    private var capture: Process?
    private var captureFrame: CaptureFrame?

    // Run networking in the same app context as the successful preview.
    // Only the authenticated root helper may offer a tunnel descriptor.
    private func runCapture(key: UUID) async {
        let file = await helper?.open()
        guard key == session, phase != .stopping else { return }
        guard let socket = file else {
            detail = "Нет канала для передачи TUN"
            return
        }
        defer { try? socket.close() }
        let worker = Process()
        worker.executableURL = binary.appendingPathComponent("mpcapture")
        worker.arguments = ["managed", plannedFull ? "full" : "scoped"]
        worker.standardInput = FileHandle.nullDevice
        worker.standardOutput = socket
        let stats = Pipe()
        worker.standardError = stats
        do {
            try worker.run()
            captureFrame = nil
            capture = worker
            let records = sessionRecords(stats.fileHandleForReading)
            Task { [weak self, weak worker] in
                let decoder = JSONDecoder()
                for await record in records {
                    guard let self, let worker, self.session == key, self.capture === worker else { return }
                    guard let frame = try? decoder.decode(CaptureFrame.self, from:record) else { continue }
                    self.captureFrame = frame
                    if self.phase == .connected { self.outlets.receive(frame) }
                }
            }
        } catch { detail = error.localizedDescription }
    }

    private func endCapture() {
        if let capture, capture.isRunning { capture.terminate() }
        capture = nil
        captureFrame = nil
    }
    private var plannedFull = false
    private var takeover = false
    private var binary: URL { Bundle.main.executableURL!.deletingLastPathComponent() }
    var busy: Bool { ![.off,.failed,.external].contains(phase) }
    var label: String {
        switch phase {
        case .off: return "TUN выключен"
        case .external: return "TUN запущен вне приложения"
        case .handover: return "Ожидание прежнего TUN"
        case .authorizing: return "Ожидание разрешения macOS"
        case .checking: return "Проверка подключения"
        case .starting: return "Проверка DNS и TUN"
        case .connected: return trial ? "Пробный TUN активен" : "TUN активен"
        case .waiting: return "Восстановление TUN"
        case .stopping: return "Отключение TUN"
        case .failed: return "TUN отключён"
        }
    }

    init(preferences: TUNPreferences = TUNPreferences()) {
        self.preferences = preferences
        NetworkMonitor.shared.onChange = { [weak self] in self?.physicalNetworkChanged() }
        scope = preferences.full
        Task { [weak self] in
            while self != nil {
                try? await Task.sleep(nanoseconds:2_000_000_000)
                if let self, self.phase == .external, !self.planning, !self.showPlan, existingLease() == nil {
                    self.scope = self.preferences.full
                    self.phase = .off
                    self.detail = ""
                }
            }
        }
    }
    private func physicalNetworkChanged() {
        onNetworkChange?()
        guard recover, !trial else { return }
        switch phase {
        case .waiting:
            if channel == nil { retry() } else { send("N") }
        case .connected, .starting, .checking:
            if channel != nil { send("N") }
        case .off, .failed:
            if planning && launchPending {
                // Invalidate the old network's preflight without clearing resume.
                planning = false
                plan(compact:true, restoring:restoringOnLaunch)
            }
        default: break
        }
    }
    func restoreOnLaunch() {
        if preferences.shouldResume || (CommandLine.arguments.contains("--handover") && existingLease() != nil) {
            plan(compact:true, restoring:true)
        } else if existingLease() != nil {
            // Discover a real Terminal session without initiating a connection.
            let id = planID
            Task {
                let state = await TunnelConnection().previousSession()
                guard planID == id, !busy, !planning, state == .standalone, let all = existingLease() else { return }
                scope = all
                phase = .external
            }
        }
    }

    private var launchRetries = 0
    private var launchPending = false
    private var restoringOnLaunch = false

    // The server may not be reachable when macOS opens login items.
    private func retryLaunch() {
        guard launchPending, let delay = preferences.retryInterval(attempt:launchRetries, recover:recover, manual:!restoringOnLaunch) else { return }
        launchRetries += 1
        let token = planID
        phase = .waiting
        deadline = Date().addingTimeInterval(Double(delay))
        Task {
            try? await Task.sleep(nanoseconds: UInt64(delay) * 1_000_000_000)
            guard planID == token, phase == .waiting, channel == nil else { return }
            retry()
        }
    }

    func cancelPlan() {
        if launchPending { preferences.disconnect() }
        launchPending = false
        launchRetries = 0
        planID = UUID()
        planning = false
        showPlan = false
        report = nil
        problem = ""
        if phase == .failed { phase = .off }
    }
    func plan(compact: Bool = false, restoring: Bool = false) {
        guard !busy && !planning else { return }
        if !showPlan { compactPlan = compact }
        takeover = phase == .external
        restoringOnLaunch = restoring
        launchPending = (compact || restoring) && !takeover
        if launchPending && !restoring { preferences.request(recover:recover, resumeEnabled:resumeEnabled) }
        let id = UUID()
        planID = id
        plannedFull = full
        planning = true
        problem = ""
        report = nil
        showPlan = !launchPending
        Task {
            // Wait for the old helper to finish unwinding even if its
            // temporary DNS has already disappeared. Cancellation invalidates id.
            let observer = TunnelConnection()
            var previous = await observer.previousSession()
            for _ in 0..<24 {
                guard planID == id else { return }
                guard previous == .closing || previous == .managed else { break }
                try? await Task.sleep(nanoseconds:250_000_000)
                guard planID == id else { return }
                previous = await observer.previousSession()
            }
            guard planID == id else { return }
            if previous == .standalone, let all = existingLease() {
                scope = all
                plannedFull = all
                phase = .external
                launchPending = false
                if !takeover && !CommandLine.arguments.contains("--handover") {
                    planning = false
                    if !restoring { preferences.disconnect() }
                    return
                }
                takeover = true
            } else if previous != .idle {
                planning = false
                problem = previous == .unavailable ? "Системный помощник недоступен." :
                    (previous == .managed ? "Подключение уже открыто в другом окне." : "Завершается предыдущее подключение.")
                Logger(subsystem:"local.multipassport.client2", category:"session")
                    .notice("Previous session: \(previous.rawValue, privacy: .public)")
                detail = problem
                phase = .failed
                retryLaunch()
                return
            } else if takeover {
                takeover = false
                phase = .off
                scope = preferences.full
                plannedFull = full
                launchPending = compact
                showPlan = !compact
            }
            let automatic = restoring || (compact && !takeover)
            let (status, answer) = await diagnostic("mpclient",["policy"])
            guard planID == id else { return }
            let policy: ClientPolicy?
            do {
                guard status == 0 else { throw CocoaError(.fileReadUnknown) }
                policy = try JSONDecoder().decode(ClientPolicy?.self,from:Data(answer.utf8))
            } catch {
                planning = false
                problem = status == 0 ? "Не удалось прочитать настройки устройства." : answer.trimmingCharacters(in:.whitespacesAndNewlines)
                if takeover { showPlan = true }
                else { detail = problem; phase = .failed; if launchPending { retryLaunch() } }
                return
            }
            if let policy {
                if restoring && !takeover && (!policy.resume || (preferences.isPending && !policy.recover)) {
                    cancelPlan()
                    phase = .off
                    return
                }
                if policy.scope == "proxy" {
                    updateGroups(policy)
                    cancelPlan()
                    guard !takeover else {
                        problem = "Для перехода в режим прокси завершите прежний сеанс."
                        showPlan = true
                        return
                    }
                    preferences.disconnect()
                    proxyEnabled = true
                    phase = .off
                    onConnection?(true)
                    return
                }
                plannedFull = policy.scope == "full"
                scope = plannedFull
                updatePolicy(policy)
            } else {
                proxyEnabled = true
                resumeEnabled = true
            }
            if launchPending && !restoring { preferences.request(recover:recover, resumeEnabled:resumeEnabled) }
            let (code,text) = await diagnostic("mpcapture",["plan",plannedFull ? "full":"scoped"])
            guard planID == id else { return }
            if code == 0, let ready = try? JSONDecoder().decode(TUNReport.self,from:Data(text.utf8)) {
                if !takeover {
                    let (rc,result) = await diagnostic("mptun",plannedFull ? ["--verify-routes","--full"]:["--verify-routes"])
                    guard planID == id else { return }
                    if rc != 0 { problem = result.trimmingCharacters(in:.whitespacesAndNewlines) }
                }
                if problem.isEmpty { report = ready }
            } else {
                problem = text.isEmpty ? "Нет ответа от сервера." : text.trimmingCharacters(in:.whitespacesAndNewlines)
            }
            planning = false
            if automatic {
                if report != nil && full == plannedFull { connect(trial:false) }
                else if takeover { showPlan = true }
                else { detail = problem; phase = .failed; if launchPending { retryLaunch() } }
            }
        }
    }
    func connect(trial: Bool) {
        guard !busy, !planning, report != nil, full == plannedFull, !(takeover && trial) else { return }
        showPlan = false
        self.trial = trial
        if trial { preferences.disconnect() }
        else if !takeover && !launchPending { preferences.request(recover:recover, resumeEnabled:resumeEnabled) }
        phase = .checking
        detail = ""
        let key = UUID()
        session = key
        let client = TunnelConnection()
        helper = client
        let flags = (plannedFull ? 1 : 0) | (trial ? 2 : 0) |
                    (recover && !trial ? 4 : 0) | (takeover ? 8 : 0)
        Task {
            let file = await client.open(flags:flags)
            guard key == session else { return }
            guard let file else {
                finish("Системный помощник недоступен. Проверьте установку MultiPassport.", retryable:true)
                return
            }
            channel = file
            await read(file,key:key)
        }
    }

    private func read(_ file: FileHandle,key: UUID) async {
        for await record in sessionRecords(file) {
            guard session == key else { return }
            // Shutdown wins over all queued records, including checking,
            // installed and waiting. EOF completes the stop.
            if phase == .stopping { continue }
            guard let msg = (try? JSONSerialization.jsonObject(with:record)) as? [String:Any] else { continue }
            let text = msg["message"] as? String ?? ""
            switch msg["event"] as? String {
            case "capture":
                if phase != .stopping { await runCapture(key:key) }
            case "stopCapture":
                endCapture()
            case "handover":
                phase = .handover
                detail = "Помощник готов. Завершите предыдущий сеанс TUN. Подключение продолжится автоматически."
            case "checking":
                phase = .checking; detail = ""; deadline = nil
            case "updated":
                domains = msg["domains"] as? Int ?? domains
            case "installed":
                activeUDP = msg["udp"] as? String ?? ""
                activeIPv6 = msg["ipv6"] as? Bool == true
                remote = msg["external"] as? Bool == true
                let kind = remote ? "Удалённо" : "Локально"
                activeEndpoint = msg["endpoint"] as? String ?? ""
                activeServer = kind + " · " + (msg["server"] as? String ?? "")
                device = msg["interface"] as? String ?? ""
                domains = msg["domains"] as? Int ?? 0
                phase = .starting
                if trial { deadline = Date().addingTimeInterval(60) }
            case "connected":
                guard phase != .stopping else { continue }
                if phase != .connected {
                    launchPending = false
                    launchRetries = 0
                    connectedAt = Date()
                    if resumeEnabled { preferences.connected(full:plannedFull,trial:trial) }
                    else if !trial { preferences.select(full:plannedFull) }
                    onConnection?(true)
                }
                phase = .connected
                detail = ""
            case "problem": detail = text
            case "waiting":
                phase = .waiting; device = ""; domains = 0; activeServer = ""
                detail = text
                deadline = Date().addingTimeInterval(msg["delay"] as? Double ?? 3)
            case "flow":
                if let flow = msg["data"] as? [String: Any], let code = flow["systemCheck"] as? String,
                   ["hello", "tuple", "socket", "channel", "timeout", "policy"].contains(code) {
                    Logger(subsystem: "local.multipassport.client2", category: "capture")
                        .notice("Проверка системного HTTPS не пройдена (\(code, privacy: .public))")
                }
                continue
            case "finished": finish(text); return
            default: break
            }
        }
        if key == session { finish(phase == .stopping ? "" : "Связь с помощником потеряна. Проверьте состояние TUN.", retryable:true) }
    }
    private func send(_ value:String) {
        try? channel?.write(contentsOf:Data(value.utf8))
    }
    func retry() {
        guard phase == .waiting else { return }
        if launchPending && channel == nil {
            deadline = nil
            phase = .off
            plan(compact:true, restoring:restoringOnLaunch)
        } else {
            send("R")
        }
    }
    func stop(quitting: Bool = false) {
        guard busy && phase != .stopping else { return }
        if !quitting { preferences.disconnect() }
        phase = .stopping
        deadline = nil
        endCapture()
        if let file = channel {
            _ = shutdown(file.fileDescriptor,SHUT_WR)
            let key = session
            Task { [weak self] in
                try? await Task.sleep(nanoseconds:5_000_000_000)
                guard let self, self.session == key, self.phase == .stopping else { return }
                Logger(subsystem:"local.multipassport.client2", category:"session")
                    .error("Stop acknowledgement timed out")
                // Unblock the reader and invalidate our own XPC lease. A new
                // plan must still wait for the helper to confirm idle.
                if let channel = self.channel { _ = shutdown(channel.fileDescriptor,SHUT_RDWR) }
                self.finish("")
            }
        } else {
            finish("")
        }
    }
    private func finish(_ message:String, retryable:Bool = false) {
        onConnection?(false)
        let retry = retryable && recover && !trial && !takeover && phase != .stopping
        if !retry && !trial && connectedAt != nil && phase != .stopping { preferences.disconnect() }
        planID = UUID()
        session = UUID()
        launchPending = retry
        endCapture()
        channel = nil
        helper = nil
        deadline = nil
        connectedAt = nil
        device = ""
        activeServer = ""
        domains = 0
        trial = false
        scope = preferences.full
        phase = message.isEmpty ? .off : .failed
        detail = message
        if retry { retryLaunch() }
        else { launchRetries = 0 }
    }
}
