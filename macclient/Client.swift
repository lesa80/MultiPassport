import SwiftUI
import AppKit
import ServiceManagement
import UniformTypeIdentifiers

private struct Message: Decodable {
    var listen: String?
    var server: String?
    var external: Bool?
}

private func executable(_ name: String) -> URL {
    Bundle.main.executableURL!.deletingLastPathComponent().appendingPathComponent(name)
}
func diagnostic(_ tool: String, _ arguments: [String], input: String? = nil) async -> (Int32, String) {
    await Task.detached {
        let process = Process(), out = Pipe()
        process.executableURL = executable(tool)
        process.arguments = arguments
        process.standardOutput = out
        process.standardError = out
        let stdin = Pipe()
        if input != nil { process.standardInput = stdin }
        do {
            try process.run()
            if let input {
                try stdin.fileHandleForWriting.write(contentsOf: Data(input.utf8))
                try stdin.fileHandleForWriting.close()
            }
            let data = out.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return (process.terminationStatus, String(decoding: data, as: UTF8.self))
        } catch { return (Int32(1), error.localizedDescription) }
    }.value
}

private struct ServerPath: Decodable, Equatable {
    let address: String
    let external: Bool
}

private struct SavedServer: Identifiable, Decodable, Equatable {
    let id, name, address: String
    let paths: [ServerPath]
    let selected: Bool
}

@MainActor private final class Model: ObservableObject {
    @Published var openingPanel = false
    func openPanel() {
        guard !openingPanel else { return }
        openingPanel = true
        Task {
            defer { openingPanel = false }
            let result = await PanelLauncher.start(client: executable("mpclient"))
            if let url = result.url, NSWorkspace.shared.open(url) { return }
            let alert = NSAlert()
            alert.messageText = "Не удалось открыть веб-интерфейс"
            alert.informativeText = result.message
            NSApp.activate(ignoringOtherApps: true)
            alert.runModal()
        }
    }
    @Published var address = ""
    @Published private(set) var proxyEndpoint = ""
    private(set) var proxyExternal = false
    @Published var status = "Отключён"
    @Published var issue = ""
    @Published var starting = false
    @Published var adding = false
    @Published var pairing = false { didSet { if !pairing { adding = false } } }
    @Published var pendingRemoval: SavedServer?
    @Published var joining = false
    @Published var pairError = ""
    @Published var code = ""
    @Published private(set) var servers: [SavedServer] = []
    @Published private(set) var loading = true
    var selected: SavedServer? { servers.first(where: { $0.selected }) }
    var registered: Bool { selected != nil }

    private func refreshServers() async {
        let version = generation
        let (status, text) = await diagnostic("mpclient", ["catalog"])
        guard status == 0, version == generation,
              let rows = try? JSONDecoder().decode([SavedServer].self, from:Data(text.utf8)) else { return }
        if servers != rows { servers = rows }
    }

    private var agent: Process?
    private(set) var launched = false
    private func recordState() {
        let folder = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/MultiPassport2")
        let data = try? JSONEncoder().encode(["status":status,"listen":address,"issue":issue,"pid":String(ProcessInfo.processInfo.processIdentifier),"version":Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? ""])
        try? data?.write(to:folder.appendingPathComponent("last-status.json"),options:.atomic)
    }
    func launchOnce(tun: TUNController) {
        guard !launched else { return }
        launched = true
        if Bundle.main.bundlePath == "/Applications/MultiPassport Client.app",
           !UserDefaults.standard.bool(forKey:"loginRegistrationRequested") {
            do {
                if SMAppService.mainApp.status == .notRegistered {
                    try SMAppService.mainApp.register()
                }
                UserDefaults.standard.set(true,forKey:"loginRegistrationRequested")
            } catch {
                NSLog("Не удалось добавить клиент в объекты входа: %@",error.localizedDescription)
            }
        }
        UserDefaults.standard.set(SMAppService.mainApp.status.rawValue,forKey:"loginServiceStatus")
        tun.onNetworkChange = { [weak self] in
            guard let self, online, let agent, agent.isRunning else { return }
            // Keep the loopback listener alive while its upstream changes.
            kill(agent.processIdentifier, SIGUSR1)
        }
        tun.onConnection = { [weak self, weak tun] active in
            guard let self, let tun else { return }
            if active && tun.proxyEnabled {
                if !online && !starting { start() }
            } else { stop() }
        }
        Task {
            await refreshServers()
            loading = false
            if let selected {
                tun.useServer(selected.id)
                tun.restoreOnLaunch()
            }
        }
        Task { [weak self, weak tun] in
            while let self, let tun {
                await self.sync(tun)
                try? await Task.sleep(nanoseconds:10_000_000_000)
            }
        }
    }

    private func sync(_ tun: TUNController) async {
        let proxyOnly = tun.phase == .off && online
        guard registered, !joining, !tun.trial, !tun.planning,
              tun.phase == .connected || tun.phase == .waiting || proxyOnly else { return }
        let started = tun.connectedAt, version = generation
        let values: [String:Any] = [
            "scope": proxyOnly ? "proxy" : (tun.full ? "full" : "scoped"),
            "udp": proxyOnly ? "" : tun.activeUDP, "ipv6": !proxyOnly && tun.activeIPv6,
            "recover": !proxyOnly && tun.recover, "resume": !proxyOnly && tun.resumeEnabled,
            "interface": tun.device, "domains": tun.domains, "dns": tun.dnsActive,
            "remote": tun.remote, "state": tun.phase == .waiting ? "waiting" : "connected",
            "proxyPort": Int(address.split(separator:":").last ?? "") ?? 0,
            "started": Int64((started?.timeIntervalSince1970 ?? 0)*1000),
            "build": Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? ""
        ]
        guard let data = try? JSONSerialization.data(withJSONObject:values) else { return }
        let (code,text) = await diagnostic("mpclient",["-supervised","sync"],input:String(decoding:data,as:UTF8.self))
        if code == 0 && !joining { await refreshServers() }
        guard code == 0, generation == version, started == tun.connectedAt,
              let policy = try? JSONDecoder().decode(ClientPolicy.self, from:Data(text.utf8)) else { return }
        if proxyOnly && tun.phase == .off && online { tun.updateGroups(policy); return }
        guard tun.phase == .connected, policy.scope == (tun.full ? "full" : "scoped") else { return }
        tun.updatePolicy(policy)
        if tun.proxyEnabled {
            if !online && !starting { start() }
        } else if online || starting { stop() }
    }

    func state(_ tun: TUNController) -> ConnectionState {
        ConnectionState(registered: registered, phase: tun.phase, planning: tun.planning,
                        proxy: online || starting, detail: tun.detail, full: tun.full, trial: tun.trial)
    }
    func perform(_ tun: TUNController) {
        guard !loading && !joining && !pairing && !tun.showPlan else { return }
        switch state(tun).action {
        case .pair: pairError = ""; pairing = true
        case .connect, .takeover: tun.plan(compact:true)
        case .disconnect: stop(); tun.stop()
        case .retry:
            if tun.phase == .waiting { tun.retry() }
            else { tun.plan(compact:true) }
        case .cancel:
            if tun.planning { tun.cancelPlan() }
            else { stop(); tun.stop() }
        case .stopProxy: stop()
        case .stopping: break
        }
    }
    func removeServer(_ server: SavedServer, tun: TUNController) {
        guard !joining, !loading, servers.contains(server) else { return }
        if server.selected && (tun.busy || tun.planning || tun.showPlan || tun.phase == .external || online || starting) {
            pairError = "Сначала отключитесь от этого сервера."
            return
        }
        joining = true
        pairError = ""
        if server.selected { generation = UUID() }
        Task {
            defer { joining = false }
            let (status, _) = await diagnostic("mpclient", ["remove",server.id])
            await refreshServers()
            guard status == 0, !servers.contains(where: { $0.id == server.id }) else {
                pairError = "Не удалось удалить сервер с этого Mac."
                return
            }
            if server.selected {
                tun.useServer(selected?.id ?? "original", changed:true)
                code = ""
                if servers.isEmpty { pairing = false }
            }
        }
    }

    func changeServer(_ tun: TUNController, to id: String? = nil) {
        guard !joining, !tun.planning, !tun.showPlan, tun.phase != .external,
              tun.phase != .stopping else { return }
        let resume = tun.busy || online || starting
        let invitation = code.trimmingCharacters(in: .whitespacesAndNewlines)
        joining = true
        pairError = ""
        stop()
        tun.stop()
        Task {
            defer { joining = false }
            for _ in 0..<90 {
                if !tun.busy { break }
                try? await Task.sleep(nanoseconds: 100_000_000)
            }
            guard !tun.busy else {
                pairError = "Дождитесь завершения подключения и повторите попытку."
                return
            }
            let (status, text) = await diagnostic("mpclient", id.map { ["select", $0] } ?? ["add"],
                                                  input: id == nil ? invitation : nil)
            await refreshServers()
            if status == 0, let selected {
                tun.useServer(selected.id, changed: true)
                pairing = false
            } else if text.contains("уже добавлен") {
                pairError = "Этот сервер уже в списке."
            } else {
                pairError = id == nil ? "Проверьте код и доступность сервера." : "Не удалось выбрать сервер."
            }
            if resume && registered { tun.plan(compact:true) }
        }
    }
    private var generation = UUID()
    var online: Bool { !address.isEmpty }
    func stop() {
        generation = UUID()
        if let agent, agent.isRunning { agent.terminate() }
        agent = nil
        address = ""
        starting = false
        status = "Отключён"
        issue = ""
        recordState()
    }
    func start() {
        stop()
        let version = generation
        let task = Process(), out = Pipe()
        task.executableURL = executable("mpclient")
        task.arguments = ["-supervised", "serve"]
        task.standardOutput = out
        task.standardError = out
        starting = true
        status = "Проверяем сервер…"
        recordState()
        do { try task.run() }
        catch { starting = false; status = "Нет подключения"; issue = error.localizedDescription; recordState(); return }
        agent = task
        Task {
            do {
                for try await line in out.fileHandleForReading.bytes.lines {
                    guard version == generation else { return }
                    if let message = try? JSONDecoder().decode(Message.self,from: Data(line.utf8)) {
                        if let port = message.listen {
                            proxyExternal = message.external == true
                            proxyEndpoint = message.server ?? ""
                            address = port
                            status = "Прокси запущен"
                            starting = false
                        } else { continue }
                    } else { issue = line }
                    recordState()
                }
            } catch { if version == generation { issue = error.localizedDescription } }
            if version == generation { starting = false; address = ""; status = "Нет подключения"; recordState() }
        }
    }
}

private struct PlanView: View {
    @ObservedObject var tun: TUNController
    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            Text("Проверка TUN").font(.title2.bold())
            if tun.planning {
                ProgressView("Проверяем сеть и привязку к серверу…")
            } else if let p = tun.report {
                Label("\(p.external ? "Удалённо" : "Локально") · \(p.server) через \(p.interface)", systemImage:"checkmark.circle.fill").foregroundStyle(.green)
                Text(tun.full ? "Публичный трафик и DNS по настройкам устройства." : "Домены профиля · DNS-суффиксов \(p.suffixes.count)")
                ForEach(p.checks,id:\.self) { Text($0).font(.callout.monospaced()).textSelection(.enabled) }
                if tun.phase == .external {
                    Text("Оставьте прежний TUN включённым до сообщения о готовности помощника. После перехода управление будет в приложении.")
                }
                Text(tun.recover ? "При сбое приложение снимет временные настройки и повторит подключение. Пробный режим завершается без повторов." : "При сбое временные настройки будут сняты. Повторный запуск вручную.")
                Text("Системный помощник отключит TUN при выходе из приложения.").foregroundStyle(.secondary)
            } else {
                Label("Запуск недоступен",systemImage:"exclamationmark.triangle").foregroundStyle(.orange)
                Text(tun.problem).textSelection(.enabled)
            }
            HStack {
                Button("Отмена"){tun.cancelPlan()}.keyboardShortcut(.cancelAction)
                Spacer()
                if tun.report != nil {
                    if tun.phase != .external { Button("Проба на 60 с"){ tun.connect(trial:true) } }
                    Button(tun.phase == .external ? "Подготовить переход" : "Включить TUN"){ tun.connect(trial:false) }.buttonStyle(.borderedProminent)
                } else if !tun.planning { Button("Проверить ещё раз"){tun.plan()} }
            }
        }.padding(22).frame(width:540)
    }
}

@MainActor private final class InvitationForm: ObservableObject {
    @Published var scanning = false
    @Published var picking = false
    @Published var imageURL: URL?
    @Published var issue = ""
    @Published var addresses = ""
    @Published var validated = ""
}

private struct PairView: View {
    @StateObject private var scan = InvitationForm()
    @ObservedObject var model: Model
    @ObservedObject var tun: TUNController
    private var busy: Bool { model.joining || scan.scanning || scan.imageURL != nil }

    private func accept(_ value: String?, failure: String) {
        model.code = value ?? ""
        scan.issue = value == nil ? failure : ""
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Добавить сервер").font(.title2.bold())
            Text("Откройте приглашение из раздела «Клиенты» на сервере.")
                .fixedSize(horizontal: false, vertical: true)
            if scan.scanning {
                InvitationScanner { value in
                    guard scan.scanning else { return }
                    scan.scanning = false
                    accept(value, failure: "Камера недоступна. Проверьте разрешение или выберите изображение.")
                }.frame(height: 210).clipShape(RoundedRectangle(cornerRadius: 10))
                Button("Остановить камеру") { scan.scanning = false }
            } else {
                HStack {
                    Button { scan.issue = ""; scan.scanning = true } label: {
                        Label("Сканировать QR-код", systemImage: "qrcode.viewfinder")
                    }
                    Button { scan.picking = true } label: {
                        Label("Выбрать изображение…", systemImage: "photo")
                    }
                }.disabled(busy)
                if scan.imageURL != nil { ProgressView("Читаем QR-код…").controlSize(.small) }
            }
            SecureField("Одноразовый код", text: Binding(get: { model.code }, set: {
                scan.issue = ""
                model.code = $0
            })).textFieldStyle(.roundedBorder).controlSize(.large)
                .disabled(busy)
                .task(id: model.code) {
                    let raw = model.code
                    scan.validated = ""
                    scan.addresses = ""
                    model.pairError = ""
                    guard !raw.isEmpty, raw.utf8.count <= 512 else { return }
                    try? await Task.sleep(nanoseconds: 180_000_000)
                    guard !Task.isCancelled else { return }
                    let (status, result) = await diagnostic("mpclient", ["invitation"], input: raw)
                    guard !Task.isCancelled, raw == model.code else { return }
                    if status == 0 {
                        scan.addresses = result.trimmingCharacters(in: .whitespacesAndNewlines)
                        scan.validated = raw
                    } else { model.pairError = "Проверьте одноразовый код." }
                }
            if !scan.addresses.isEmpty {
                Text(scan.addresses).monospacedDigit().textSelection(.enabled)
            }
            if !scan.issue.isEmpty || !model.pairError.isEmpty {
                Text(scan.issue.isEmpty ? model.pairError : scan.issue).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button("Отмена") { model.pairing = false }.disabled(model.joining)
                Spacer()
                if model.joining { ProgressView().controlSize(.small) }
                Button(tun.busy || model.online ? "Добавить и подключиться" : "Добавить сервер") { model.changeServer(tun) }
                    .buttonStyle(.borderedProminent)
                    .disabled(busy || scan.validated != model.code || model.code.isEmpty || model.code.utf8.count > 512 || tun.planning || tun.phase == .external || tun.phase == .stopping)
            }
        }.padding(22).frame(width:460).interactiveDismissDisabled(model.joining).onDisappear { model.code = "" }
        .fileImporter(isPresented: $scan.picking, allowedContentTypes: [.image]) { result in
            switch result {
            case .success(let url):
                scan.issue = ""
                scan.imageURL = url
            case .failure:
                accept(nil, failure: "Не удалось открыть изображение.")
            }
        }
        .task(id: scan.imageURL) {
            guard let url = scan.imageURL else { return }
            let value = await Task.detached(priority: .userInitiated) { QRReader.readFile(url) }.value
            guard !Task.isCancelled else { return }
            accept(value, failure: "Не удалось прочитать приглашение. Выберите изображение с одним QR-кодом MultiPassport.")
            scan.imageURL = nil
        }
    }
}

private struct ServerPicker: View {
    @ObservedObject var model: Model
    @ObservedObject var tun: TUNController

    private final class PathStatus: ObservableObject {
        @Published var checks: [String:[String:Bool]]?
        @Published var refresh = UUID()
    }
    @StateObject private var probe = PathStatus()

    private var active: String {
        if tun.phase == .connected { return tun.activeEndpoint }
        return tun.phase == .off && model.online ? model.proxyEndpoint : ""
    }
    private func paths(_ server: SavedServer) -> [ServerPath] {
        var list = server.paths
        if server.selected && !active.isEmpty && !list.contains(where: { $0.address == active }) {
            list.append(ServerPath(address:active, external:tun.phase == .connected ? tun.remote : model.proxyExternal))
        }
        return list
    }
    private func card(_ server: SavedServer) -> some View {
        VStack(alignment:.leading, spacing:8) {
            HStack(spacing:8) {
                Image(systemName:"server.rack").foregroundStyle(.secondary)
                Text(server.name).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                Spacer()
                if server.selected {
                    Label(active.isEmpty ? "Выбран" : "Подключено", systemImage:"checkmark")
                        .foregroundStyle(Color.accentColor).font(.callout)
                }
            }
            ForEach(paths(server), id: \.address) { path in
                let current = server.selected && active == path.address
                let result = probe.checks?[server.id]?[path.address]
                let status = result.map { $0 ? "Доступен" : "Нет связи" } ?? (probe.checks == nil ? "Проверка…" : "Не проверен")
                HStack(spacing:6) {
                    Text(path.external ? "Внешний" : "Локальный").frame(width:78, alignment:.leading)
                    Text(path.address).monospacedDigit().lineLimit(1).truncationMode(.middle).help(path.address)
                    Spacer(minLength:4)
                    if current {
                        Label("Активен", systemImage:"checkmark.circle.fill").foregroundStyle(.green)
                    } else { Text(status) }
                }.font(.callout).foregroundStyle(.secondary)
            }
        }.padding(12).contentShape(Rectangle())
         .background(server.selected ? Color.accentColor.opacity(0.09) : .clear, in: RoundedRectangle(cornerRadius:10))
    }
    private var checkID: [String] {
        [probe.refresh.uuidString, active] + model.servers.flatMap { [$0.id] + $0.paths.map(\.address) }
    }
    var body: some View {
        if model.adding || !model.registered {
            PairView(model:model, tun:tun)
        } else {
            VStack(alignment:.leading,spacing:16) {
                HStack {
                    Text("Серверы").font(.title2.bold())
                    Spacer()
                    if model.joining { ProgressView().controlSize(.small) }
                    Button { probe.refresh = UUID() } label: {
                        Image(systemName:"arrow.clockwise")
                    }.disabled(probe.checks == nil).help("Проверить адреса").accessibilityLabel("Проверить адреса")
                    Button("Готово") { model.pairing = false }.keyboardShortcut(.cancelAction)
                }
                ScrollView {
                    VStack(spacing:4) {
                        ForEach(model.servers) { server in
                            HStack(spacing:4) {
                                Button {
                                    if server.selected { model.pairing = false }
                                    else { model.changeServer(tun, to:server.id) }
                                } label: {
                                    card(server)
                                }.buttonStyle(.plain)
                                Button(role:.destructive) {
                                    model.pendingRemoval = server
                                } label: {
                                    Image(systemName:"trash").frame(width:28,height:32)
                                }.buttonStyle(.borderless).help("Удалить с Mac · " + server.name)
                                 .accessibilityLabel("Удалить " + server.name)
                            }
                        }
                    }
                }.frame(height:min(360, CGFloat(model.servers.reduce(0) { $0 + 58 + 26 * paths($1).count })))
                if !model.pairError.isEmpty { Text(model.pairError).foregroundStyle(.red) }
                Button { model.pairError = ""; model.adding = true } label: {
                    Label("Добавить сервер",systemImage:"plus")
                }.controlSize(.large)
            }.padding(22).frame(width:476).disabled(model.joining).interactiveDismissDisabled(model.joining)
            .task(id:checkID) {
                probe.checks = nil
                let (code, text) = await diagnostic("mpclient", ["paths"])
                guard !Task.isCancelled else { return }
                probe.checks = code == 0 ? (try? JSONDecoder().decode([String:[String:Bool]].self, from:Data(text.utf8))) ?? [:] : [:]
            }
            .alert(item:$model.pendingRemoval) { server in
                Alert(title:Text("Удалить «" + server.name + "» с Mac?"),
                      message:Text(server.address + "\nПривязка и настройки этого сервера будут удалены с Mac. Для повторного подключения понадобится новый код."),
                      primaryButton:.destructive(Text("Удалить")) { model.removeServer(server,tun:tun) },
                      secondaryButton:.cancel(Text("Отмена")))
            }
        }
    }
}

@main struct ClientApp: App {
    @StateObject private var model = Model()
    @StateObject private var tun = TUNController()
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openWindow) private var openWindow
    var body: some Scene {
        Window("MultiPassport",id:"connection") {
            ConnectionView(tun:tun,model:model)
                .sheet(isPresented:$model.pairing) { ServerPicker(model:model,tun:tun) }
                .sheet(isPresented:tun.planSheet(compact:true)) { PlanView(tun:tun) }
                .onAppear { model.launchOnce(tun:tun) }
                .onReceive(NotificationCenter.default.publisher(for:NSApplication.willTerminateNotification)) { _ in
                    tun.stop(quitting:true)
                    model.stop()
                }
        }.windowResizability(.contentSize).defaultLaunchBehavior(.presented).restorationBehavior(.disabled)
        .onChange(of:scenePhase,initial:true) { _,phase in
            // Restoring a saved workspace can suppress the default window.
            if phase == .active && !model.launched { openWindow(id:"connection") }
        }
        MenuBarExtra {
            let state = model.state(tun)
            Button(state.action.rawValue) {
                if !tun.busy { showConnection() }
                model.perform(tun)
            }.disabled(model.joining || model.pairing || tun.showPlan || tun.phase == .stopping)
            Button("Открыть MultiPassport") { showConnection() }
            if model.registered {
                Button(model.openingPanel ? "Открываем…" : "Веб-интерфейс") { model.openPanel() }
                    .disabled(model.openingPanel || model.joining)
            }
            Divider()
            Button("Лицензии…") {
                if let url = Bundle.main.url(forResource: "NOTICES", withExtension: "txt") {
                    NSWorkspace.shared.open(url)
                }
            }
            Button("Выйти") {
                if tun.busy || model.online {
                    let alert = NSAlert()
                    alert.messageText = "Выйти из MultiPassport?"
                    alert.informativeText = "Соединение закроется. Чтобы оставить его активным, просто закройте окно."
                    alert.addButton(withTitle:"Остаться")
                    alert.addButton(withTitle:"Отключиться и выйти")
                    NSApp.activate(ignoringOtherApps:true)
                    guard alert.runModal() == .alertSecondButtonReturn else { return }
                }
                tun.stop(quitting:true)
                model.stop()
                NSApplication.shared.terminate(nil)
            }
        } label: {
            TrayMark(tun:tun, model:model)
        }
    }

    private func showConnection() {
        openWindow(id:"connection")
        NSApp.activate(ignoringOtherApps:true)
    }
}

private struct TrayMark: View {
    @ObservedObject var tun: TUNController
    @ObservedObject var model: Model

    private static func template(_ name: String) -> NSImage {
        guard let url = Bundle.main.url(forResource:name, withExtension:"svg"),
              let image = NSImage(contentsOf:url) else {
            let icon = NSImage(named: NSImage.applicationIconName)?.copy() as? NSImage
            icon?.size = NSSize(width:17, height:17)
            return icon ?? NSImage(size:NSSize(width:17, height:17))
        }
        image.size = NSSize(width:17,height:17)
        image.isTemplate = true
        return image
    }

    private static let connected = template("client-tray")
    private static let off = template("client-tray-off")
    private static let alert = template("client-tray-alert")

    var body: some View {
        let label = Text("MultiPassport · " + model.state(tun).title)
        Group {
            if tun.planning || [.checking,.starting,.authorizing,.stopping,.handover].contains(tun.phase) {
                Image(systemName:"arrow.triangle.2.circlepath").symbolEffect(.rotate, options:.repeating)
            } else if tun.phase == .waiting || tun.phase == .failed {
                Image(nsImage:Self.alert)
            } else {
                Image(nsImage:tun.phase == .connected || model.online ? Self.connected : Self.off)
            }
        }.accessibilityLabel(label).help(label)
    }
}

private struct TrafficReadout: View {
    let incoming: Bool
    let rate: Double?
    let volume: UInt64?
    @Environment(\.colorScheme) private var scheme

    private var direction: TrafficDirection { incoming ? .download : .upload }
    private var title: String { direction.title }
    private var accent: Color { rate == nil ? .secondary : direction.color(scheme) }

    var body: some View {
        let speed = rate.map { TrafficMeter.format($0) + "/с" } ?? "—"
        let total = volume.map { TrafficMeter.format(Double($0)) } ?? "—"
        VStack(spacing:5) {
            HStack(spacing:3) {
                Image(systemName:direction.symbol)
                Text(title)
            }.font(.system(size:12,weight:.medium)).foregroundStyle(accent)
            Text(TrafficDirection.speed(rate,size:19)).frame(height:23)
            Text("Всего \(total)").font(.system(size:11)).foregroundStyle(.secondary)
        }
        .monospacedDigit().lineLimit(1).minimumScaleFactor(0.82)
        .frame(width:94)
        .accessibilityElement(children:.ignore)
        .accessibilityLabel(title)
        .accessibilityValue("\(speed), всего \(total)")
        .help("Трафик TUN за сеанс · \(title) · \(speed) · всего \(total)")
    }
}

private struct TrafficOverlay: View {
    @ObservedObject var traffic: TunnelTraffic
    var body: some View {
        let meter = traffic.meter
        HStack(spacing:0) {
            TrafficReadout(incoming:true, rate:meter.download, volume:meter.total?.received)
            Spacer(minLength:0)
            TrafficReadout(incoming:false, rate:meter.upload, volume:meter.total?.sent)
        }.frame(width:352).offset(y:40)
    }
}

private struct PowerButtonStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.96 : 1)
            .animation(reduceMotion ? nil : .easeOut(duration:0.14), value:configuration.isPressed)
    }
}

private struct PowerButton: View {
    let state: ConnectionState
    let tint: Color
    let busy: Bool
    let perform: () -> Void
    private var icon: String {
        switch state.action {
        case .retry: return "arrow.clockwise"
        case .cancel: return "xmark"
        case .takeover: return "arrow.right.arrow.left"
        default: return "power"
        }
    }

    var body: some View {
        ZStack {
            Circle().fill(tint.opacity(0.045)).stroke(tint.opacity(0.16))
            Circle().stroke(tint.opacity(0.48), style: StrokeStyle(lineWidth:5, dash:[1,7.42]))
                .padding(9)
            Circle().fill(Color(nsColor:.controlBackgroundColor))
                .stroke(tint.opacity(0.13)).padding(14)
                .shadow(color:tint.opacity(0.16), radius:7, y:4)
            Button(action:perform) {
                VStack(spacing:9) {
                    Image(systemName:icon).font(.system(size:33,weight:.medium))
                    Text(state.action.rawValue).font(.system(size:13,weight:.semibold))
                        .lineLimit(1).minimumScaleFactor(0.85)
                }
                .foregroundStyle(.white)
                .frame(width:130,height:130)
                .background(Circle().fill(LinearGradient(colors:[tint, tint.mix(with:.black,by:0.26)],
                                                          startPoint:.top, endPoint:.bottom)))
                .overlay(Circle().strokeBorder(.white.opacity(0.22)))
                .shadow(color:tint.opacity(0.26),radius:8,y:4)
                .contentShape(Circle())
            }.buttonStyle(PowerButtonStyle())
             .accessibilityLabel(state.action.rawValue)
            if busy {
                ProgressView().controlSize(.small).tint(tint).offset(y:104)
                    .allowsHitTesting(false).accessibilityHidden(true)
            }
        }.frame(width:164,height:164)
    }
}

@MainActor
private final class ReleaseCheck: ObservableObject {
    private struct Update: Decodable {
        let message: String
        let url: URL?
    }
    @Published var showing = false
    @Published private(set) var checking = false
    private(set) var message = ""
    private(set) var release: URL?

    func run(build: String) {
        guard !checking else { return }
        checking = true
        Task {
            let (code, output) = await diagnostic("mpclient", ["updates", build])
            checking = false
            let result = code == 0 ? try? JSONDecoder().decode(Update.self, from: Data(output.utf8)) : nil
            message = result?.message ?? "Не удалось проверить обновления на GitHub. Повторите позже."
            release = result?.url
            showing = true
        }
    }
}

private struct ClientVersion: View {
    @StateObject private var check = ReleaseCheck()
    private let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "—"
    private let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "—"
    var body: some View {
        HStack(spacing: 8) {
            Text("Версия \(version) · сборка \(build)").foregroundStyle(.secondary)
            Button(check.checking ? "Проверяем…" : "Проверить обновления") {
                check.run(build: build)
            }
            .buttonStyle(.link).disabled(check.checking)
        }
        .font(.system(size:12))
        .padding(.bottom, 16)
        .alert("Обновления MultiPassport", isPresented: $check.showing) {
            if let release = check.release, release.scheme == "https", release.host == "github.com" {
                Button("Открыть выпуск") { NSWorkspace.shared.open(release) }
            }
            Button("Закрыть", role: .cancel) {}
        } message: {
            Text("\(check.message)\n\nУстановлена версия \(version) · сборка \(build).")
        }
    }
}

private struct ConnectionView: View {
    @ObservedObject var tun: TUNController
    @ObservedObject var model: Model
    @Environment(\.colorScheme) private var scheme

    private var state: ConnectionState { model.state(tun) }
    private var tint: Color {
        if tun.planning { return Color(red:0.16,green:0.43,blue:0.98) }
        switch tun.phase {
        case .connected: return Color(red:0,green:0.59,blue:0.49)
        case .waiting: return Color(red:0.81,green:0.42,blue:0.04)
        case .failed: return Color(red:0.84,green:0.23,blue:0.29)
        default: return Color(red:0.16,green:0.43,blue:0.98)
        }
    }
    private var location: String {
        if tun.planning { return "Выбираем адрес" }
        switch tun.phase {
        case .connected: return tun.remote ? "Через интернет" : "В локальной сети"
        case .waiting: return "Ищем доступный адрес"
        case .external: return "Внешний сеанс"
        default: return "Выбрать сервер"
        }
    }

    @ViewBuilder private var subtitle: some View {
        if let end = tun.deadline, tun.phase == .waiting || tun.trial {
            TimelineView(.periodic(from:.now, by:1)) { tick in
                let seconds = max(0, Int(ceil(end.timeIntervalSince(tick.date))))
                Text(tun.trial ? "Отключение через \(seconds) с" : "Повтор через \(seconds) с")
            }
        } else if tun.phase == .connected, let start = tun.connectedAt {
            TimelineView(.periodic(from:.now,by:1)) { tick in
                let n = max(0,Int(tick.date.timeIntervalSince(start)))
                Text(String(format:"%02d:%02d:%02d",n/3600,n/60%60,n%60))
                    .accessibilityLabel("Время подключения")
            }
        } else {
            Text(state.hint).fixedSize(horizontal:false,vertical:true)
        }
    }

    private final class WindowLayout: ObservableObject {
        let dragPrefix = UUID().uuidString
        @Published var dropTarget: String?
        @Published var height: CGFloat = 482
        @Published var showTraffic = false
    }
    @StateObject private var layout = WindowLayout()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private var showGroups: Bool {
        (!tun.groups.isEmpty || !tun.outside.isEmpty) && (tun.phase == .connected || (tun.phase == .off && model.online))
    }

    private enum SectionKind: String {
        case queue = "Очередь", rules = "Только для правил", off = "Отключённые"
    }

    private func members(_ section: SectionKind) -> [ClientGroup] {
        let all = tun.groups + tun.outside
        switch section {
        case .queue:
            return tun.order.ids.filter { !tun.excluded.contains($0) }.compactMap { id in
                tun.groups.first { $0.id == id }
            }
        case .rules:
            return all.filter { !tun.order.ids.contains($0.id) && !tun.excluded.contains($0.id) && $0.disabled != true }
        case .off:
            return all.filter { tun.excluded.contains($0.id) || $0.disabled == true }
        }
    }

    private func dropGroup(_ values: [String], into section: SectionKind, near id: String? = nil, below: Bool = false) -> Bool {
        guard values.count == 1, let value = values.first, value.hasPrefix(layout.dragPrefix) else { return false }
        let moved = String(value.dropFirst(layout.dragPrefix.count))
        guard tun.order.allowed.contains(moved), moved != id else { return false }
        if section == .off {
            tun.setGroup(moved,enabled:false)
            return true
        }
        let rest = tun.order.ids.filter { $0 != moved }
        let index = id.flatMap { rest.firstIndex(of:$0) }.map { $0 + (below ? 1 : 0) } ?? rest.count
        tun.moveGroup(moved,to:section == .queue ? index : nil)
        return true
    }

    @ViewBuilder
    private func groupActions(_ id: String, section: SectionKind, enabled: Bool) -> some View {
        let active = tun.order.ids.filter { !tun.excluded.contains($0) }
        if tun.order.supportsQueue, section == .queue, let index = active.firstIndex(of:id) {
            if index > 0 {
                Button("Выше") { tun.moveGroup(id,to:tun.order.ids.firstIndex(of:active[index-1])) }
            }
            if index+1 < active.count {
                Button("Ниже") { tun.moveGroup(id,to:tun.order.ids.firstIndex(of:active[index+1])) }
            }
        }
        if !enabled {
            Button(tun.order.supportsQueue ? "Восстановить на прежнем месте" : "Включить") {
                tun.setGroup(id,enabled:true)
            }
        }
        if tun.order.supportsQueue {
            if section != .queue {
                Button("В конец очереди") { tun.moveGroup(id,to:tun.order.ids.count) }
            }
            if section != .rules {
                Button("Перенести в «Только для правил»") { tun.moveGroup(id,to:nil) }
            }
        }
        if enabled {
            Button("Временно отключить") { tun.setGroup(id,enabled:false) }
        }
    }

    private func groupRow(_ group: ClientGroup, section: SectionKind) -> some View {
        let inQueue = section == .queue
        let id = group.id
        let enabled = section != .off && !tun.excluded.contains(id)
        let movable = tun.order.allowed.contains(id)
        let active = tun.order.ids.filter { !tun.excluded.contains($0) }
        let number = active.firstIndex(of:id).map { String($0 + 1) } ?? "–"
        let label = HStack(spacing:6) {
            if tun.order.supportsQueue {
                Image(systemName:movable ? "line.3.horizontal" : "lock")
                    .font(.system(size:11,weight:.medium)).foregroundStyle(.secondary)
                    .frame(width:14)
                if inQueue {
                    Text(number).font(.caption.monospacedDigit().weight(.semibold))
                        .foregroundStyle(.secondary).frame(width:14)
                }
            }
            Text(group.name).lineLimit(1).truncationMode(.tail)
                .foregroundStyle(enabled ? Color.primary : Color.secondary)
            Spacer(minLength:0)
        }
        .frame(height:32).contentShape(Rectangle())
        return HStack(spacing:6) {
            if movable {
                label.draggable(layout.dragPrefix + id) { Text(group.name).padding(7) }
                    .help(group.name + " · Перетащите для изменения очереди")
                    .contextMenu { groupActions(id,section:section,enabled:enabled) }
            } else if !tun.order.supportsQueue {
                label.contextMenu { groupActions(id,section:section,enabled:enabled) }
                if !enabled { Text("Отключён").font(.caption).foregroundStyle(.secondary) }
            } else {
                label.help(group.name + " · Положение задано на сервере")
            }
            if movable || !tun.order.supportsQueue {
                Menu {
                    groupActions(id,section:section,enabled:enabled)
                } label: {
                    Image(systemName:"ellipsis").frame(width:28,height:28).contentShape(Rectangle())
                }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                .accessibilityLabel("Действия · " + group.name)
                .help(tun.queueOnly ? "Действия · " + group.name : "При отключении основной группы соединение и DNS пойдут напрямую с Mac.")
            }
        }
        .background(layout.dropTarget == id ? Color.accentColor.opacity(0.14) : .clear,in:RoundedRectangle(cornerRadius:6))
        .dropDestination(for:String.self) { items, point in
            dropGroup(items,into:section,near:id,below:point.y >= 16)
        } isTargeted: { over in
            if over { layout.dropTarget = id } else if layout.dropTarget == id { layout.dropTarget = nil }
        }
    }

    private func groupSection(_ section: SectionKind) -> some View {
        let inQueue = section == .queue
        let rows = members(section)
        let key = "#" + section.rawValue
        return VStack(alignment:.leading,spacing:0) {
            VStack(alignment:.leading,spacing:4) {
                HStack {
                    Text(section.rawValue).font(.headline)
                        .foregroundStyle(rows.isEmpty ? Color.secondary : Color.primary)
                    Spacer()
                    if rows.isEmpty && !inQueue && !tun.order.allowed.isEmpty {
                        Text(layout.dropTarget == key ? "Отпустите здесь" : "Перетащите сюда")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    if inQueue && tun.order.custom != nil {
                        Button("Сбросить") { tun.resetOrder() }
                            .buttonStyle(.link).font(.caption)
                            .help("Вернуть порядок сервера. Отключённые интерфейсы останутся выключенными.")
                    }
                }
            }
            .padding(.vertical,4).contentShape(Rectangle())
            .background(layout.dropTarget == key ? Color.accentColor.opacity(0.14) : .clear,in:RoundedRectangle(cornerRadius:6))
            .dropDestination(for:String.self) { items, _ in
                dropGroup(items,into:section)
            } isTargeted: { over in
                if over { layout.dropTarget = key } else if layout.dropTarget == key { layout.dropTarget = nil }
            }
            ForEach(rows) { group in groupRow(group,section:section) }
            if inQueue && rows.isEmpty {
                Text("Очередь пуста. Запросы без правила будут отклонены.")
                    .font(.caption).foregroundStyle(.orange).fixedSize(horizontal:false,vertical:true)
            }
        }
    }

    private var groupPanel: some View {
        VStack(alignment:.leading,spacing:5) {
            if !tun.order.supportsQueue {
                Text("Подключения сервера").font(.headline)
                ForEach(tun.groups) { group in groupRow(group,section:.rules) }
            } else {
                groupSection(.queue)
                Divider()
                groupSection(.rules)
                Divider()
                groupSection(.off)
            }
            if !tun.switchProblem.isEmpty {
                Text(tun.switchProblem).font(.caption).foregroundStyle(.red)
            } else if !members(.off).isEmpty {
                Text(tun.queueOnly ? "Выключенные интерфейсы пропускаются в очереди. Явные правила сохраняются." : "Если основное подключение выключено, соединение и DNS идут напрямую с Mac.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .fixedSize(horizontal:false,vertical:true)
        .multilineTextAlignment(.leading).padding(.horizontal,14).padding(.vertical,10)
        .background(.quaternary.opacity(0.5),in:RoundedRectangle(cornerRadius:16))
        .padding(.bottom,10)
    }

    private var serverRow: some View {
        Button { model.pairError = ""; model.pairing = true } label: {
            HStack(spacing:12) {
                Image(systemName:"server.rack").font(.system(size:18))
                    .frame(width:38,height:38).background(.background,in:RoundedRectangle(cornerRadius:11))
                VStack(alignment:.leading,spacing:3) {
                    Text(model.selected?.name ?? "Сервер").font(.system(size:15,weight:.semibold))
                        .lineLimit(1).truncationMode(.middle)
                    Text(location).foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName:"chevron.right").foregroundStyle(.secondary)
            }.padding(14).background(Color.primary.opacity(0.055),
                                      in:RoundedRectangle(cornerRadius:15))
              .contentShape(Rectangle())
        }.buttonStyle(.plain)
            .help("Выбрать или добавить сервер")
            .disabled(model.joining || tun.planning || tun.phase == .stopping || tun.phase == .external)
    }

    private var contents: some View {
        VStack(spacing:0) {
            if model.loading { ProgressView().frame(height:320) } else if !model.registered {
                Spacer()
                Image(nsImage:NSApplication.shared.applicationIconImage)
                    .resizable().frame(width:96,height:96).accessibilityHidden(true)
                Text(state.title).font(.system(size:25,weight:.bold)).padding(.vertical,12)
                Text(state.hint).font(.body).foregroundStyle(.secondary).frame(maxWidth:270)
                Button("Добавить сервер") { model.perform(tun) }
                    .buttonStyle(.borderedProminent).controlSize(.large).padding(.top,24)
                    .disabled(model.pairing || model.joining)
                Spacer()
            } else {
                Text(state.title).font(.system(size:25,weight:.bold)).padding(.top,showGroups ? 15 : 26)
                subtitle.font(.system(size:14)).monospacedDigit()
                    .foregroundStyle(.secondary).padding(.top,7).frame(minHeight:showGroups ? 24 : 36,alignment:.top)
                PowerButton(state:state,tint:tint,busy:tun.planning || [.checking,.starting].contains(tun.phase)) {
                    model.perform(tun)
                }
                .disabled(model.joining || tun.phase == .stopping || tun.showPlan)
                .frame(width:328,height:showGroups ? 204 : 224)
                .overlay { TrafficOverlay(traffic:tun.traffic) }
                if tun.phase == .waiting {
                    Button("Отменить восстановление") { model.stop(); tun.stop() }
                        .buttonStyle(.link).padding(.bottom,14)
                }
                serverRow
                if showGroups {
                    groupPanel.padding(.top,10)
                }
                Button(action:model.openPanel) {
                    HStack(spacing:6) {
                        Text(model.openingPanel ? "Открываем…" : "Веб-интерфейс")
                        Image(systemName:"arrow.up.right")
                    }.font(.system(size:14,weight:.medium)).padding(.vertical,15)
                }.buttonStyle(.link).disabled(model.openingPanel || model.joining)
            }
            ClientVersion()
        }
        .padding(.horizontal,22).frame(width:372).frame(minHeight:482)
        .multilineTextAlignment(.center)
        .fixedSize(horizontal:false,vertical:true)
    }

    private func toggleTraffic() {
        withAnimation(reduceMotion ? nil : .easeInOut(duration:0.22)) { layout.showTraffic.toggle() }
    }

    var body: some View {
        HStack(spacing:0) {
            mainPane
            if layout.showTraffic && model.registered {
                OutletPanel(monitor:tun.outlets,queue:members(.queue),rules:members(.rules),
                            disabled:members(.off))
                    .overlay(alignment:.leading) { Divider() }
                    .transition(.move(edge:.trailing).combined(with:.opacity))
            }
        }
        .frame(height:min(layout.height, (NSScreen.main?.visibleFrame.height ?? 800) - 82))
        .clipped()
        .toolbar {
            if model.registered {
                ToolbarItem(placement:.primaryAction) {
                    Button(action:toggleTraffic) {
                        Label("Трафик",systemImage:"sidebar.right").labelStyle(.titleAndIcon)
                    }
                    .accessibilityValue(layout.showTraffic ? "Панель открыта" : "Панель закрыта")
                    .help(layout.showTraffic ? "Скрыть трафик по выходам" : "Показать трафик по выходам")
                }
            }
        }
    }

    private var mainPane: some View {
        // The group list arrives after the window has opened. Measure the
        // unconstrained stack so AppKit can grow and shrink the content rect.
        ScrollView(.vertical) {
            contents.onGeometryChange(for:CGFloat.self) { ceil($0.size.height) } action: { height in
                layout.height = height
            }
        }
        .scrollBounceBehavior(.basedOnSize)
        .frame(width:372)
        .background(RadialGradient(colors:[tint.opacity(scheme == .dark ? 0.16 : 0.09),.clear],
                                   center:.center,startRadius:55,endRadius:208))
        .background(Color(nsColor:.controlBackgroundColor))
    }
}
