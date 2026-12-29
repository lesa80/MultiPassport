import Foundation
import Combine

struct OutletFrame: Decodable {
    struct Row: Decodable {
        let down, up: UInt64
        let state: String?
    }
    let millis: UInt64
    let rows: [String:Row]
}

struct OutletReading {
    let row: OutletFrame.Row
    let down, up: Double?

    enum Availability { case active, ready, unavailable, paused, unknown }

    var availability: Availability {
        // A paused route may still carry an established flow.
        if row.state == "unavailable" { return .unavailable }
        if row.state == "paused" { return .paused }
        if (down ?? 0) > 0 || (up ?? 0) > 0 { return .active }
        return row.state == "ready" ? .ready : .unknown
    }

    var showsCounters: Bool {
        row.down != 0 || row.up != 0 || availability == .ready || availability == .active
    }

    static func readings(_ frame: OutletFrame, after prior: OutletFrame?) -> [String:OutletReading] {
        var values: [String:OutletReading] = [:]
        for (id,row) in frame.rows {
            var down: Double?, up: Double?
            if let prior, let old = prior.rows[id], frame.millis > prior.millis,
               row.down >= old.down, row.up >= old.up {
                let seconds = Double(frame.millis - prior.millis) / 1000
                down = Double(row.down - old.down) / seconds
                up = Double(row.up - old.up) / seconds
            }
            values[id] = OutletReading(row:row, down:down, up:up)
        }
        return values
    }
}

@MainActor final class OutletMonitor: ObservableObject {
    let traffic = TunnelTraffic()
    @Published private(set) var direct: OutletReading?
    @Published private(set) var readings: [String:OutletReading] = [:]
    @Published private(set) var status = "Подключитесь к серверу"
    @Published private(set) var started: Date?
    @Published var enabled = UserDefaults.standard.object(forKey:"outletTraffic") as? Bool ?? true {
        didSet {
            UserDefaults.standard.set(enabled, forKey:"outletTraffic")
            restart()
        }
    }
    private var active = false
    private var worker: Process?
    private var task: Task<Void,Never>?

    func receive(_ frame: CaptureFrame) {
        guard active else { return }
        if traffic.receive(frame, followingServer:started != nil), enabled {
            publishDirect()
        }
    }

    private func publishDirect() {
        let meter = traffic.direct
        guard let total = meter.total else { return }
        direct = OutletReading(row:.init(down:total.received, up:total.sent, state:"ready"),
                               down:meter.download, up:meter.upload)
    }

    func setActive(_ active: Bool) {
        self.active = active
        restart()
    }

    private func restart() {
        task?.cancel()
        task = nil
        if let worker, worker.isRunning { worker.terminate() }
        worker = nil
        readings = [:]
        direct = nil
        traffic.resetDirect()
        started = nil
        status = enabled ? "Подключитесь к серверу" : "Сбор выключен"
        guard active, enabled else { return }
        status = "Получаем данные сервера…"
        task = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.listen()
                if Task.isCancelled { return }
                readings = [:]
                started = nil
                status = "Нет данных от сервера. Повторяем подключение…"
                try? await Task.sleep(for:.seconds(6))
            }
        }
    }

    private func listen() async {
        let process = Process(), out = Pipe()
        process.executableURL = Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("mpclient")
        process.arguments = ["-supervised","traffic"]
        process.standardOutput = out
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return }
        worker = process
        defer {
            if worker === process { worker = nil }
            if process.isRunning { process.terminate() }
        }
        var previous: OutletFrame?
        for await data in sessionRecords(out.fileHandleForReading) {
            guard !Task.isCancelled, worker === process,
                  let frame = try? JSONDecoder().decode(OutletFrame.self,from:data) else { return }
            if previous == nil {
                started = Date()
                traffic.resetDirect()
            }
            traffic.sample()
            publishDirect()
            readings = OutletReading.readings(frame,after:previous)
            status = readings.isEmpty ? "Нет доступных выходов" : ""
            previous = frame
        }
    }
}
