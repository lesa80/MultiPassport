import Foundation
import Combine

struct TunnelBytes: Equatable {
    var received: UInt64 = 0
    var sent: UInt64 = 0
}

// Monotonic time in the worker, independent of UI stalls and wall clock changes.
struct CaptureFrame: Decodable {
    let nanos, down, up, directDown, directUp: UInt64
    enum CodingKeys: String, CodingKey {
        case nanos = "Nanos", down = "Down", up = "Up"
        case directDown = "DirectDown", directUp = "DirectUp"
    }
    var time: TimeInterval { Double(nanos) / 1e9 }
    var tunnel: TunnelBytes { .init(received:down, sent:up) }
    var direct: TunnelBytes { .init(received:directDown, sent:directUp) }
}

struct TrafficMeter {
    private var previous: (bytes: TunnelBytes, time: TimeInterval)?
    private(set) var total: TunnelBytes?
    private(set) var download: Double?
    private(set) var upload: Double?

    mutating func sample(_ bytes: TunnelBytes?, at time: TimeInterval) {
        download = nil
        upload = nil
        guard let bytes else { return }
        defer { previous = (bytes, time) }
        guard let last = previous else { total = TunnelBytes(); return }
        let elapsed = time - last.time
        guard elapsed > 0, bytes.received >= last.bytes.received, bytes.sent >= last.bytes.sent else { return }
        let down = bytes.received - last.bytes.received
        let up = bytes.sent - last.bytes.sent
        total?.received += down
        total?.sent += up
        // After sleep or a delayed tick only the volume is still meaningful.
        if elapsed <= 3 {
            download = Double(down) / elapsed
            upload = Double(up) / elapsed
        }
    }

    static func format(_ value: Double) -> String {
        let units = ["Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ", "ЭБ"]
        var scaled = value
        var unit = 0
        while scaled >= 999.5 && unit < units.count - 1 {
            scaled /= 1000
            unit += 1
        }
        let decimals = unit == 0 || scaled >= 99.95 ? 0 : (unit >= 3 && scaled < 10 ? 2 : 1)
        let number = String(format: "%.*f", decimals, scaled).replacingOccurrences(of: ".", with: ",")
        return number + " " + units[unit]
    }
}

@MainActor final class TunnelTraffic: ObservableObject {
    @Published private(set) var meter = TrafficMeter()
    private(set) var direct = TrafficMeter()
    private var latest: CaptureFrame?
    private var lastSample: TimeInterval = 0

    func begin(after baseline: CaptureFrame? = nil) {
        clear()
        latest = baseline
        lastSample = baseline?.time ?? 0
        meter.sample(baseline?.tunnel ?? TunnelBytes(), at:lastSample)
        resetDirect()
    }

    func resetDirect() {
        direct = TrafficMeter()
        direct.sample(latest?.direct ?? TunnelBytes(), at:latest?.time ?? 0)
    }

    // Align the visible readings with the two-second server stream. If
    // disabled or interrupted, the tunnel continues on its own clock.
    @discardableResult func receive(_ frame: CaptureFrame, followingServer: Bool) -> Bool {
        guard frame.time > (latest?.time ?? 0) else { return false }
        latest = frame
        guard frame.time - lastSample >= (followingServer ? 2.75 : 1.99) else { return false }
        sample()
        return true
    }

    func sample() {
        guard let frame = latest, frame.time > lastSample else { return }
        lastSample = frame.time
        meter.sample(frame.tunnel, at:frame.time)
        direct.sample(frame.direct, at:frame.time)
    }

    func end() {
        sample()
        meter.sample(nil, at:0)
        latest = nil
        lastSample = 0
        direct = TrafficMeter()
    }

    func clear() {
        end()
        meter = TrafficMeter()
    }
}
