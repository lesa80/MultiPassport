import Foundation
import Darwin
import Combine

struct TunnelBytes: Equatable {
    var received: UInt64 = 0
    var sent: UInt64 = 0

    // The link MIB returns 64-bit counters once per interface, regardless
    // of how many IPv4 and IPv6 addresses the tunnel has.
    static func read(index: UInt32) -> TunnelBytes? {
        guard index > 0, index <= Int32.max else { return nil }
        var mib: [Int32] = [CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_IFDATA, Int32(index), IFDATA_GENERAL]
        var link = ifmibdata()
        var size = MemoryLayout.size(ofValue: link)
        guard sysctl(&mib, 6, &link, &size, nil, 0) == 0,
              size == MemoryLayout.size(ofValue: link) else { return nil }
        return TunnelBytes(received: link.ifmd_data.ifi_ibytes, sent: link.ifmd_data.ifi_obytes)
    }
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
    private var index: UInt32 = 0
    private var task: Task<Void, Never>?

    func begin(device: String) {
        clear()
        guard device.hasPrefix("utun") else { return }
        index = if_nametoindex(device)
        guard index != 0 else { return }
        sample()
        task = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
                guard let self, !Task.isCancelled else { return }
                self.sample()
            }
        }
    }

    private func sample() {
        meter.sample(TunnelBytes.read(index: index), at: ProcessInfo.processInfo.systemUptime)
    }

    func end() {
        task?.cancel()
        task = nil
        if index != 0 { sample() }
        index = 0
        meter.sample(nil, at: 0)
    }

    func clear() {
        end()
        meter = TrafficMeter()
    }
}
