import Foundation
import AppKit
import SystemConfiguration

// Ignore DNS and utun changes made by our own lease. A DHCP renewal on
// the same physical path should not reset the user's TCP connections.
struct PhysicalPath: Equatable {
    let interface: String
    let router: String
    let addresses: [String]

    init?(interface: String, router: String, addresses: [String]) {
        let usable = addresses.filter { !$0.hasPrefix("169.254.") && $0 != "0.0.0.0" }
        guard interface.hasPrefix("en"), !router.isEmpty, router != "0.0.0.0",
              !usable.isEmpty else { return nil }
        self.interface = interface
        self.router = router
        self.addresses = usable.sorted()
    }
}

struct PathChanges {
    private var current: PhysicalPath?
    private var woke = false
    mutating func didWake() { woke = true }
    init(_ initial: PhysicalPath?) { current = initial }

    mutating func changed(to next: PhysicalPath?) -> Bool {
        // A wake can leave the same DHCP values but invalidate the tunnel.
        // Notify even without an address, then retry when DHCP is ready.
        if woke {
            woke = false
            current = next
            return true
        }
        guard let next, current != next else { return false }
        current = next
        return true
    }
}

@MainActor final class NetworkMonitor {
    static let shared = NetworkMonitor()
    private let global = "State:/Network/Global/IPv4"
    private var store: SCDynamicStore?
    private var pending: Task<Void, Never>?
    private var changes = PathChanges(nil)
    var onChange: (() -> Void)?

    private var wakeObserver: NSObjectProtocol?
    private init() {
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
        ) { _ in
            Task { @MainActor in
                NetworkMonitor.shared.changes.didWake()
                NetworkMonitor.shared.schedule()
            }
        }
        guard let store = SCDynamicStoreCreate(nil, "MultiPassport uplink" as CFString,
            { _, _, _ in DispatchQueue.main.async { NetworkMonitor.shared.schedule() } }, nil),
              SCDynamicStoreSetNotificationKeys(store, [global] as CFArray,
                ["^State:/Network/Interface/en[0-9]+/IPv4$"] as CFArray),
              SCDynamicStoreSetDispatchQueue(store, .main) else { return }
        self.store = store
        changes = PathChanges(path())
    }

    private func path() -> PhysicalPath? {
        guard let store,
              let info = SCDynamicStoreCopyValue(store, global as CFString) as? [String:Any],
              let name = info["PrimaryInterface"] as? String,
              let router = info["Router"] as? String,
              let ipv4 = SCDynamicStoreCopyValue(store, "State:/Network/Interface/\(name)/IPv4" as CFString) as? [String:Any],
              let addresses = ipv4["Addresses"] as? [String] else { return nil }
        return PhysicalPath(interface: name, router: router, addresses: addresses)
    }

    private func schedule() {
        pending?.cancel()
        pending = Task { [weak self] in
            // DHCP publishes the local address and router in separate updates.
            do { try await Task.sleep(nanoseconds: 350_000_000) } catch { return }
            guard let self else { return }
            let next = self.path()
            if self.changes.changed(to: next) { self.onChange?() }
        }
    }
}
