import Foundation

@main struct NetworkMonitorTest {
    static func main() {
        func path(_ router: String, _ ips: [String], _ name: String = "en0") -> PhysicalPath? {
            PhysicalPath(interface: name, router: router, addresses: ips)
        }
        let mobile = path("10.0.0.1", ["10.0.0.9"])
        let home = path("192.168.1.1", ["192.168.1.2", "192.168.1.3"])
        var observer = PathChanges(mobile)
        precondition(!observer.changed(to: nil))
        precondition(!observer.changed(to: path("10.0.0.1", ["169.254.0.1"])))
        precondition(!observer.changed(to: path("10.0.0.1", ["198.18.0.1"], "utun4")))
        precondition(!observer.changed(to: mobile))
        precondition(observer.changed(to: home))
        precondition(!observer.changed(to: path("192.168.1.1", ["192.168.1.3", "192.168.1.2"])))
        precondition(observer.changed(to: mobile))
        precondition(observer.changed(to: path("10.0.0.1", ["10.0.0.10"])))
        precondition(observer.changed(to: path("10.0.0.2", ["10.0.0.10"])))
        precondition(observer.changed(to: path("10.0.0.2", ["10.0.0.10"], "en7")))
        observer.didWake()
        observer.didWake()
        precondition(observer.changed(to: path("10.0.0.2", ["10.0.0.10"], "en7")))
        observer.didWake()
        precondition(observer.changed(to: nil))
        precondition(!observer.changed(to: nil))
        precondition(observer.changed(to: home))
        precondition(!observer.changed(to: home))
        print("Проверены пробуждение до DHCP, смена сети и повторные события")
    }
}
