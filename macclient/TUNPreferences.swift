import Foundation

// Keep a requested, unconfirmed connection separate from a verified TUN.
struct TUNPreferences {
    let defaults: UserDefaults
    private let selection = "tunScope"
    private let resume = "tunResumeScope"
    private let pending = "tunPendingConnection"

    init(_ defaults: UserDefaults = .standard) { self.defaults = defaults }

    var full: Bool { defaults.string(forKey: selection) == "full" }

    func select(full: Bool) {
        defaults.set(full ? "full" : "scoped", forKey: selection)
        disconnect()
    }

    func connected(full: Bool, trial: Bool) {
        guard !trial else { return }
        let mode = full ? "full" : "scoped"
        defaults.set(mode, forKey: selection)
        defaults.set(mode, forKey: resume)
        defaults.removeObject(forKey: pending)
    }

    func request(recover: Bool, resumeEnabled: Bool) {
        defaults.removeObject(forKey: resume)
        defaults.set(recover && resumeEnabled, forKey: pending)
    }

    var isPending: Bool { defaults.bool(forKey: pending) }

    func disconnect() {
        defaults.removeObject(forKey: pending)
        defaults.removeObject(forKey: resume)
    }

    // A login may precede Wi-Fi or the proxy. Keep the last confirmed
    // selection until an explicit disconnect or a policy change.
    var shouldResume: Bool {
        isPending || defaults.string(forKey: resume) == (full ? "full" : "scoped")
    }

    func retryInterval(attempt: Int, recover: Bool, manual: Bool = false) -> Int? {
        guard recover, manual || shouldResume else { return nil }
        return min(45, 3 << min(max(0, attempt), 4))
    }
}
