import Foundation

@main struct TUNPreferencesTest {
    static func main() {
        let name = "local.multipassport.tests." + UUID().uuidString
        let store = UserDefaults(suiteName:name)!
        defer { store.removePersistentDomain(forName:name) }
        func launch() -> TUNPreferences { TUNPreferences(UserDefaults(suiteName:name)!) }
        precondition(!launch().full && !launch().shouldResume)
        for full in [true,false] {
            launch().select(full:full)
            precondition(launch().full == full && !launch().shouldResume)
            launch().request(recover:false,resumeEnabled:true)
            precondition(!launch().shouldResume)
            launch().request(recover:true,resumeEnabled:false)
            precondition(!launch().shouldResume)
            launch().request(recover:true,resumeEnabled:true)
            precondition(launch().isPending && launch().shouldResume)
            launch().disconnect()
            precondition(!launch().isPending && !launch().shouldResume)
            launch().connected(full:full,trial:true)
            precondition(launch().full == full && !launch().shouldResume)
            launch().connected(full:full,trial:false)
            precondition(launch().full == full && launch().shouldResume)
            precondition(launch().shouldResume)
            precondition(launch().retryInterval(attempt:0,recover:true) == 3)
            precondition(launch().retryInterval(attempt:1000,recover:true) == 45)
            precondition(launch().retryInterval(attempt:0,recover:false) == nil)
            launch().connected(full:full,trial:false)
            launch().disconnect()
            precondition(launch().retryInterval(attempt:0,recover:true) == nil)
            precondition(launch().full == full && !launch().shouldResume)
            launch().connected(full:full,trial:false)
            launch().select(full:!full)
            precondition(!launch().shouldResume)
        }
        print("Оба режима сохранены. Проверены восстановление, отмена, проба и ручная остановка.")
    }
}
