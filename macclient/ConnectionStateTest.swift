import Foundation

@main struct ConnectionStateTest {
    static func main() {
        func ui(_ phase: ConnectionPhase, _ detail: String = "", registered: Bool = true,
                planning: Bool = false, proxy: Bool = false) -> ConnectionState {
            ConnectionState(registered: registered, phase: phase, planning: planning,
                            proxy: proxy, detail: detail, full: true, trial: false)
        }
        precondition(ui(.off, registered: false).action == .pair)
        precondition(ui(.off).action == .connect)
        precondition(ui(.off, proxy: true).action == .stopProxy)
        precondition(ui(.external).action == .takeover)
        precondition(ui(.failed, planning: true).action == .cancel)
        for phase in [ConnectionPhase.checking, .authorizing, .handover, .starting] {
            precondition(ui(phase).action == .cancel)
        }
        precondition(ui(.connected, proxy: true).action == .disconnect)
        precondition(ui(.waiting, proxy: true).action == .retry)
        precondition(ui(.stopping).action == .stopping)
        precondition(ui(.failed, "403 Forbidden").title == "Доступ закрыт")
        precondition(ui(.failed, "x509: certificate").title == "Сервер не подтверждён")
        precondition(ui(.failed, "тайм-аут").action == .retry)
        print("Состояния окна и трея проверены")
    }
}
