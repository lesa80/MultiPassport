import Foundation

enum PreviousSession: Int {
    case unavailable = -1, idle = 0, closing = 1, managed = 2, standalone = 3
}

enum ConnectionPhase {
    case off, external, authorizing, handover, checking, starting, connected, waiting, stopping, failed
}

// The window and menu must always dispatch the same action, including during recovery.
struct ConnectionState {
    enum Action: String {
        case pair = "Добавить сервер", connect = "Подключиться", takeover = "Принять сеанс"
        case disconnect = "Отключиться", retry = "Повторить", cancel = "Отменить"
        case stopping = "Отключение…", stopProxy = "Отключить прокси"
    }
    let title: String
    let action: Action
    let hint: String

    init(registered: Bool, phase: ConnectionPhase, planning: Bool, proxy: Bool,
         detail: String, full: Bool, trial: Bool) {
        if !registered {
            title = "Добавьте сервер"
            action = .pair
            hint = "Понадобится QR-код или одноразовый код от администратора."
        } else if planning {
            title = "Подключение…"
            hint = "Проверяем сервер и сеть"
            action = .cancel
        } else if proxy && (phase == .off || phase == .failed) {
            title = "Работает только прокси"
            hint = "Системное подключение выключено"
            action = .stopProxy
        } else {
            switch phase {
            case .off:
                title = "Не подключено"
                hint = full ? "Подключение по правилам сервера" : "Только сайты из правил"
                action = .connect
            case .external:
                title = "TUN уже запущен"
                hint = "Можно передать управление из Терминала"
                action = .takeover
            case .authorizing:
                title = "Нужно разрешение"
                hint = "Подтвердите запрос macOS"
                action = .cancel
            case .handover:
                title = "Помощник готов"
                hint = "Завершите предыдущий сеанс"
                action = .cancel
            case .checking, .starting:
                title = "Подключение…"
                hint = "Проверяем доступ в сеть"
                action = .cancel
            case .waiting:
                title = "Восстановление…"
                hint = "Проверяем доступ к серверу"
                action = .retry
            case .connected:
                title = trial ? "Пробное подключение" : "Подключено"
                hint = ""
                action = .disconnect
            case .stopping:
                title = "Отключение…"
                hint = "Возвращаем настройки сети"
                action = .stopping
            case .failed:
                action = .retry
                let reason = detail.lowercased()
                if reason.contains("системный помощник") {
                    title = "Помощник недоступен"
                    hint = "Проверьте установку клиента и разрешение на работу в фоне"
                } else if ["403", "внешний доступ", "не разрешает", "доступ запрещён"].contains(where: reason.contains) {
                    title = "Доступ закрыт"
                    hint = "Попросите администратора проверить доступ для этого устройства"
                } else if reason.contains("сертификат") || reason.contains("certificate") {
                    title = "Сервер не подтверждён"
                    hint = "Проверьте адрес и сертификат у администратора"
                } else if reason.contains("маршрут") || reason.contains("другой tun") {
                    title = "Конфликт сети"
                    hint = "Проверьте другие VPN на Mac"
                } else {
                    title = "Нет подключения"
                    hint = "Проверьте сеть и адрес сервера"
                }
            }
        }
    }
}
