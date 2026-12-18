import Foundation

enum PanelLauncher {
    static func start(client: URL, supervised: Bool = true) async -> (url: URL?, message: String) {
        await Task.detached { () -> (URL?, String) in
            let task = Process(), output = Pipe()
            task.executableURL = client
            task.arguments = supervised ? ["-supervised", "panel"] : ["panel"]
            task.standardInput = FileHandle.nullDevice
            task.standardOutput = output
            task.standardError = output
            do {
                try task.run()
                // The child keeps serving this tab until idle or the application exits.
                let data = output.fileHandleForReading.availableData
                guard let raw = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .newlines),
                      raw.range(of: #"^http://127\.0\.0\.1:[0-9]{4,5}/#login=[a-f0-9]{64}$"#, options: .regularExpression) != nil,
                      let url = URL(string: raw) else {
                    if task.isRunning { task.terminate() }
                    if String(decoding:data,as:UTF8.self).contains("вход в панель извне выключен") {
                        return (nil, "Веб-панель извне выключена в настройках устройства.")
                    }
                    return (nil, "Проверьте адрес сервера, доступ к сети и привязку устройства.")
                }
                return (url, "Проверьте браузер по умолчанию в настройках macOS.")
            } catch { return (nil, error.localizedDescription) }
        }.value
    }
}
