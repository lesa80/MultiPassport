import AppKit

// Standalone entry point for open-console.command, including when an older
// client is still holding the active TUN. Never launch another TUN controller.
@main struct OpenPanel {
    @MainActor static func main() async {
        let client = Bundle.main.executableURL!.deletingLastPathComponent().appendingPathComponent("mpclient")
        let result = await PanelLauncher.start(client: client, supervised: false)
        guard let url = result.url, NSWorkspace.shared.open(url) else {
            FileHandle.standardError.write(Data((result.message+"\n").utf8))
            exit(1)
        }
    }
}
