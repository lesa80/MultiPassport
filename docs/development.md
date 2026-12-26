# Build and test MultiPassport

[Project overview and downloads](../README.md) · [Contributing](../CONTRIBUTING.md) · [Release checklist](release.md)

## Linux server

To build from source, create a local DEB on Linux with `make deb`. See the [setup guide](setup.ru.md) for prerequisites, independent verification, first pairing and upgrades. Maintainers can [prepare a draft](server-release.ru.md) separately.

### Install from source

Use a regular Linux account with systemd user services, iproute2, Go 1.27 (tested toolchain), Node.js 22, npm, Python 3.11 and Make. Run from the repository root. The web bundle is embedded in the Go executable.

```sh
make server
./build/bin/server -check -config deploy/server.example.json
./deploy/install-server.sh --check
```

The default example has a single physical exit. The separate [VPN example](../deploy/vpn.example.json) uses placeholders. Replace the sample interface names and probe URLs before use.

For a fresh installation, run the following as the same user. The installer refuses to replace existing server files or configuration.

```sh
./deploy/install-server.sh --apply
systemctl --user daemon-reload
systemctl --user enable --now multipassport2.service
~/.local/share/multipassport/bin/mpctl exits list
```

The default service only opens local Unix sockets. [Configure device access](guide.ru.md#подключение-устройств) to enable the mTLS listener and create an invitation. On macOS and Android, scan the QR code with the camera, choose a saved image or paste the code. Review the server addresses before confirming. The server supplies its display name and the endpoints permitted for each device. Tap the server name to add another server or switch between saved connections. Only one server is active at a time. The browser UI runs on the server. A paired client can open it without SSH.

## Client packages

On Apple Silicon, run `make package-macos` on macOS with the Apple toolchain. For Android, run `make package-android` with the [Android build prerequisites](../android/README.md). Local test packages are written to `build/installers/`. They are separate from the server release. Read the [signing and upgrade guide](client-installers.ru.md) before distribution. The macOS PKG installs a privileged helper and requires an active user session. Android updates require the original signing certificate.

See the [Windows build instructions](../desktop/README.md) for the x64 preview.

## Upgrading an existing profile

The routing editor preserves existing IDs, priorities, client bindings and queues. Keep the original profile for rollback to rc.2. Use `server -export-routing -config exits.json` to preview the migrated JSON in a separate file before switching.

A clean installation of rc.3 has no destination rules. To use the shared queue, explicitly allow public TCP for the device. Empty rule lists require macOS build 36 or Android build 16 and the new server. For older clients, enable the compatibility rule in setup and select the check address when issuing the invitation. Preserve existing rules and checks until all devices are updated.

For DEB installations from rc.2, use `multipassport update --check` or **Настройки → О сервере**. See the [upgrade guide](setup.ru.md#обновление-из-github-releases-с-rc2) for first-time authorization and recovery.

## Development

Run `python3.11 tools/check_advisories.py` to query OSV using public dependency names and versions. Use `--offline` to inspect the inventory count without network access. In GitHub Actions, choose **Checks**, **Windows Preview** or **Dependency advisories** and select **Run workflow**. Pushes, pull requests and schedules no longer start these checks. Dependabot covers Go modules, Gradle, npm and GitHub Actions.

| Component | Source | Local verification |
| --- | --- | --- |
| Server and CLI | [cmd](../cmd), [internal](../internal) | `make check` on Linux with Python 3.11 and a C compiler |
| Web UI | [web](../web) | `make test-web` |
| macOS | [macclient](../macclient) | `make test-macos` on macOS with Swift and Go 1.27 |
| Android | [android](../android) | `make test-mobile`, then `make android` with the documented SDK |
| Linux desktop | [tray](../tray), [deploy](../deploy) | `make test-python` |

The mobile modules use local Go replacements. Keep their relative paths intact. See [Contributing](../CONTRIBUTING.md) for test isolation and [release notes](../CHANGELOG.md) for limitations. Follow the [release checklist](release.md) to verify a staged source snapshot.
