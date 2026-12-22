# MultiPassport

Server rc.8 temporarily skips a VPN after DNS timeouts for two different names in 20 seconds. New connections use the next permitted path for up to 30 seconds. A single permitted path stays in force. Optional automatic reconnection uses two HTTPS checks and the running VPN client's tray menu. No client upgrade is required.

The server and the three clients share a queue editor. Use the **⋯** menu to move an interface, temporarily disable it or restore its position. The server controls which devices can move rules-only interfaces into the queue. Under **Очереди**, select the device, enable **Разрешить менять очередь в клиенте** and **Разрешить перенос из «Только для правил»**, then save. Existing permissions and the default order stay unchanged until edited. Drag rows to change the order or section. Resetting the client order keeps temporarily disabled interfaces in **Отключённые**. Explicit rules keep their paths.

Open **Помощь** in any panel section to view the corresponding built-in guide in a new tab. Add a device without a routing diagram. Manage the shared queue and per-device overrides under **Queues**. Disabling a queue entry preserves explicit routes and their fallback order. See the [setup guide](docs/setup.ru.md).

The server detects live VPN gateways for new systemd-bound tunnels using a physical uplink. Review detected addresses in **Системные маршруты**, enter a gateway manually or disable the route. Existing profiles retain their routing settings.

[Русская документация](README.ru.md) · [macOS](macclient/README.md) · [Android](android/README.md) · [Windows](desktop/README.md) · [Security](SECURITY.md)

MultiPassport routes traffic from macOS, Android or Windows through a Linux server you control. Optionally install VPN software on the server and assign destinations or applications to ordered connections. Clients can also keep selected traffic on the device.

**Status** • Pre-release source tree. This tree targets server 2.3.0, macOS build 41 and Android build 20. The server candidate is v2.3.0-rc.8. Windows x64 source targets Preview 6. The server picker shows the active endpoint and checks local and external addresses. Full TUN startup and recovery also check direct routes on all three platforms. All three clients show the installed build and support manual [GitHub release checks](docs/client-installers.ru.md#проверка-обновлений) when built with a repository name. The client interfaces are in Russian. Private signing keys and production VPN profiles are excluded.

![Server connection map with three exits and seven example destinations](docs/images/console.png)

*The server console uses synthetic traffic for this screenshot. Select a destination to inspect its connections.*

## How traffic flows

```mermaid
flowchart LR
  C[macOS / Android] -->|mTLS| S[Linux server]
  C -->|Device rule| L[Local network]
  S --> R[Rules]
  R --> G[Connection queue]
  G --> D[LAN / Wi-Fi]
  G --> V[VPN transports]
```

macOS build 35 and Android build 15 verify tunnel DNS and an authenticated session without contacting a public website. Older clients still require a reachable check target. Keep their settings until you upgrade.

In **Интерфейсы**, review how each VPN reaches its gateway. In **Правила**, choose explicit interfaces, use the device queue (which inherits the shared queue by default), or route directly from the device. Group rules within a single device or global scope to edit their route together. Removing a group keeps its members and their routes.

The editor preserves existing IDs, priorities, client bindings and queues. Keep the original profile for rollback to rc.2. Use `server -export-routing -config exits.json` to preview the migrated JSON in a separate file before switching.

A clean installation of rc.3 has no destination rules. To use the shared queue, explicitly allow public TCP for the device. Empty rule lists require macOS build 36 or Android build 16 and the new server. For older clients, enable the compatibility rule in setup and select the check address when issuing the invitation. Preserve existing rules and checks until all devices are updated.

## Ubuntu and Pop!_OS

Open the [server release candidate](https://github.com/lesa80/MultiPassport/releases/tag/v2.3.0-rc.8) and copy one command from its release notes. Run it in Bash as the service user on Ubuntu or Pop!_OS 22.04+ (amd64 or arm64). Choose `--desktop` for the graphical wizard, `--headless` for SSH or `--check` to verify the download without installing. The installer verifies the signed manifest and matching DEB before requesting sudo. LAN or Wi-Fi is sufficient.

To build from source, create a local DEB on Linux with `make deb`. See the [setup guide](docs/setup.ru.md) for prerequisites, independent verification, first pairing and upgrades. Maintainers can [prepare a draft](docs/server-release.ru.md) separately.

In rc.4, **Интерфейсы → Добавить подключение** lists live tunnels. Link a tunnel to its Linux service or a saved NetworkManager profile to follow address and interface changes. Fixed interface names and local IPv4 addresses remain available. The DEB includes optional routing helpers and desktop VPN startup. Run `multipassport enable-network` once as the service owner, then review VPN endpoint routes, service replies and DNS exceptions in **Системные маршруты**. Existing dedicated services remain independent. See [VPN setup](README.ru.md#как-добавить-vpn) and [system routes](docs/setup.ru.md#системные-маршруты-и-vpn).

For DEB installations from rc.2, use `multipassport update --check` or **Настройки → О сервере**. See the [upgrade guide](docs/setup.ru.md#обновление-из-github-releases-с-rc2) for first-time authorization and recovery.

## Client installers

[macOS 15+ · Apple Silicon · Preview 41](https://github.com/lesa80/MultiPassport/releases/tag/macos-v2.3.0-41) · [Android 10+ · ARM64 · APK 20](https://github.com/lesa80/MultiPassport/releases/tag/android-v2.3.0-20) · [Windows 10/11 x64 · Preview 6](https://github.com/lesa80/MultiPassport/releases/tag/windows-v2.3.0-6)

The Mac preview includes a detached project signature for the checksum manifest. It has no Apple Developer ID signature or notarization. macOS may block installation. Android uses the permanent release certificate. Before moving from a pilot build, arrange a new invitation and keep another way to access the server.

![Illustrations of the macOS and Android clients connected to the same server](docs/images/clients.png)

*Illustrated client views. Both devices use the same server. The Mac keeps the work network available only for matching rules.*

On Apple Silicon, run `make package-macos` on macOS with the Apple toolchain. For Android, run `make package-android` with the [Android build prerequisites](android/README.md). Local test packages are written to `build/installers/`. They are separate from the server release. Read the [signing and upgrade guide](docs/client-installers.ru.md) before distribution. The macOS PKG installs a privileged helper and requires an active user session. Android updates require the original signing certificate.

## Alternative installation from source

Use a regular Linux account with systemd user services, iproute2, Go 1.27 (tested toolchain), Node.js 22, npm, Python 3.11 and Make. Run from the repository root. The web bundle is embedded in the Go executable.

```sh
make server
./build/bin/server -check -config deploy/server.example.json
./deploy/install-server.sh --check
```

The default example has a single physical exit. The separate [VPN example](deploy/vpn.example.json) uses placeholders. Replace the sample interface names and probe URLs before use.

For a fresh installation, run the following as the same user. The installer refuses to replace existing server files or configuration.

```sh
./deploy/install-server.sh --apply
systemctl --user daemon-reload
systemctl --user enable --now multipassport2.service
~/.local/share/multipassport/bin/mpctl exits list
```

The default service only opens local Unix sockets. [Configure device access](README.ru.md#подключение-устройств) to enable the mTLS listener and create an invitation. On macOS and Android, scan the QR code with the camera, choose a saved image or paste the code. Review the server addresses before confirming. The server supplies its display name and the endpoints permitted for each device. Tap the server name to add another server or switch between saved connections. Only one server is active at a time. The browser UI runs on the server. A paired client can open it without SSH.

## Development

Run `python3.11 tools/check_advisories.py` to query OSV using public dependency names and versions. Use `--offline` to inspect the inventory count without network access. CI checks pushes, pull requests and the weekly schedule. Dependabot covers Go modules, Gradle, npm and GitHub Actions.

| Component | Source | Local verification |
| --- | --- | --- |
| Server and CLI | [cmd](cmd), [internal](internal) | `make check` on Linux with Python 3.11 and a C compiler |
| Web UI | [web](web) | `make test-web` |
| macOS | [macclient](macclient) | `make test-macos` on macOS with Swift and Go 1.27 |
| Android | [android](android) | `make test-mobile`, then `make android` with the documented SDK |
| Linux desktop | [tray](tray), [deploy](deploy) | `make test-python` |

The mobile modules use local Go replacements. Keep their relative paths intact. See [Contributing](CONTRIBUTING.md) for test isolation and [release notes](CHANGELOG.md) for limitations. Follow the [release checklist](docs/release.md) to verify a staged source snapshot.

## License

Original code and documentation use [MIT](LICENSE). The [nine project marks](BRANDING.md) have separate terms. You may build and redistribute unmodified MultiPassport with its marks. Replace them in forks and modified distributions. See [third-party notices](THIRD_PARTY.md) for libraries and icons.
