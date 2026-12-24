# MultiPassport

[Русская версия](README.ru.md) · [Get started](#get-started) · [Recent releases](#recent-releases) · [Documentation](#documentation)

MultiPassport lets you choose how apps on your Mac, Android phone or Windows PC reach the network. Connect each device to a Linux server you control, then manage routes and access for all your devices in one web panel.

For example, you can send work sites through a corporate VPN, keep video calls on the device’s own network and use the server’s regular internet connection for everything else. You can start with just Ethernet or Wi-Fi and add VPNs to the server later.

![MultiPassport web panel showing which network each destination uses](docs/images/console.png)

*The connection map shows live traffic. Select a destination to inspect its route. This screenshot uses sample data.*

## How routing works

In full tunnel mode, the client handles traffic from your apps without per-app proxy settings. The device and server verify each other using mutual TLS. A direct rule keeps matching traffic on the device’s own network.

- **Rules** match a domain, IP address, subnet, application, port or protocol. You can give several destinations the same route by grouping their rules.
- **Queues** list the networks to try in order when no rule specifies a route. Devices inherit the shared queue unless you give them their own. Removing an interface from the queue leaves explicit routes intact.
- **Device permissions** control access to destinations and who can change the queue. Keep a VPN in **Только для правил** (Rules only) to reserve it for matching traffic.

## Get started

The web panel and client apps are in Russian. Choose the server package and a client for each device.

| Component | Requirements | Download |
| --- | --- | --- |
| Linux server | Ubuntu or Pop!_OS 22.04+, amd64 or arm64 | [Server 2.3.0-rc.9 · DEB](https://github.com/lesa80/MultiPassport/releases/tag/v2.3.0-rc.9) |
| [macOS](macclient/README.md) | macOS 15+, Apple silicon | [Preview 48 · PKG](https://github.com/lesa80/MultiPassport/releases/tag/macos-v2.3.0-48) |
| [Android](android/README.md) | Android 10+, ARM64 | [Build 20 · APK](https://github.com/lesa80/MultiPassport/releases/tag/android-v2.3.0-20) |
| [Windows](desktop/README.md) | Windows 10 or 11, x64 | [Preview 6 · PowerShell installer](https://github.com/lesa80/MultiPassport/releases/tag/windows-v2.3.0-6) |

The Mac preview lacks Apple Developer ID signing and notarization. macOS may block installation. See [package verification and upgrades](docs/client-installers.ru.md) before installing or replacing a pilot build.

1. **Install the server.** Copy the Bash command from the server release and run it as a regular user. Choose `--desktop` for the graphical wizard or `--headless` over SSH. Use `--check` to verify the download without installing.
2. **Invite a device.** Complete setup, then select **Устройства → Добавить устройство**. To allow internet access beyond the rules, enable **Интернет вне правил**. Review permissions and generate a one-time invitation.
3. **Connect the client.** Add the server using the invitation, confirm its address and connect. Open a site, then find it in **Схема подключений** to check the route. Repeat with a new invitation for each device.

![macOS and Android clients connected to the same server](docs/images/clients.png)

## Recent releases

The source tree targets server 2.3.0, macOS build 48 and Android build 20. Windows x64 is at Preview 6.

- **Server 2.3.0-rc.9** adds VPN startup and recovery controls, an optional service restart after a failed reconnect, and per-exit traffic statistics.
- **macOS Preview 48** shows session traffic and per-exit speeds with server rc.9 and improves support for Apple software downloads over the tunnel.
- **Android 20 and Windows Preview 6** show the active server address and check direct routes when the full tunnel starts or reconnects.
- **Server 2.3.0-rc.7 and companion clients** let you drag queue entries or use the row menu to reorder, disable and restore them.

[Full changelog](CHANGELOG.md) · [All releases](https://github.com/lesa80/MultiPassport/releases)

## Documentation

- [Server setup and updates](docs/setup.ru.md) · [Device pairing](docs/guide.ru.md#подключение-устройств) · [VPN setup](docs/guide.ru.md#как-добавить-vpn) (Russian)
- [Build from source and run tests](docs/development.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## License

The [MIT license](LICENSE) covers the original code and documentation. [Project logos](BRANDING.md) have separate terms. You may distribute unmodified MultiPassport with its logos. Replace them in forks and modified distributions. See [third-party notices](THIRD_PARTY.md).
