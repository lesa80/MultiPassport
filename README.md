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
| Linux server | Ubuntu or Pop!_OS 22.04+, amd64 or arm64 | [Server 2.3.0-rc.10 · DEB](https://github.com/lesa80/MultiPassport/releases/tag/v2.3.0-rc.10) |
| [macOS](macclient/README.md) | macOS 15+, Apple silicon | [Preview 51 · PKG](https://github.com/lesa80/MultiPassport/releases/tag/macos-v2.3.0-51) |
| [Android](android/README.md) | Android 10+, ARM64 | [Build 24 · APK](https://github.com/lesa80/MultiPassport/releases/tag/android-v2.3.0-24) |
| [Windows](desktop/README.md) | Windows 10 or 11, x64 | [Preview 9 · PowerShell installer](https://github.com/lesa80/MultiPassport/releases/tag/windows-v2.3.0-9) |

The Mac preview lacks Apple Developer ID signing and notarization. macOS may block installation. See [package verification and upgrades](docs/client-installers.ru.md) before installing or replacing a pilot build.

1. **Install the server.** Copy the Bash command from the server release and run it as a regular user. Choose `--desktop` for the graphical wizard or `--headless` over SSH. Use `--check` to verify the download without installing.
2. **Invite a device.** Complete setup, then select **Устройства → Добавить устройство**. To allow internet access beyond the rules, enable **Интернет вне правил**. Review permissions and generate a one-time invitation.
3. **Connect the client.** Add the server using the invitation, confirm its address and connect. Open a site, then find it in **Схема подключений** to check the route. Repeat with a new invitation for each device.

![macOS and Android clients connected to the same server](docs/images/clients.png)

## Recent releases

The source tree targets server 2.3.0, macOS build 51 and Android build 24. Windows x64 is at Preview 9.

- **Android 24** lets you exclude individual apps from the VPN. For example, a camera app can use the camera’s Wi-Fi while other apps stay on the VPN.
- **macOS 51, Android 23 and Windows Preview 9** show direct traffic separately. It already counts toward session totals. Windows adds upload and download speeds, totals and a breakdown by exit.
- **macOS 50, Android 22 and Windows Preview 8** fix the 404 error when administrators request a VPN sign-in from the web panel. Reopen the panel from the updated client.
- **Server rc.10, macOS 49, Android 21 and Windows Preview 7** support a direct device connection at any position in an explicit rule or group. Earlier clients use only the server steps in mixed orders.
- **Android 21** adds session traffic counters. Swipe left to view usage by exit.

[Full changelog](CHANGELOG.md) · [All releases](https://github.com/lesa80/MultiPassport/releases)

## Documentation

- [Server setup and updates](docs/setup.ru.md) · [Device pairing](docs/guide.ru.md#подключение-устройств) · [VPN setup](docs/guide.ru.md#как-добавить-vpn) (Russian)
- [Build from source and run tests](docs/development.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## License

The [MIT license](LICENSE) covers the original code and documentation. [Project logos](BRANDING.md) have separate terms. You may distribute unmodified MultiPassport with its logos. Replace them in forks and modified distributions. See [third-party notices](THIRD_PARTY.md).
