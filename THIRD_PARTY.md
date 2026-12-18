# Third-party components

[MIT](LICENSE) governs the original code. See [BRANDING.md](BRANDING.md) for separate terms for the nine project marks. Other works retain their own terms. This document describes the reviewed versions in [the inventory](licenses/inventory.json). The release process generates readable notices from [local copies of license texts](licenses) without contacting external services.

## What ships

| Product | Components | Notices |
| --- | --- | --- |
| Linux | Go runtime, embedded panel with 23 npm packages | “Лицензии” in the panel, NOTICES.txt next to the server and in the update archive |
| macOS | Go runtime and seven external Go modules, native client | “Лицензии…” in the menu bar, Contents/Resources/NOTICES.txt |
| Android | Go runtime and eight external Go modules, 59 Maven components under Apache-2.0 | “Лицензии” during onboarding or under “Серверы”, assets/NOTICES.txt |

Counts describe the reviewed snapshot. Recheck them whenever dependencies change. Copies of the same text are grouped in each generated file. Package names and versions identify the components covered by each text.

## Web console

- React, React DOM, Mantine, TanStack, Floating UI and supporting packages use MIT. The TypeScript helpers use 0BSD. See the [lockfile](web/package-lock.json).
- [Lucide](https://lucide.dev/license) includes Feather artwork. Preserve [both ISC and MIT notices](licenses/lucide-react.txt) from lucide-react 0.577.0.
- [qrcode.react](licenses/qrcode.react.txt) 4.2.0 uses ISC. It incorporates [Project Nayuki's generator](https://github.com/zpao/qrcode.react/blob/v4.2.0/src/third-party/qrcodegen/index.ts) under [MIT](licenses/nayuki.txt). The latter text uses the upstream copyright and standard MIT terms.
- react-remove-scroll-bar 2.3.8 declares MIT in its [package metadata](https://registry.npmjs.org/react-remove-scroll-bar/2.3.8) and README. Its npm tarball lacks a standalone license file. We reproduce [the author's MIT notice](licenses/react-remove-scroll-bar.txt) from [the upstream license addition](https://github.com/theKashey/react-remove-scroll-bar/commit/7301c160fda44cb8cf2b9fdfde61efad35736196). This is a supplemental attribution, not a claim that this file shipped in the tarball.
- No downloadable fonts are required. The panel draws diagram connectors in code and embeds the project server mark.

## Native code and platform assets

- [Go](licenses/go.txt) and the Go extension modules use BSD-3-Clause. Preserve the [patent grant](licenses/go-patents.txt). Both clients include [tun2socks](licenses/github.com-xjasonlyu-tun2socks-v2.txt) under MIT, [google/btree](licenses/github.com-google-btree.txt) under Apache-2.0 and [gVisor](licenses/gvisor.dev-gvisor.txt). Retain the entire gVisor license, including the file-specific MIT and BSD terms. See the [macOS](macclient/capture/go.mod) and [Android](android/mobile/go.mod) modules.
- [Android dependencies](android/app/build.gradle) include AndroidX, Compose, Kotlin, JourneyApps and ZXing. The inventory pins the resolved pilot artifacts by coordinate and SHA-256. Their POMs, including parent POMs for ZXing Core and Guava ListenableFuture, declare [Apache-2.0](licenses/Apache-2.0.txt). AndroidX Core supplies notification and call graphics. Graphics Path supplies a native library. The listed AndroidX components include Material Icons Core. These assets retain their upstream terms. A local text resource replaces the unused scanner sound in the merged resources.
- macOS uses [SF Symbols](https://developer.apple.com/design/human-interface-guidelines/sf-symbols/) through system APIs. The app and tray icons come from project vectors. Do not export system symbols as reusable assets.
- Linux desktop integration uses system Python, PyGObject, [GTK 3](https://docs.gtk.org/gtk3/index.html) and [Ayatana AppIndicator](https://github.com/AyatanaIndicators/libayatana-appindicator). These system dependencies include LGPL libraries. They are installed separately. Review redistribution, source and relinking obligations if bundling a Linux runtime. VPN clients are also installed separately.

## Source and build tools

The Gradle 8.11.1 wrapper scripts retain their headers. The committed wrapper JAR includes Apache-2.0 at META-INF/LICENSE. The distribution and JAR checksums are verified in [the source checker](tools/check_source.py). Gradle, Kotlin build plugins, esbuild, Playwright, SDKs and test dependencies are build inputs. Review them separately before redistributing development environments or containers.

See [the release checklist](docs/release.md) for verification and dependency updates.
