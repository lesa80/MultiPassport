# Source review and release checklist

Run the checks from the repository root. The project has three separate Go modules. Use Linux for the server, macOS for Swift, and the [Android toolchain](../android/README.md) for the phone.

## Before sharing source

1. Review the staged diff and the author identity locally. Inspect any history reachable from the branch to be pushed. Use a fresh repository when importing a private working tree.
2. Run `make check-source` on the reviewed index. It checks current client build labels, local Markdown links and heading anchors, file types, staged ignore rules, the [Gradle 8.11.1 checksums](https://gradle.org/release-checksums/), private key markers and pairing invitations. Review example hosts and screenshots manually. Also run Gitleaks with redaction as in [CI](../.github/workflows/checks.yml). The directory scan covers the snapshot only. Verify that the first commit uses the intended public name and email before pushing.
3. On Linux run `make check` and `./deploy/test_install.sh` under a regular account. The installation test uses temporary home and runtime directories and starts the server directly. Run the isolated browser tests in CI. On Mac run `make test-macos`. Run `make test-mobile` and `make android` with the Android toolchain.
4. To produce a local review archive, run `python3.11 tools/check_source.py --zip MultiPassport-source.zip`. It packages only the staged files under `multipassport/`, verifies their contents and modes and prints SHA-256. The output filename must be new. Keep the archive out of Git.
5. Before pushing, review the proposed owner, visibility, MIT notice, [third-party inventory](../THIRD_PARTY.md), private vulnerability reporting and repository permissions. Require all checks to pass on the actual commit.

## Client packages

See [client installers](client-installers.ru.md). CI exercises a local macOS PKG and Android pilot, plus an unsigned Android release variant. These checks use a disposable Android key. Only the [manual Android workflow](android-release.ru.md) can access the protected `android-release` environment. Verify the certificate pin, review the tag and approve artifact visibility before signing. No client distribution uploads run automatically. Verify the final signer, notices, fresh installation, update with retained device state and uninstallation on test devices before distribution.

## Server release drafts

Follow the [server release guide](server-release.ru.md) for the local rehearsal, protected environment, signing keys and manual approval. Run `./deploy/test_release.sh` on Ubuntu to exercise both architectures, tamper checks and the draft-only command offline. Check the SHA-256 of the canonical public PEM against [the reviewed pin](../deploy/release-public.sha256). Restrict release tags and configure independent approval for the `server-release` environment before adding the encrypted PKCS#8 and passphrase there. Run **Server release draft** manually for a protected version tag to run the checks and prepare an unsigned bundle. Keep `MP_SERVER_ACTIONS_SIGNING` unset for local signing. Enable it only after configuring independent approval. Only the separate draft job has write access. Publishing is a separate manual decision.

## Debian package checks

- Run `make deb ARCH=amd64` and `make deb ARCH=arm64` on Linux. Check the architecture and dependencies with `dpkg-deb --info` and review files with `dpkg-deb --contents`. Keep the artifacts local.
- Follow the [setup guide](setup.ru.md) in disposable Ubuntu and Pop!_OS installations. Test both a graphical session and a headless SSH session with a private IPv4 interface. Start with no VPN or route helper. Confirm cancellation leaves no profile and the service has not opened a TCP port.
- Create a test profile, verify the local panel and pair a disposable client. Confirm the client can fetch https://example.org/ over the physical exit. A host using synthetic DNS can give a misleading result. Verify the actual destination IP.
- Re-run setup and reinstall the package. Check saved files, then stop, start and restart from the tray. With linger enabled, reboot without a graphical login and repeat the authenticated status check. Verify the same server certificate and client registration. Never include a code, registry, TLS key or session URL in the test report.

## Before a release tag

- Install with systemd under a disposable Linux account on a new host. Verify startup after login, the first invitation, authenticated traffic, name and endpoint updates and device revocation. Use synthetic data.
- Test a second server with a different hostname. Verify wrong-host refusal, successful update and rollback after losing confirmation. Keep private backups of the settings, registry and certificates outside the source tree.
- On both clients test server switching, LAN and external access, sleep, network loss, and restoration of system DNS on disconnect. Record platform versions and limitations.
- Align the source tag, package versions and changelog. Review distribution signing and upgrade compatibility separately. Never distribute the local debug or ad-hoc builds as signed releases. Collect notices for the actual shipped dependencies and publish checksums for each artifact.

## License and artwork checks

Use Python 3.11, Node 22 and the documented platform tools. Run from the repository root.

1. Run `make check-source` on the staged files. Confirm that the artwork list matches the nine marks, that the rights holder authorized the files and that the source includes BRANDING.md. Forks must replace all nine marks, regenerate derived icons and document their own terms.
2. Run `make check` on Linux, `make test-macos` on macOS and `make android` with the Android SDK. They generate product-specific notices. To inspect a text separately run `python3 tools/notices.py Android --output build/android-notices.txt`. Other targets are Linux and macOS.
3. For each update inspect the upstream licenses, exceptions, copyright lines, NOTICE files, fonts, icons, native libraries and bundled subcomponents. Check the npm lock and esbuild inputs, Go module files and build information, and the resolved Gradle pilot artifacts and their POMs. Preserve attribution for any modified files. Record reviewed versions, texts and SHA-256 values in licenses/inventory.json. Never refresh the inventory just to silence a build failure.
4. Check the final files after signing using `python3 tools/notices.py PRODUCT --verify PATH` with the server executable, macOS app or ARM64 APK. Keep the matching cmd/server/static/app.js for Linux verification. Compare NOTICES.txt in the Linux update archive with build/bin/NOTICES.txt. Inspect any new SDK or packaging changes, including changes that do not affect the dependency graph.
5. An internal update archive, debug-signed APK and locally signed app are test outputs. Share only the reviewed source ZIP until a separate binary release is approved.
