# Development

Use synthetic hosts under example.org or .test, reserved example IP ranges and disposable keys in tests. Keep user configuration, private certificates, signed binaries and production screenshots outside Git.

Run `make check` on Linux, `make test-macos` on macOS, and follow the [Android build guide](android/README.md) for mobile changes. The Linux server binds sockets to interfaces with Linux-specific APIs. Cross-compilation on another OS is useful for build checks but does not exercise those APIs.

The web unit tests use Node. For browser checks install Chromium with Playwright and use the isolated tests listed in [the workflow](.github/workflows/checks.yml). The separate live smoke scripts require an explicitly selected disposable server. Never target a production profile.

Describe the change, test platforms, configuration migration and rollback in the pull request. Mention any privileged commands. Do not publish test keys or real service settings in issues.

See the [release checklist](docs/release.md) for source checks and local archive creation.

Review [artwork terms](BRANDING.md) before creating a fork. Follow the [license checklist](docs/release.md#license-and-artwork-checks) for dependency or asset changes.
