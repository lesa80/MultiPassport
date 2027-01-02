# Changes

## 2.3.0 · Android 24

- Choose which apps use the device network outside MultiPassport. The selection applies to all servers on that Android profile. Changing it rebuilds the active VPN and checks DNS.
- Verify the app signature before applying an exclusion and suspend exclusions when Android blocks connections outside the VPN.

## 2.3.0 · macOS Preview 51, Android 23 and Windows Preview 9

- Show direct connections as part of the session total, including direct steps in mixed rules. Traffic outside MultiPassport is excluded.
- Count IP packets in the macOS capture worker and exclude the macOS framing header. Show direct transfers separately on Android and retain their totals across server statistics reconnects.
- Add Windows counters for tunnel packets and local CONNECT streams, an on-demand exit breakdown and an installer upgrade path from Preview 8.

## 2.3.0 · macOS Preview 50, Android 22 and Windows Preview 8

- Forward managed VPN commands from the client web panel. Administrators can request a new sign-in without a 404 error. Server permissions and routing settings stay unchanged.
- Update the Windows shortcut when installing over Preview 7.

## 2.3.0-rc.10 · Server, macOS Preview 49, Android 21 and Windows Preview 7

- Order the direct device step alongside server connections in rules and rule groups. DNS follows each attempt, including on networks outside the office. Only connection setup errors advance the order.
- Older clients skip the device step in mixed orders. Existing direct-only and server-only rules retain their behavior.
- Request a new sign-in from the web panel when a managed VPN is waiting for confirmation. Android adds session counters and a swipeable traffic view by exit.

## 2.3.0 · macOS Preview 48

- Show current download and upload speeds and session totals for the full tunnel.
- Open the Traffic panel to see usage by exit with server 2.3.0-rc.9. Turning collection off stops server summaries and resets the per-exit totals.
- Handle HTTPS connections from system services used by Software Update and the App Store, including background downloads from supported Apple update hosts.

## 2.3.0-rc.9 · Server release candidate

- Start and reconnect supported desktop VPNs from the web panel. The server matches the application to its system service and respects a manual pause.
- Optionally restart a specific VPN service after a failed reconnect. This requires a local administrator grant. The panel can check the grant without interrupting a tunnel.
- Support an optional console profile for NGate on Linux with systemd 252 or later. Enrollment stays on the host, with encrypted credentials and a single mobile confirmation request per login attempt.
- Provide per-exit traffic statistics to compatible clients on request. Existing clients can keep their current pairings.

## 2.3.0-rc.8 · Server release candidate

- Temporarily skip a VPN after DNS timeouts for two different names within 20 seconds or when both configured HTTPS probes fail. New connections use the next permitted path. A rule with a single path keeps it.
- Show the pause in the interface list. A successful check or a new tunnel restores eligibility without rewriting the saved order.
- Enable optional recovery for a VPN identified by its systemd service when the package and tray menu are unambiguous. The server checks both sites again before reconnecting and limits recovery to two attempts per outage.
- Existing device pairings and client versions remain compatible. Automatic reconnection stays off until enabled for a VPN.

## 2.3.0 · macOS Preview 41, Android 20 and Windows Preview 6

- Show the active server address and test saved local and external addresses with the existing device credentials. Checking an address leaves the selected server and queue unchanged.
- Check physical routes for direct rules and paths to physical DNS when the full tunnel starts or reconnects. On macOS, include existing direct rules in the initial tunnel plan.
- Existing server 2.3.0-rc.7 profiles are supported. Windows and macOS remain preview builds.

## 2.3.0-rc.7 · Server release candidate, macOS Preview 39, Android 19 and Windows Preview 5

- Drag interfaces between sections or use the row menu to reorder, disable and restore them. Existing permissions, explicit routes and saved queue positions are preserved.
- Windows now shows the queue on the home screen and limits concurrent connections per application. The installer recognises earlier previews and preserves the user profile.
- Windows remains a preview. Some requests with curl timed out after the response body arrived during testing.

## 2.3.0-rc.6 · Server release candidate

- Administrators can allow a device to add eligible rules-only interfaces to its local queue. The permission is off by default. Existing grants and the server order are preserved.
- The web preview now matches client permissions. Resetting the order keeps local switches in place.
- Explicit routes and their fallback paths remain active when users disable queue entries. Server restrictions still apply.
- Compatible with macOS Preview 38 and Android 18. No client upgrade or new pairing is required.

## 2.3.0-rc.5 · Server release candidate, macOS Preview 38 and Android 18

- Move interfaces between Queue, Rules only and Disabled. Restore disabled interfaces to their previous section. Explicit routes retain their priority.
- Display restricted interfaces separately without granting access to the queue.
- Remove a saved server from one device after confirmation. Disconnect before removing the active server. Pairing again requires a new invitation.

## 2.3.0-rc.4 · Server release candidate, macOS Preview 37 and Android 17

- Open contextual Russian help from every panel section and the first-run wizard. Search the embedded guide and try a sample queue without modifying the server.
- Discover live Linux tunnels and gateway paths, keep existing profile bindings and separate device invitations from queue settings.
- Preserve explicit rules when an interface is disabled in the queue. Both clients explain the behavior reported by the server.
- Allow authenticated setup, queue preview and system route operations through the client web bridge.

## 2.3.0-rc.3 · Server release candidate, macOS Preview 36 and Android 16

- Use a common side panel for editing and reviewing server settings, routes, rules, groups and device permissions. Preserve inputs on Back and show permissions before generating a QR code.
- Support a clean server without placeholder rules on macOS 36 and Android 16 when public TCP is explicitly granted. Keep the compatibility check optional and retain existing profiles.
- Offer optional installation of the network and update helpers. Discover tunnel addresses at runtime and request explicit selection for unrecognized interfaces.

- Include optional NGate, Amnezia and SSH routing helpers and desktop VPN startup in Linux packages. Preview and enable selected features with `multipassport routes`.

- Check TUN and DNS through a single-use internal probe and a fresh mTLS session on macOS build 35 and Android build 15. Preserve legacy permissions. External targets are optional for manual diagnostics on updated clients.

- Configure connections and VPN transports together. Choose an ordered list of connections per rule or use the shared queue.
- Add optional rule groups with inherited routes, bulk selection, move, enable, disable and delete. Preserve effective routes on ungrouping.
- Migrate existing profiles in the editor or via `-export-routing`. Retain connection IDs, rule precedence and existing device permissions. Update terminology on macOS and Android without changing stored preferences.

## 2.3.0-rc.2 · Server release candidate

- Discover VPN services and manage exits and chains from the admin console. Keep new exits outside active groups until explicitly assigned.
- Check GitHub Releases automatically and install signed server packages after confirmation from the console or CLI. Back up the profile and attempt package rollback on failed startup checks.

## 2.3.0 · Clients

- Publish Android build 14 with the permanent release certificate. A pilot installation needs a new pairing when migrating to this key.
- Add macOS Preview build 34 for Apple Silicon. Only a preview build checks for ad hoc preview PKGs. The standard channel still requires the signed package name.
- Configure both clients to check the public repository on request.

## 2.3.0-rc.1 · Server release candidate

- Package the Linux server for Ubuntu and Pop!_OS on amd64 and arm64. The initial setup works with a physical interface alone. The server release contains no client binaries.
- Add dependency advisory checks, update automation and illustrated setup guides. Keep local signing as the default.

### Source tree and client work

- Add manual Android signing for protected, version-specific tags. Pin the Android certificate, verify the signed APK and rehearse locally with a disposable PKCS#12.

- Pin the server release key and separate signing with encrypted PKCS#8 on protected tags from draft creation. Verify the same build and signature offline.

- Android pilot 13 waits briefly for VPN routing before checking DNS. It retries transient DNS failures on the same TUN and keeps the interface when the HTTPS check fails. Persistent local DNS failures still trigger recovery.

- Android pilot 12 reports the interface of the attached TUN descriptor. Refresh the Android link name on every report when descriptor lookup is unavailable. A change of name alone no longer triggers tunnel replacement.

- Android pilot 11 supports opt-in always-on VPN. Android can start the tunnel directly after an APK update, including when the package replacement broadcast is skipped. In this mode the main button and notification open the system VPN settings.

- Normalize macOS app permissions in the PKG and the system installer, including when built under umask 077.
- Show the installed version and build in macOS 33 and Android pilot 10. Check GitHub Releases on demand when a repository is configured. No automatic installation.
- Report the Android version code from the installed package. Resume requested VPN sessions on package replacement or when the app reopens if Android skipped the broadcast.

- Add macOS build 32 with a checked PKG for Apple Silicon targeting macOS 15. Add Android pilot 9 and a separate release signing path. Exclude device state from transfer and check native 16 KiB alignment and embedded build paths.

- Add a version-pinned server installer with desktop, SSH and verification-only modes. Prepare signed release manifests and GitHub drafts for amd64 and arm64 DEBs.

- Open the server panel on the live diagram and separate device, routing and monitoring tasks.
- Separate project artwork from MIT code and verify notices in the server, macOS app and Android APK.

- Added server switching on macOS and Android with separate credentials and group preferences. Administrators can set the server name and external endpoint for paired devices.
- Added on-device import of QR invitations from photos and screenshots alongside camera scanning on macOS and Android.
- Added a physical-network-only default and separate examples for VPN routing and labels.
- Added a first-install check for unprivileged Linux accounts. Existing installations are left intact.
- Parameterized SSH maintenance and remote host checks. See [maintenance](docs/maintenance.md).
- Included macOS recovery changes and the Android pilot, with checks after wake and network changes.
- Separated offline web tests from tests that require a configured SSH target.
- Added build checks for Linux, macOS and Android.
- Fixed remote update checks for a fresh server with no rules. The updater now compares paired device IDs, roles and access settings across restarts.

See the [current source baseline](README.md) for client build numbers. These changes have not been tagged for release.
