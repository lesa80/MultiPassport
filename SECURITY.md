# Security and private data

Treat the server administrator account, device registry, VPN configuration, pairing invitations and signing keys as sensitive. Keep them outside the checkout. Use one invitation per device. Revoke lost devices in the server panel and review their recent connections.

Start with the local Unix sockets. Prefer the paired device listener for remote access. Do not expose the local console bridge, SSH maintenance sockets or key files on a public interface. An explicit direct route uses the device network and its DNS. Review those rules separately from server exits.

## Reporting a vulnerability

Use [private vulnerability reporting](https://github.com/lesa80/MultiPassport/security/advisories/new) for this repository. If it is unavailable, request a private contact without posting technical details. Include the affected version, a minimal reproduction with synthetic data, and the impact. Omit actual device identifiers, IP addresses, credentials, QR codes, and production logs.

This is a pre-release project. Local test signatures are for development only.
