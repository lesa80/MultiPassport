package local.multipassport.android

// Only the UID of the current socket is authoritative. A shared UID must
// never select an arbitrary package's routing rule, even after an update.
internal fun packageOwner(uid: Int, self: Int, resolve: (Int) -> Array<String>?): String {
    if (uid < 0) return "Android"
    if (uid == self) return "mpcapture"
    val pkg = resolve(uid)?.singleOrNull() ?: return "Android"
    return pkg.takeIf { it.isNotBlank() && it.length <= 96 } ?: "Android"
}

internal fun signingFingerprint(certificate: ByteArray): String {
    val bytes = java.security.MessageDigest.getInstance("SHA-256").digest(certificate)
    return bytes.joinToString("") { "%02x".format(it.toInt() and 255) }
}

class OwnerCounters {
    val missing = java.util.concurrent.atomic.AtomicLong()
    val hidden = java.util.concurrent.atomic.AtomicLong()
    val shared = java.util.concurrent.atomic.AtomicLong()
    val unsigned = java.util.concurrent.atomic.AtomicLong()
    val signed = java.util.concurrent.atomic.AtomicLong()

    fun fallback(reason: java.util.concurrent.atomic.AtomicLong): String {
        reason.incrementAndGet()
        return "Android"
    }

    // The lookup runs once per flow, never per packet. Avoid UID caches: Android
    // can reassign a UID after removal and can replace an APK while the VPN is up.
    @Suppress("DEPRECATION")
    fun identify(pm: android.content.pm.PackageManager, uid: Int): String {
        if (uid == android.os.Process.myUid()) return "mpcapture"
        if (uid < 0) return fallback(missing)
        val names = pm.getPackagesForUid(uid)
        if (names.isNullOrEmpty()) return fallback(hidden)
        if (names.size != 1) return fallback(shared)
        val pkg = packageOwner(uid, android.os.Process.myUid()) { names }
        if (pkg == "Android") return fallback(hidden)
        val info =
            runCatching {
                    pm.getPackageInfo(
                        pkg,
                        android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES,
                    )
                }
                .getOrNull() ?: return fallback(hidden)
        val app = info.applicationInfo ?: return fallback(hidden)
        if (app.uid != uid || info.packageName != pkg) return fallback(hidden)
        // getPackagesForUid may hide another member of a shared UID.
        if (info.sharedUserId != null) return fallback(shared)
        val signer = info.signingInfo
        val cert =
            signer?.takeUnless { it.hasMultipleSigners() }?.signingCertificateHistory?.lastOrNull()
        if (cert == null) {
            unsigned.incrementAndGet()
            return pkg
        }
        val label = runCatching { pm.getApplicationLabel(app).toString().take(96) }.getOrDefault("")
        signed.incrementAndGet()
        return pkg + "|" + signingFingerprint(cert.toByteArray()) + "|" + label
    }
}
