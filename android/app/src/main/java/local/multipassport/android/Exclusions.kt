package local.multipassport.android

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import androidx.core.content.edit

// One private list for this Android profile, independent of the selected server.
// Avoid automatically trusting a replacement signed by a different publisher.
internal const val EXCLUDED = "excluded"
internal val Context.vpnPreferences
    get() = getSharedPreferences("vpn-apps", Context.MODE_PRIVATE)

internal fun Context.exclusions(): Set<String> =
    vpnPreferences.getStringSet(EXCLUDED, emptySet()).orEmpty().toSet()

internal fun Context.saveExclusions(keys: Set<String>) {
    vpnPreferences.edit { putStringSet(EXCLUDED, keys.toSet()) }
}

internal data class AppChoice(val name: String, val pkg: String, val key: String)

internal fun exclusionKey(
    pkg: String,
    ownPackage: String,
    shared: Boolean,
    certificate: ByteArray?,
): String? {
    if (
        pkg.isBlank() || pkg == ownPackage || shared || certificate == null || certificate.isEmpty()
    )
        return null
    return pkg + "|" + signingFingerprint(certificate)
}

@Suppress("DEPRECATION")
private fun Context.installedChoice(pkg: String): AppChoice? {
    val pm = packageManager
    val info =
        try {
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
        } catch (_: PackageManager.NameNotFoundException) {
            return null
        }
    val app = info.applicationInfo ?: return null
    if (!app.enabled || app.uid == android.os.Process.myUid()) return null
    // A VPN exclusion applies to the entire UID. Never exempt a shared UID.
    val signer = info.signingInfo?.apkContentsSigners?.singleOrNull()
    val key =
        exclusionKey(pkg, packageName, info.sharedUserId != null, signer?.toByteArray())
            ?: return null
    val label = runCatching { pm.getApplicationLabel(app).toString() }.getOrDefault(pkg)
    return AppChoice(label, pkg, key)
}

@Suppress("DEPRECATION")
internal fun Context.availableApps(): List<AppChoice> {
    val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    return packageManager
        .queryIntentActivities(launcher, 0)
        .map { it.activityInfo.packageName }
        .distinct()
        .mapNotNull { installedChoice(it) }
        .sortedBy { it.name.lowercase() }
}

internal fun selectExclusions(keys: Set<String>, lookup: (String) -> AppChoice?): Set<String> =
    keys.mapNotNullTo(mutableSetOf()) { key ->
        val pkg = key.substringBefore('|')
        pkg.takeIf { lookup(pkg)?.key == key }
    }

data class VpnApps(val requested: Set<String>, val applied: Set<String>, val lockdown: Boolean)

internal fun VpnService.configureApps(
    builder: VpnService.Builder,
    requested: Set<String>,
): VpnApps {
    val applied = mutableSetOf<String>()
    val lockdown = isLockdownEnabled
    if (!lockdown) {
        for (pkg in selectExclusions(requested) { installedChoice(it) }) {
            try {
                builder.addDisallowedApplication(pkg)
                applied.add(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
                // Removed between verification and establish. Keep all other apps protected.
            }
        }
    }
    return VpnApps(requested, applied, lockdown)
}

// Android snapshots the list in establish(). A resumed worker may reuse
// a descriptor only for the same selection and system lockdown policy.
internal fun needsNewVpn(active: VpnApps?, requested: Set<String>, lockdown: Boolean): Boolean =
    active == null ||
        active.requested != requested ||
        (requested.isNotEmpty() && active.lockdown != lockdown)
