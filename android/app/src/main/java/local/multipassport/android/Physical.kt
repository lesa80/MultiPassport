package local.multipassport.android

import android.content.Context
import android.net.*
import android.os.ParcelFileDescriptor
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import mobile.Mobile
import mobile.Platform

val Context.bindingRoot
    get() = File(noBackupFilesDir, "device")
val Context.bindingDir
    get() = File(Mobile.selectedDir(bindingRoot.path))
val Context.settings: android.content.SharedPreferences
    get() {
        val dir = bindingDir
        return getSharedPreferences(
            if (dir == bindingRoot) "client" else "client-" + dir.name,
            Context.MODE_PRIVATE,
        )
    }
val Context.paired
    get() = File(bindingDir, "identity.sealed").isFile
val Context.connectivity
    get() = getSystemService(ConnectivityManager::class.java)

data class Physical(
    val network: Network,
    val transport: Int,
    val name: String,
    val addresses: String,
    val validated: Boolean,
) {
    val label
        get() =
            when (transport) {
                NetworkCapabilities.TRANSPORT_WIFI -> "Wi-Fi"
                NetworkCapabilities.TRANSPORT_ETHERNET -> "Ethernet"
                else -> "Мобильная сеть"
            }
}

@Suppress("DEPRECATION")
fun ConnectivityManager.physical(): List<Physical> {
    val preferred = activeNetwork
    val types =
        listOf(
            NetworkCapabilities.TRANSPORT_ETHERNET,
            NetworkCapabilities.TRANSPORT_WIFI,
            NetworkCapabilities.TRANSPORT_CELLULAR,
        )
    return allNetworks
        .mapNotNull { n ->
            val c = getNetworkCapabilities(n) ?: return@mapNotNull null
            if (
                !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
                    !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            )
                return@mapNotNull null
            val link = getLinkProperties(n) ?: return@mapNotNull null
            val ips = link.linkAddresses.filter { it.address is Inet4Address }
            if (ips.isEmpty()) return@mapNotNull null
            Physical(
                n,
                types.firstOrNull { c.hasTransport(it) } ?: return@mapNotNull null,
                link.interfaceName ?: return@mapNotNull null,
                ips.joinToString(),
                c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            )
        }
        .sortedWith(
            compareBy<Physical> { it.network != preferred }
                .thenByDescending { it.validated }
                .thenBy { types.indexOf(it.transport) }
        )
}

// A socket and its DNS lookup must use the same network, including during a handoff.
class AndroidPlatform(
    private val context: Context,
    private val owners: OwnerCounters = OwnerCounters(),
    @Volatile private var links: List<Physical> = emptyList(),
    private val catalogOnly: Boolean = false,
) : Platform {
    private val cm = context.connectivity

    // A standby cellular interface may come and go without a change of default route.
    // Keep pinned exits fresh without tearing down the other connections.
    fun refresh(next: List<Physical>): Boolean {
        val active = links.firstOrNull() ?: return false
        val candidate = next.firstOrNull() ?: return false
        if (active.copy(validated = candidate.validated) != candidate) return false
        links = next
        return true
    }

    private fun link(kind: String) =
        when (kind) {
            "wifi" -> links.firstOrNull { it.transport == NetworkCapabilities.TRANSPORT_WIFI }
            "ethernet" ->
                links.firstOrNull { it.transport == NetworkCapabilities.TRANSPORT_ETHERNET }
            "auto",
            "" -> links.firstOrNull()
            else -> null
        }

    override fun interfaceName(kind: String) = link(kind)?.name.orEmpty()

    override fun dnsServers(kind: String): String {
        val network = link(kind)?.network ?: return ""
        return cm.getLinkProperties(network)?.dnsServers
            ?.mapNotNull { it.hostAddress }?.joinToString(" ").orEmpty()
    }

    override fun bind(fd: Long, kind: String) =
        runCatching {
                val network = link(kind)?.network ?: return false
                // Catalog checks also run before the VPN service starts.
                // Always bind to a specific non-VPN network.
                if (!catalogOnly) {
                    val vpn = context as? VpnService ?: return false
                    if (!vpn.protect(fd.toInt())) return false
                }
                ParcelFileDescriptor.fromFd(fd.toInt()).use {
                    network.bindSocket(it.fileDescriptor)
                }
                true
            }
            .getOrDefault(false)

    override fun lookup(host: String, kind: String) =
        runCatching {
                link(kind)
                    ?.network
                    ?.getAllByName(host)
                    ?.filterIsInstance<Inet4Address>()
                    ?.joinToString(" ") { it.hostAddress.orEmpty() }
                    .orEmpty()
            }
            .getOrDefault("")

    override fun isSelf(ip: String) =
        runCatching {
                links.any { l ->
                    cm.getLinkProperties(l.network)?.linkAddresses?.any {
                        it.address.hostAddress == ip
                    } != false
                }
            }
            .getOrDefault(true)

    override fun owner(protocol: Long, src: String, dst: String): String =
        runCatching {
                fun socket(addr: String) =
                    InetSocketAddress(
                        InetAddress.getByName(addr.substringBeforeLast(':')),
                        addr.substringAfterLast(':').toInt(),
                    )
                val uid = cm.getConnectionOwnerUid(protocol.toInt(), socket(src), socket(dst))
                owners.identify(context.packageManager, uid)
            }
            .getOrElse { owners.fallback(owners.missing) }

    private fun key(create: Boolean): SecretKey {
        val alias = "multipassport.device.v1"
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let {
            return it
        }
        check(create) { "Ключ устройства недоступен" }
        val gen = KeyGenerator.getInstance("AES", "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    override fun seal(data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(true))
        check(cipher.iv.size == 12)
        return cipher.iv + cipher.doFinal(data)
    }

    override fun unseal(data: ByteArray): ByteArray {
        require(data.size > 28)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, data, 0, 12))
        return cipher.doFinal(data, 12, data.size - 12)
    }
}
