package local.multipassport.android

import android.app.*
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.*
import android.os.ParcelFileDescriptor
import android.os.SystemClock.elapsedRealtime
import android.provider.Settings
import androidx.core.content.edit
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import mobile.Engine
import mobile.Mobile
import org.json.JSONObject

fun Context.canResume() =
    settings.getBoolean("resume", true) &&
        (settings.getBoolean("confirmed", false) || settings.getBoolean("recover", true))

enum class Phase(val title: String, val button: String) {
    OFF("Отключено", "Подключиться"),
    CONNECTING("Подключаемся", "Отменить"),
    UP("Подключено", "Отключиться"),
    WAIT("Ждём сеть", "Отменить"),
    RETRY("Восстанавливаем связь", "Отменить"),
    FAILED("Нет подключения", "Повторить"),
    DENIED("Доступ закрыт", "Повторить"),
}

data class Screen(
    val phase: Phase = Phase.OFF,
    val detail: String = "",
    val groups: Choices = Choices(),
    val panel: Boolean = false,
    val remote: Boolean = false,
    val recoveries: List<String> = emptyList(),
    val serverName: String = "",
    val endpoint: String = "",
    val alwaysOn: Boolean = false,
    val apps: VpnApps? = null,
)

object Client {
    val state = MutableStateFlow(Screen())
    val openPanel = Channel<Unit>(Channel.CONFLATED)
    val links = Channel<String>(Channel.CONFLATED)
    val notices = Channel<String>(Channel.CONFLATED)
    @Volatile var running = false

    // Activity and package replacement broadcasts both arrive on the main thread.
    private var starting = false

    fun resumeIfRequested(ctx: Context) {
        if (running || starting || !ctx.paired) return
        if (!ctx.settings.getBoolean("wanted", false) || !ctx.canResume()) return
        if (VpnService.prepare(ctx) != null) return
        start(ctx, restoring = true)
    }

    fun start(ctx: Context, restoring: Boolean = false) {
        if (running || starting) return
        if (!restoring)
            ctx.settings.edit { putBoolean("wanted", true).putBoolean("confirmed", false) }
        starting = true
        try {
            val action = if (restoring) "resume" else "connect"
            ctx.startForegroundService(Intent(ctx, TunnelService::class.java).setAction(action))
        } catch (e: RuntimeException) {
            starting = false
            throw e
        }
        state.update { it.copy(phase = Phase.CONNECTING, detail = "") }
    }

    fun serviceStarted() {
        starting = false
    }

    fun stop(ctx: Context) {
        if (state.value.alwaysOn) return
        ctx.settings.edit { putBoolean("wanted", false) }
        if (running) {
            ctx.startService(Intent(ctx, TunnelService::class.java).setAction("stop"))
        } else {
            state.update { it.copy(phase = Phase.OFF, detail = "", panel = false) }
        }
    }

    fun change(ctx: Context, transform: (Choices) -> Choices) {
        val before = state.value.groups
        val after = transform(before)
        runCatching {
                ctx.persist(before, after)
                state.update { it.copy(groups = after) }
            }
            .onFailure { notices.trySend("Не удалось сохранить выбор подключений") }
    }
}

class TunnelService : VpnService() {
    @Volatile private var alwaysOn = false
    private val screenOn = AtomicBoolean()
    private val history = RecoveryHistory()
    private val monitor by lazy {
        Monitor(this) {
            screenOn.set(true)
            wake.trySend(Unit)
        }
    }
    private val job = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val wake = Channel<Unit>(Channel.CONFLATED)
    @Volatile private var attachedApps: VpnApps? = null
    private val appListener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
        if (key == EXCLUDED) wake.trySend(Unit)
    }

    override fun onCreate() {
        super.onCreate()
        vpnPreferences.registerOnSharedPreferenceChangeListener(appListener)
    }

    private val guard = Any()
    private val attaching = Any()
    private var current: EngineWorker? = null
    private var transport: Network? = null
    private var tun: ParcelFileDescriptor? = null
    private var closed = false
    private val notifications by lazy { getSystemService(NotificationManager::class.java) }
    private val callback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                wake.trySend(Unit)
            }

            override fun onLost(network: Network) {
                synchronized(guard) { current?.takeIf { network == transport } }?.lost()
                wake.trySend(Unit)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                wake.trySend(Unit)
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                wake.trySend(Unit)
            }
        }

    private fun notification(phase: Phase): Notification {
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val show = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val controlLabel = if (alwaysOn) "Настройки VPN" else phase.button
        val control =
            if (alwaysOn)
                PendingIntent.getActivity(this, 2, Intent(Settings.ACTION_VPN_SETTINGS), flags)
            else
                PendingIntent.getService(
                    this,
                    1,
                    Intent(this, TunnelService::class.java).setAction("stop"),
                    flags,
                )
        return Notification.Builder(this, "tunnel")
            .setContentTitle("MultiPassport")
            .setContentText(
                Client.state.value.serverName
                    .takeIf { it.isNotBlank() }
                    ?.let { "$it · ${phase.title}" } ?: phase.title
            )
            .setOnlyAlertOnce(true)
            .setSmallIcon(R.drawable.ic_service)
            .setOngoing(true)
            .setContentIntent(show)
            .addAction(Notification.Action.Builder(null, controlLabel, control).build())
            .build()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Client.serviceStarted()
        // The system starts the VPN directly on package replacement and boot.
        // A pending stop from an old notification must not stop an always-on VPN.
        val action = intent?.action
        // isAlwaysOn may still be false until the first establish(). Android
        // uses SERVICE_INTERFACE for its explicit start, protected by BIND_VPN_SERVICE.
        alwaysOn = action == SERVICE_INTERFACE || isAlwaysOn
        if (
            (!alwaysOn && action == "stop") ||
                !shouldStartTunnel(
                    paired = paired,
                    authorized = prepare(this) == null,
                    alwaysOn = alwaysOn,
                    wanted = settings.getBoolean("wanted", false),
                    automatic = action != "connect",
                    canResume = canResume(),
                )
        ) {
            shutdown()
            return START_NOT_STICKY
        }
        if (alwaysOn && !settings.getBoolean("wanted", false)) {
            settings.edit { putBoolean("wanted", true).putBoolean("confirmed", false) }
        }
        Client.state.update { it.copy(alwaysOn = alwaysOn) }
        if (Client.running) {
            notifications.notify(71, notification(Client.state.value.phase))
            return START_STICKY
        }
        val source =
            when (action) {
                "connect",
                "resume" -> action
                null -> "restart"
                else -> "system"
            }
        android.util.Log.i("MultiPassport", "Starting VPN · alwaysOn=$alwaysOn · source=$source")
        Client.running = true
        notifications.createNotificationChannel(
            NotificationChannel("tunnel", "Подключение", NotificationManager.IMPORTANCE_LOW)
        )
        startForeground(71, notification(Phase.CONNECTING))
        connectivity.registerNetworkCallback(
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build(),
            callback,
        )
        monitor.start()
        job.launch { runTunnel() }
        return START_STICKY
    }

    private fun show(phase: Phase, detail: String, info: JSONObject? = null) =
        synchronized(guard) {
            if (
                closed ||
                    !settings.getBoolean("wanted", false) &&
                        phase != Phase.DENIED &&
                        phase != Phase.FAILED
            )
                return@synchronized
            val previous = Client.state.value
            // Android can toggle the mode without starting an already active service.
            if (phase == Phase.UP || !alwaysOn) alwaysOn = isAlwaysOn
            Client.state.value =
                Screen(
                    phase,
                    detail,
                    info?.let { choices(it) } ?: previous.groups,
                    phase == Phase.UP && info?.optBoolean("Panel") == true,
                    info?.optBoolean("Remote") ?: false,
                    if (phase == Phase.UP) history.connected(elapsedRealtime())
                    else previous.recoveries,
                    info?.optString("ServerName") ?: previous.serverName,
                    if (phase == Phase.UP) info?.optString("Endpoint").orEmpty() else "",
                    alwaysOn,
                    attachedApps,
                )
            if (
                phase != previous.phase ||
                    alwaysOn != previous.alwaysOn ||
                    previous.serverName != Client.state.value.serverName
            )
                notifications.notify(71, notification(phase))
        }

    private fun policy(e: Engine): JSONObject {
        val info = JSONObject(e.snapshot())
        val cfg = info.optJSONObject("Settings")
        val snapshot = info.toString()
        if (settings.getString("snapshot", null) == snapshot) return info
        settings.edit {
            putBoolean("resume", cfg?.optBoolean("resume", true) ?: true)
            putBoolean("recover", cfg?.optBoolean("recover", true) ?: true)
            putString("snapshot", snapshot)
        }
        return info
    }

    private fun attach(e: Engine, n: Network, replace: Boolean): String {
        val handle =
            synchronized(attaching) {
                val requested = exclusions()
                val create =
                    synchronized(guard) {
                        check(!closed && current?.engine === e)
                        tun == null || replace || needsNewVpn(attachedApps, requested, isLockdownEnabled)
                    }
                // Establish the replacement before retiring the old descriptor.
                // Never hold the shutdown lock across Binder or native calls.
                var nextApps: VpnApps? = null
                val fresh =
                    if (create)
                        Builder()
                            .setSession("MultiPassport")
                            .setMtu(1500)
                            .addAddress("198.18.0.1", 32)
                            .addDnsServer("198.18.0.2")
                            .addRoute("0.0.0.0", 0)
                            .setUnderlyingNetworks(arrayOf(n))
                            .setBlocking(false)
                            .also { nextApps = configureApps(it, requested) }
                            .establish() ?: error("Нет разрешения Android на VPN")
                    else null
                val fd =
                    synchronized(guard) {
                        if (closed || current?.engine !== e) {
                            fresh?.close()
                            error("Сеанс отменён")
                        }
                        if (fresh != null) {
                            val old = tun
                            tun = fresh
                            attachedApps = nextApps
                            old?.close()
                        }
                        tun!!.dup()
                    }
                try {
                    check(setUnderlyingNetworks(arrayOf(n))) { "Не удалось обновить сеть TUN" }
                    fd
                } catch (error: Exception) {
                    fd.close()
                    throw error
                }
            }
        // A stuck native stack must not keep the next worker out of establish().
        return handle.use {
            // Read before handing ownership to Go. During a seamless handoff
            // Android can reuse the same Network and still advertise the old name.
            val name = Mobile.tunnelName(it.fd.toLong())
            e.start(it.detachFd().toLong())
            name
        }
    }

    @Suppress("DEPRECATION")
    private suspend fun verify(engine: Engine): Network {
        // establish() can return before ConnectivityManager publishes this VPN.
        // Wait for our actual DNS route rather than testing over the old network.
        val cm = connectivity
        val vpn =
            withTimeoutOrNull(5000) {
                var found: Network? = null
                while (found == null) {
                    found =
                        cm.allNetworks.firstOrNull { n ->
                            cm.getNetworkCapabilities(n)
                                ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true &&
                                cm.getLinkProperties(n)?.dnsServers?.any {
                                    it.hostAddress == "198.18.0.2"
                                } == true
                        }
                    if (found == null) delay(100)
                }
                found
            } ?: throw ProbeFailure(ProbeStage.LINK)
        // LinkProperties may precede Android routing DNS to the new VPN. Give
        // validation a short head start, but never require public internet access.
        withTimeoutOrNull(500) {
            while (
                cm.getNetworkCapabilities(vpn)
                    ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) != true
            ) {
                delay(50)
            }
        }
        probe(vpn, engine.beginProbe())
        withContext(Dispatchers.IO) { engine.checkRoutes() }
        return vpn
    }

    private suspend fun changed(platform: AndroidPlatform, time: Long, checkApps: Boolean = false): Boolean {
        val until = elapsedRealtime() + time
        while (currentCoroutineContext().isActive) {
            if (checkApps && needsNewVpn(attachedApps, exclusions(), isLockdownEnabled)) return true
            val wait = until - elapsedRealtime()
            if (wait <= 0 || withTimeoutOrNull(wait) { wake.receive() } == null)
                return !platform.refresh(connectivity.physical())
            delay(300)
            if (!platform.refresh(connectivity.physical())) return true
            if (screenOn.get()) return false
        }
        return false
    }

    private suspend fun runTunnel() {
        var attempts = 0
        var previous: Engine? = null
        while (currentCoroutineContext().isActive) {
            val networks = connectivity.physical()
            if (networks.isEmpty()) {
                show(Phase.WAIT, "Нет Wi-Fi или мобильной сети с IPv4")
                withTimeoutOrNull(30_000) { wake.receive() }
                continue
            }
            val net = networks.first()
            val platform = AndroidPlatform(this, monitor.owners, networks)
            val e = Mobile.newEngine(bindingDir.path, platform)
            val worker = EngineWorker(e)
            // Legacy only. The Go client ignores this once the server publishes its endpoints.
            val extra = settings.getString("extra", "").orEmpty()
            var attachingTunnel = false
            try {
                synchronized(guard) {
                    if (closed) return
                    transport = net.network
                    current = worker
                }
                show(if (attempts == 0) Phase.CONNECTING else Phase.RETRY, net.label)
                screenOn.set(false)
                worker.online {
                    worker.call(35_000) { e.connect(extra) }
                    val info = policy(e)
                    previous?.let { e.reuseNames(it) }
                    previous = e
                    attachingTunnel = true
                    val boundName = worker.call(8000) { attach(e, net.network, history.rebuild) }
                    attachingTunnel = false
                    history.attached()
                    var vpn = verify(e)
                    android.util.Log.i(
                        "MultiPassport",
                        "TUN ready · fd=${boundName.ifEmpty { "unknown" }} · link=${connectivity.getLinkProperties(vpn)?.interfaceName}",
                    )
                    ensureActive()
                    synchronized(guard) {
                        if (closed) return@online
                        settings.edit { putBoolean("confirmed", true) }
                    }
                    attempts = 0
                    show(Phase.UP, net.label, info)
                    monitor.connected()
                    val probes = ProbeSchedule(elapsedRealtime())
                    TrafficFeed.load(this@TunnelService)
                    val traffic = launch { TrafficFeed.watch(e) }
                    val panel = launch {
                        for (request in Client.openPanel) {
                            try {
                                val uri = e.panel()
                                ensureActive()
                                Client.links.trySend(uri)
                            } catch (ex: Exception) {
                                ensureActive()
                                Client.notices.trySend("Веб-интерфейс недоступен")
                            }
                        }
                    }
                    try {
                        while (isActive) {
                            val iface =
                                reportInterface(boundName) {
                                    connectivity.getLinkProperties(vpn)?.interfaceName
                                }
                            e.report(iface, monitor.report(), BuildConfig.VERSION_CODE.toLong())
                            if (changed(platform, 10_000, checkApps = true)) {
                                history.networkChanged(elapsedRealtime())
                                break
                            }
                            val wakeCheck =
                                probes.verify(elapsedRealtime(), screenOn.getAndSet(false))
                            worker.call(11_000) { e.poll() }
                            if (
                                probes.discover(
                                    elapsedRealtime(),
                                    info.optBoolean("Remote"),
                                    net.transport != NetworkCapabilities.TRANSPORT_CELLULAR,
                                    wakeCheck,
                                ) && worker.call(8000) { e.localAvailable(extra) }
                            ) {
                                history.begin("Возврат к локальному адресу", elapsedRealtime())
                                break
                            }
                            if (wakeCheck) vpn = verify(e)
                            show(Phase.UP, net.label, policy(e))
                        }
                    } finally {
                        e.cancel()
                        traffic.cancel()
                        panel.cancel()
                    }
                }
            } catch (ex: Exception) {
                currentCoroutineContext().ensureActive()
                val message = ex.message.orEmpty()
                val issue = failure(message)
                if (
                    ex !is WatchTimeout && ex !is CancellationException && e.snapshot().isNotEmpty()
                ) {
                    val snapshot = policy(e)
                    synchronized(guard) {
                        if (!closed) Client.state.update { it.copy(groups = choices(snapshot)) }
                    }
                }
                if (
                    issue == null &&
                        (worker.disconnected || !platform.refresh(connectivity.physical()))
                ) {
                    history.networkChanged(elapsedRealtime())
                    attempts = 0
                    continue
                }
                if (issue != null || !settings.getBoolean("recover", true)) {
                    show(
                        if (issue?.first == true) Phase.DENIED else Phase.FAILED,
                        issue?.second ?: "Проверьте сеть и адрес сервера",
                    )
                    withContext(Dispatchers.Main) { shutdown() }
                    return
                }
                val reason =
                    when {
                        ex is ProbeFailure -> ex.stage.reason
                        ex is WatchTimeout -> "Тайм-аут сетевого модуля"
                        message.contains("прямы", ignoreCase = true) -> "Нет прямого маршрута"
                        message.contains("DNS") -> "Ошибка DNS"
                        attachingTunnel -> "Подключение TUN"
                        else -> "Нет связи с сервером"
                    }
                val now = elapsedRealtime()
                history.begin(reason, now)
                if (attachingTunnel) history.brokenTunnel(now)
                if (ex is ProbeFailure) history.probeFailed(ex.stage, now)
                android.util.Log.i(
                    "MultiPassport",
                    "Recovery · $reason · replace=${history.rebuild}",
                )
                val pause = retrySeconds(attempts++)
                show(Phase.RETRY, "$reason · повтор через $pause с")
                worker.stop()
                if (changed(platform, pause * 1000L)) {
                    history.networkChanged(elapsedRealtime())
                    attempts = 0
                }
            } finally {
                synchronized(guard) {
                    current = null
                    transport = null
                }
                worker.stop()
            }
        }
    }

    override fun onRevoke() {
        mainExecutor.execute {
            show(Phase.FAILED, "Android отозвал разрешение VPN")
            shutdown()
        }
    }

    // Android remains bound to VpnService while any copy of the TUN fd is open.
    // Waiting for onDestroy to close it leaves the VPN running after stopSelf.
    private fun shutdown() {
        settings.edit { putBoolean("wanted", false) }
        releaseTunnel()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun releaseTunnel() {
        val (worker, fd) =
            synchronized(guard) {
                if (closed) return
                closed = true
                val resources = current to tun
                tun = null
                resources
            }
        job.cancel()
        worker?.stop()
        runCatching { fd?.close() }
        runCatching { unregisterReceiver(monitor) }
        runCatching { connectivity.unregisterNetworkCallback(callback) }
    }

    override fun onDestroy() {
        vpnPreferences.unregisterOnSharedPreferenceChangeListener(appListener)
        releaseTunnel()
        Client.running = false
        Client.state.update {
            if (it.phase in setOf(Phase.DENIED, Phase.FAILED)) it.copy(alwaysOn = false, apps = null)
            else it.copy(phase = Phase.OFF, detail = "", panel = false, alwaysOn = false, apps = null)
        }
        super.onDestroy()
    }
}
