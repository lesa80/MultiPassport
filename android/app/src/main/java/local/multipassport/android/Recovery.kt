package local.multipassport.android

import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.*
import mobile.Engine

// Always-on is an explicit request from Android, independent of whether the
// previous manual session was stopped. Neither path may replace another VPN.
internal fun shouldStartTunnel(
    paired: Boolean,
    authorized: Boolean,
    alwaysOn: Boolean,
    wanted: Boolean,
    automatic: Boolean,
    canResume: Boolean,
): Boolean = paired && authorized && (alwaysOn || (wanted && (!automatic || canResume)))

// Scope the authoritative name to a single attach. Never cache a fallback:
// Android can finish publishing the new link after the first successful probe.
internal inline fun reportInterface(boundName: String, currentLink: () -> String?): String =
    boundName.ifEmpty { currentLink().orEmpty() }

internal class WatchTimeout : Exception("Нет ответа от сетевого модуля")

// A blocking JNI call does not observe coroutine cancellation. Stop waiting
// independently and discard late results. The caller owns resource cleanup.
internal suspend fun <T : Any> bounded(ms: Long, abort: () -> Unit, work: () -> T): T =
    withTimeoutOrNull(ms) {
        suspendCancellableCoroutine<T> { continuation ->
            continuation.invokeOnCancellation { runCatching { abort() } }
            Dispatchers.IO.asExecutor().execute {
                if (continuation.isActive) continuation.resumeWith(runCatching(work))
            }
        }
    } ?: throw WatchTimeout()

internal class EngineWorker(val engine: Engine) {
    private val gate = Any()
    private val stopped = AtomicBoolean()
    @Volatile private var active: Job? = null
    @Volatile
    var disconnected = false
        private set

    fun lost() {
        disconnected = true
        engine.cancel()
        active?.cancel()
    }

    suspend fun online(block: suspend CoroutineScope.() -> Unit) = coroutineScope {
        active = coroutineContext.job
        try {
            if (disconnected) throw CancellationException()
            block()
        } finally {
            active = null
        }
    }

    suspend fun <T : Any> call(ms: Long, work: () -> T): T =
        bounded(ms, { engine.cancel() }) {
            synchronized(gate) {
                check(!stopped.get())
                work()
            }
        }

    fun stop() {
        if (!stopped.compareAndSet(false, true)) return
        // Cancel releases Go's duplicate TUN descriptor even if the old
        // worker is blocked. Serialize final destruction with its last call.
        engine.cancel()
        Dispatchers.IO.asExecutor().execute { synchronized(gate) { engine.close() } }
    }
}

internal enum class ProbeStage(val reason: String) {
    LINK("Не появился интерфейс VPN с DNS туннеля"),
    DNS("Ошибка DNS туннеля"),
    SESSION("Не подтверждён сеанс сервера через TUN"),
}

internal class ProbeFailure(val stage: ProbeStage, cause: Exception? = null) :
    Exception(stage.reason, cause)

// Share the original DNS timeout across all attempts. Never retry on cancellation.
internal suspend fun <T : Any> retryTunnelDns(
    pause: suspend (Long) -> Unit = { delay(it) },
    query: suspend () -> T?,
): T {
    val waits = longArrayOf(300, 600, 1200)
    for (i in 0..waits.size) {
        currentCoroutineContext().ensureActive()
        query()?.let {
            return it
        }
        if (i < waits.size) pause(waits[i])
    }
    throw ProbeFailure(ProbeStage.DNS)
}

internal class RecoveryHistory {
    private var started: Long? = null
    private var cause = ""
    private var history = emptyList<String>()
    var rebuild = false
        private set

    fun begin(reason: String, now: Long) {
        if (started == null) {
            started = now
            cause = reason
        }
    }

    fun networkChanged(now: Long) {
        // A socket may fail just before Android announces the handoff.
        if (cause == "Нет связи с сервером" && now - (started ?: now) < 3000) cause = "Смена сети"
        begin("Смена сети", now)
    }

    private var dnsFailed = false

    fun attached() {
        // A replacement request is consumed by one successful attach, even if session verification fails.
        if (rebuild) dnsFailed = false
        rebuild = false
    }

    fun probeFailed(stage: ProbeStage, now: Long) {
        begin(stage.reason, now)
        when (stage) {
            ProbeStage.LINK -> brokenTunnel(now)
            ProbeStage.DNS -> {
                // Restart the packet engine on the original fd once before replacing it.
                if (dnsFailed) brokenTunnel(now)
                dnsFailed = true
            }
            ProbeStage.SESSION -> dnsFailed = false
        }
    }

    fun brokenTunnel(now: Long) {
        begin("Проверка TUN и DNS", now)
        rebuild = true
    }

    fun connected(now: Long): List<String> {
        started?.let {
            val ms = (now - it).coerceAtLeast(0)
            val duration = if (ms < 1000) "$ms мс" else "${ms / 1000},${ms % 1000 / 100} с"
            history = (listOf("$cause · $duration") + history).take(5)
        }
        started = null
        dnsFailed = false
        rebuild = false
        return history
    }
}

internal class ProbeSchedule(now: Long) {
    private var lastCheck = now
    private var lastLocal = now

    fun verify(now: Long, woke: Boolean): Boolean {
        // Also cover a long suspension without a screen broadcast.
        val needed = woke || now - lastCheck >= 35_000
        lastCheck = now
        return needed
    }

    fun discover(now: Long, remote: Boolean, lan: Boolean, wakeCheck: Boolean): Boolean {
        if (!remote || !lan || (!wakeCheck && now - lastLocal < 60_000)) return false
        lastLocal = now
        return true
    }
}
