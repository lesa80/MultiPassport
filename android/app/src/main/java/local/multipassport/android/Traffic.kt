package local.multipassport.android

import android.content.Context
import android.os.SystemClock.elapsedRealtime
import androidx.core.content.edit
import java.util.Locale
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import mobile.Engine
import org.json.JSONObject

internal data class Transfer(val down: Long, val up: Long, val state: String = "")
internal data class TrafficReading(val total: Transfer, val down: Double?, val up: Double?) {
    val label: String get() = when {
        total.state == "paused" -> "Пауза"
        total.state == "unavailable" -> "Недоступен"
        (down ?: 0.0) > 0 || (up ?: 0.0) > 0 -> "Передача"
        total.state == "ready" -> "Готов"
        else -> "Нет статуса"
    }
}

internal data class Traffic(
    val tun: TrafficReading? = null,
    val phase: String = "waiting",
    val rows: Map<String, TrafficReading> = emptyMap(),
)

internal fun amount(bytes: Double?): String {
    if (bytes == null || !bytes.isFinite() || bytes < 0) return "—"
    var value = bytes
    val units = listOf("Б", "КБ", "МБ", "ГБ", "ТБ")
    var i = 0
    while (value >= 999.5 && i < units.lastIndex) {
        value /= 1000
        i++
    }
    val pattern = if (i > 0 && value < 100) "%.1f" else "%.0f"
    return String.format(Locale.ROOT, pattern, value).replace('.', ',') + " " + units[i]
}

internal class TrafficMeter {
    private var oldTime = 0L
    private var oldTun: Transfer? = null
    private var oldEpoch = -1L
    private var oldMillis = 0L
    private var oldRows = emptyMap<String, TrafficReading>()

    private fun reading(now: Transfer, old: Transfer?, ms: Long): TrafficReading {
        if (old == null || ms <= 0 || old.down > now.down || old.up > now.up)
            return TrafficReading(now, null, null)
        return TrafficReading(now, (now.down - old.down) * 1000.0 / ms, (now.up - old.up) * 1000.0 / ms)
    }

    fun sample(time: Long, tun: Transfer, phase: String, epoch: Long, millis: Long, rows: Map<String, Transfer>): Traffic {
        val local = reading(tun, oldTun, time - oldTime)
        oldTime = time
        oldTun = tun
        // The server emits every two seconds, independently of our local clock.
        if (phase != "live" || epoch != oldEpoch || millis < oldMillis) oldRows = emptyMap()
        if (phase == "live" && (oldRows.isEmpty() || millis != oldMillis)) {
            oldRows = rows.mapValues { (id, row) -> reading(row, oldRows[id]?.total, millis - oldMillis) }
        }
        oldEpoch = epoch
        oldMillis = millis
        return Traffic(local, phase, oldRows)
    }

    fun decode(raw: String): Traffic {
        val data = JSONObject(raw)
        val frame = data.optJSONObject("Frame")
        val rows = frame?.getJSONObject("rows")
        val values = rows?.keys()?.asSequence()?.associateWith { id ->
            val r = rows.getJSONObject(id)
            Transfer(r.getLong("down"), r.getLong("up"), r.optString("state"))
        }.orEmpty()
        return sample(elapsedRealtime(), Transfer(data.getLong("Down"), data.getLong("Up")),
            data.getString("Phase"), data.getLong("Epoch"), frame?.getLong("millis") ?: 0L, values)
    }
}

internal object TrafficFeed {
    val latest = MutableStateFlow(Traffic())
    val visible = MutableStateFlow(false)
    private val enabled = MutableStateFlow(true)
    val collecting = enabled.asStateFlow()

    fun load(context: Context) {
        enabled.value = context.getSharedPreferences("traffic", Context.MODE_PRIVATE)
            .getBoolean("outlets", true)
    }

    fun toggle(context: Context, on: Boolean) {
        context.getSharedPreferences("traffic", Context.MODE_PRIVATE).edit { putBoolean("outlets", on) }
        enabled.value = on
    }

    suspend fun watch(engine: Engine) {
        val meter = TrafficMeter()
        try {
            combine(enabled, visible) { collect, shown -> collect to shown }
                .collectLatest { (collect, shown) ->
                    do {
                        // Subscription lives with the VPN. Avoid periodic UI work in the background.
                        val sample = runCatching { meter.decode(engine.traffic(collect)) }
                            .getOrElse { Traffic(phase = "retry") }
                        currentCoroutineContext().ensureActive()
                        latest.value = sample
                        if (shown) delay(1000)
                    } while (shown)
                }
        } finally {
            latest.value = Traffic()
        }
    }
}
