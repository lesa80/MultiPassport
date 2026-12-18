package local.multipassport.android

import android.content.*
import android.net.TrafficStats
import android.os.BatteryManager
import android.os.PowerManager
import android.os.SystemClock
import org.json.JSONObject

internal data class Reading(val at: Long, val percent: Int, val traffic: Long, val session: Long)

internal data class SleepStats(
    val seconds: Long,
    val drop: Int?,
    val bytes: Long?,
    val reconnects: Int,
    val gap: Long,
    val active: Boolean,
)

// Samples ride on existing heartbeats. No wake lock, alarm, or polling thread.
internal class SleepMeter {
    private var start: Reading? = null
    private var prev: Reading? = null
    private var longest: SleepStats? = null
    private var latest: SleepStats? = null
    private var gap = 0L
    private var reconnects = 0

    @Synchronized
    fun end() {
        val last = latest
        if (last != null && last.seconds >= (longest?.seconds ?: 0))
            longest = last.copy(active = false)
        start = null
        prev = null
        latest = null
        gap = 0
        reconnects = 0
    }

    @Synchronized
    fun sample(now: Reading?): SleepStats? {
        if (now == null) {
            end()
            return longest
        }
        val first = start ?: now.also { start = it }
        prev?.let {
            if (it.session != now.session) reconnects++
            gap = maxOf(gap, now.at - it.at)
        }
        prev = now
        val drop =
            (first.percent - now.percent).takeIf {
                first.percent in 0..100 && now.percent in 0..100 && it >= 0
            }
        val bytes = (now.traffic - first.traffic).takeIf { first.traffic >= 0 && it >= 0 }
        latest = SleepStats((now.at - first.at) / 1000, drop, bytes, reconnects, gap / 1000, true)
        return latest
    }
}

internal class Monitor(private val service: Context, private val onWake: () -> Unit) :
    BroadcastReceiver() {
    val owners = OwnerCounters()
    private val meter = SleepMeter()
    private val power = service.getSystemService(PowerManager::class.java)
    private val battery = service.getSystemService(BatteryManager::class.java)
    private var session = 0L

    fun connected() {
        session++
    }

    fun start() {
        val changes = IntentFilter(Intent.ACTION_SCREEN_ON)
        changes.addAction(Intent.ACTION_POWER_CONNECTED)
        service.registerReceiver(this, changes)
    }

    override fun onReceive(context: Context, intent: Intent) {
        meter.end()
        if (intent.action == Intent.ACTION_SCREEN_ON) onWake()
    }

    private fun reading(): Reading? {
        if (power.isInteractive) return null
        val status = service.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        if (status?.getIntExtra(BatteryManager.EXTRA_PLUGGED, -1) != 0) return null
        val uid = android.os.Process.myUid()
        val tx = TrafficStats.getUidTxBytes(uid)
        val rx = TrafficStats.getUidRxBytes(uid)
        return Reading(
            SystemClock.elapsedRealtime(),
            battery.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY),
            if (tx < 0 || rx < 0) -1 else tx + rx,
            session,
        )
    }

    fun report(): String =
        runCatching {
                val result =
                    JSONObject()
                        .put("signed", owners.signed.get())
                        .put("unsigned", owners.unsigned.get())
                        .put("hidden", owners.hidden.get())
                        .put("missing", owners.missing.get())
                        .put("shared", owners.shared.get())
                meter.sample(reading())?.let {
                    result.put(
                        "sleep",
                        JSONObject()
                            .put("seconds", it.seconds)
                            .put("active", it.active)
                            .put("drop", it.drop)
                            .put("bytes", it.bytes)
                            .put("gap", it.gap)
                            .put("reconnects", it.reconnects),
                    )
                }
                result.toString()
            }
            .getOrDefault("")
}
