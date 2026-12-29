package local.multipassport.android

import org.junit.Assert.*
import org.junit.Test

class TrafficTest {
    @Test fun independentClocksAndResets() {
        val meter = TrafficMeter()
        fun tick(t: Long, down: Long, epoch: Long, ms: Long, value: Long) =
            meter.sample(t, Transfer(down, 50), "live", epoch, ms,
                mapOf("a" to Transfer(value, value * 2, "ready")))
        val first = tick(1000, 100, 1, 0, 100)
        assertNull(first.tun!!.down)
        assertNull(first.rows.getValue("a").down)
        val next = tick(2000, 1100, 1, 2000, 3100)
        assertEquals(1000.0, next.tun!!.down!!, 0.001)
        val reading = next.rows.getValue("a")
        assertEquals(1500.0, reading.down!!, 0.001)
        assertEquals(3000.0, reading.up!!, 0.001)
        assertEquals(reading, tick(3000, 1100, 1, 2000, 3100).rows["a"])
        val reset = tick(4000, 10, 2, 3000, 6000)
        assertNull(reset.tun!!.down)
        assertNull(reset.rows.getValue("a").down)
        assertTrue(meter.sample(5000, Transfer(100,200), "off", 2, 0, emptyMap()).rows.isEmpty())
    }

    @Test fun directIsASubsetAndStaleRatesExpire() {
        val meter = TrafficMeter()
        fun tick(t: Long, n: Long, epoch: Long = 1, phase: String = "live") =
            meter.sample(t, Transfer(48_000_000 * n, 24_000_000 * n), phase, epoch, 2000,
                mapOf("a" to Transfer(500, 20)), Transfer(12_000_000 * n, 6_000_000 * n))
        tick(1000, 1)
        val data = tick(3000, 2)
        assertEquals(24_000_000.0, data.tun!!.down!!, 0.01)
        assertEquals(12_000_000.0, data.tun.up!!, 0.01)
        assertEquals(6_000_000.0, data.direct!!.down!!, 0.01)
        assertEquals(3_000_000.0, data.direct.up!!, 0.01)
        val wake = tick(14000, 3, epoch = 2)
        assertNull(wake.tun!!.down)
        assertNull(wake.direct!!.up)
        assertEquals(24_000_000L, wake.direct.total.down)
        assertNull(tick(16000, 4, phase = "off").direct)
        assertEquals(0L, tick(18000, 5, epoch = 2).direct!!.total.down)
    }

    @Test fun labelsAndDisplayOrder() {
        val c = Choices(listOf(Group("a","A"), Group("b","B"), Group("c","C"), Group("d","D")),
            setOf("a","b","c"), listOf("a","b","c"), listOf("c","a","b"), setOf("a"))
        assertEquals(listOf("c","b","d"), c.visibleExits().flatMap { it.second }.map { it.id })
        val counts = mapOf("a" to TrafficReading(Transfer(15, 0), null, null))
        assertEquals(Lane.OFF, c.visibleExits(counts).last().first)
        assertEquals("Пауза", TrafficReading(Transfer(100,0,"paused"), 25.0, null).label)
        assertEquals("—", amount(null))
        assertEquals("0 Б", amount(0.0))
        assertEquals("1,2 МБ", amount(1_200_000.0))
    }
}
