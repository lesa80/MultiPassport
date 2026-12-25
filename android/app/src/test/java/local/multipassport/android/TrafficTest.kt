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

    @Test fun labelsAndDisplayOrder() {
        val c = Choices(listOf(Group("a","A"), Group("b","B"), Group("c","C"), Group("d","D")),
            setOf("a","b","c"), listOf("a","b","c"), listOf("c","a","b"), setOf("a"))
        assertEquals(listOf("c","b","d"), c.visibleExits().flatMap { it.second }.map { it.id })
        assertEquals("Пауза", TrafficReading(Transfer(100,0,"paused"), 25.0, null).label)
        assertEquals("—", amount(null))
        assertEquals("0 Б", amount(0.0))
        assertEquals("1,2 МБ", amount(1_200_000.0))
    }
}
