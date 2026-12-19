package local.multipassport.android

import org.junit.Assert.*
import org.junit.Test

class ClientTest {
    @Test
    fun currentSignerUsesFullSha256() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            signingFingerprint("abc".toByteArray()),
        )
    }

    @Test
    fun unpluggedWindowEndsOnChargeAndCountsReconnects() {
        val meter = SleepMeter()
        assertNull(meter.sample(null))
        meter.sample(Reading(0, 70, 10, 1))
        meter.sample(Reading(10000, 70, 50, 1))
        val end = meter.sample(Reading(3600000, 67, 310, 2))
        assertEquals(SleepStats(3600, 3, 300, 1, 3590, true), end)
        assertEquals(end!!.copy(active = false), meter.sample(null))
        val next = meter.sample(Reading(3700000, -1, -1, 2))!!
        assertNull(next.drop)
        assertNull(next.bytes)
        assertEquals(end.copy(active = false), meter.sample(null))
    }

    @Test
    fun ownerIsBoundToOneUnambiguousPackage() {
        assertEquals("Android", packageOwner(-1, 100) { error("invalid uid") })
        assertEquals("mpcapture", packageOwner(100, 100) { error("self") })
        assertEquals("Android", packageOwner(101, 100) { null })
        assertEquals("Android", packageOwner(101, 100) { arrayOf("first", "other") })
        assertEquals(
            "example.app",
            packageOwner(101, 100) {
                assertEquals(101, it)
                arrayOf("example.app")
            },
        )
    }

    private val base =
        Choices(
            listOf(Group("a", "A"), Group("b", "B"), Group("c", "C")),
            setOf("a", "b"),
            listOf("a", "b", "c"),
        )

    @Test
    fun queueHonorsServerRestrictions() {
        assertEquals(listOf("a", "b"), base.queue)
        assertEquals(base, base.move("c", 0))
        assertEquals(listOf("b", "a"), base.move("b", 0).queue)
        assertEquals(listOf("a"), base.toggle("b").active)
        assertEquals(listOf("b"), base.move("a", -1).active)
        assertTrue(base.move("a", -1).move("b", -1).active.isEmpty())
    }

    @Test
    fun movingAcrossSectionsRestoresOnce() {
        val off = base.toggle("a")
        assertEquals(Lane.OFF, off.lane("a"))
        assertEquals(base, off.toggle("a"))
        val rules = off.move("a", -1)
        assertEquals(Lane.RULES, rules.lane("a"))
        assertEquals(Lane.RULES, rules.toggle("a").toggle("a").lane("a"))
        assertEquals(listOf("b", "a"), rules.toggle("a").move("a", 1).active)
        assertEquals(base, base.move("c", 1))
    }

    @Test
    fun delegatedRulesInterfaceCanMoveWithoutChangingDefaults() {
        val start = base.copy(allowed = setOf("a", "b", "c"), defaults = listOf("a", "b"))
        assertEquals(Lane.RULES, start.lane("c"))
        val first = start.move("c", 0)
        assertEquals(listOf("c", "a", "b"), first.active)
        val off = first.toggle("c")
        assertEquals(Lane.OFF, off.lane("c"))
        assertEquals(start.active, off.active)
        assertEquals(first, off.toggle("c"))
        val rules = first.move("c", -1)
        assertEquals(Lane.RULES, rules.toggle("c").toggle("c").lane("c"))
        assertEquals(start, first.copy(custom = null))
        assertEquals(start.active, first.copy(allowed = base.allowed).active)
    }

    @Test
    fun resetOnlyResetsOrder() {
        val current = base.toggle("c").move("b", 0)
        assertEquals(setOf("c"), current.copy(custom = null).disabled)
        assertEquals(base.queue, current.copy(custom = null).queue)
    }

    @Test
    fun addressAndRetry() {
        listOf("", "test.example:9999", "192.168.1.10:18784").forEach {
            assertTrue(validEndpoint(it))
        }
        listOf("127.0.0.1:5000", "https://host:9999", "bad:443", "server.com:99999").forEach {
            assertFalse(validEndpoint(it))
        }
        assertEquals(listOf(3, 6, 12, 24, 45, 45), (0..5).map(::retrySeconds))
        assertNull(failure("192.168.1.12:14033 timeout"))
        assertTrue(failure("403 Forbidden")!!.first)
        assertTrue(failure("x509: wrong certificate")!!.first)
    }
}
