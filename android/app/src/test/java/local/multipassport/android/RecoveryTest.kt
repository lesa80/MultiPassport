package local.multipassport.android

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.*
import org.junit.Assert.*
import org.junit.Test

class RecoveryTest {
    @Test
    fun earlyDnsMissRetriesOnlyDns() = runBlocking {
        val waits = mutableListOf<Long>()
        var calls = 0
        val ip = retryTunnelDns({ waits.add(it) }) { if (++calls == 2) "198.18.1.2" else null }
        assertEquals("198.18.1.2", ip)
        assertEquals(listOf(300L), waits)
        assertEquals(2, calls)
        assertEquals("ok", retryTunnelDns({ fail("unexpected delay") }) { "ok" })
    }

    @Test
    fun dnsRetriesHaveAFiniteBudget() = runBlocking {
        val waits = mutableListOf<Long>()
        var calls = 0
        try {
            retryTunnelDns<String>({ waits.add(it) }) {
                calls++
                null
            }
            fail("unverified tunnel")
        } catch (error: ProbeFailure) {
            assertEquals(ProbeStage.DNS, error.stage)
        }
        assertEquals(4, calls)
        assertEquals(listOf(300L, 600L, 1200L), waits)
    }

    @Test
    fun stopDuringDnsBackoffDoesNotRetry() = runBlocking {
        val waiting = CompletableDeferred<Unit>()
        var calls = 0
        val job = launch {
            retryTunnelDns<String>({
                waiting.complete(Unit)
                awaitCancellation()
            }) {
                calls++
                null
            }
        }
        withTimeout(2000) {
            waiting.await()
            job.cancelAndJoin()
        }
        assertEquals(1, calls)
    }

    @Test
    fun onlyPersistentLocalFailuresReplaceTheTunnel() {
        val history = RecoveryHistory()
        history.probeFailed(ProbeStage.DNS, 0)
        assertFalse(history.rebuild)
        history.attached()
        history.probeFailed(ProbeStage.DNS, 10)
        assertTrue(history.rebuild)
        history.attached()
        assertFalse(history.rebuild)
        history.probeFailed(ProbeStage.SESSION, 20)
        assertFalse(history.rebuild)
        history.probeFailed(ProbeStage.DNS, 30)
        assertFalse(history.rebuild)
        history.connected(50)
        history.probeFailed(ProbeStage.DNS, 60)
        assertFalse(history.rebuild)
        history.probeFailed(ProbeStage.SESSION, 70)
        history.probeFailed(ProbeStage.DNS, 80)
        assertFalse(history.rebuild)
        history.probeFailed(ProbeStage.LINK, 90)
        assertTrue(history.rebuild)
    }

    @Test
    fun tunnelDescriptorTakesPrecedenceDuringHandoff() {
        assertEquals("tun0", reportInterface("tun0") { "tun0" })
        assertEquals("tun1", reportInterface("tun1") { "tun0" })
        assertEquals("tun1", reportInterface("tun1") { null })
        assertEquals("tun0", reportInterface("tun0") { "tun1" })
    }

    @Test
    fun reportsFollowLinkUpdatesWhenDescriptorNameIsUnavailable() {
        var name: String? = "tun0"
        fun report() = reportInterface("") { name }
        assertEquals("tun0", report())
        name = null
        assertEquals("", report())
        name = "tun1"
        assertEquals("tun1", report())
    }

    @Test
    fun systemVpnDoesNotDependOnPreviousManualRequest() {
        assertTrue(shouldStartTunnel(true, true, true, false, true, true))
        assertFalse(shouldStartTunnel(false, true, true, true, true, true))
        assertFalse(shouldStartTunnel(true, false, true, true, true, true))
    }

    @Test
    fun normalResumeHonorsManualStopAndServerSettings() {
        assertFalse(shouldStartTunnel(true, true, false, false, true, true))
        assertFalse(shouldStartTunnel(true, true, false, true, true, false))
        assertTrue(shouldStartTunnel(true, true, false, true, true, true))
        assertTrue(shouldStartTunnel(true, true, false, true, false, false))
    }

    @Test
    fun networkLossJustBeforeHandoffIsOneEvent() {
        val history = RecoveryHistory()
        history.begin("Нет связи с сервером", 500)
        history.networkChanged(820)
        assertEquals(listOf("Смена сети · 900 мс"), history.connected(1400))
    }

    @Test
    fun verifyAfterWakeOrSuspensionOnly() {
        val plan = ProbeSchedule(0)
        assertFalse(plan.verify(10_000, false))
        assertTrue(plan.verify(12_000, true))
        assertFalse(plan.verify(22_000, false))
        assertTrue(plan.verify(60_000, false))
        assertFalse(plan.verify(70_000, false))
    }

    @Test
    fun lookForLocalServerOnlyOnEligibleNetworks() {
        val plan = ProbeSchedule(0)
        assertFalse(plan.discover(1, true, true, false))
        assertTrue(plan.discover(2, true, true, true))
        assertFalse(plan.discover(60_001, true, true, false))
        assertTrue(plan.discover(60_002, true, true, false))
        assertFalse(plan.discover(140_000, false, true, true))
        assertFalse(plan.discover(150_000, true, false, true))
    }

    @Test
    fun measureWholeRecoveryAndRebuildOnlyAfterTunnelFailure() {
        val history = RecoveryHistory()
        assertTrue(history.connected(1).isEmpty())
        history.begin("Смена сети", 100)
        assertFalse(history.rebuild)
        history.brokenTunnel(800)
        assertTrue(history.rebuild)
        val last = history.connected(2450)
        assertEquals(listOf("Смена сети · 2,3 с"), last)
        assertFalse(history.rebuild)
        assertEquals(last, history.connected(5000))
        repeat(6) {
            history.begin("Сбой $it", 6000)
            history.connected(6700)
        }
        val entries = history.connected(7000)
        assertEquals(5, entries.size)
        assertEquals("Сбой 5 · 700 мс", entries.first())
    }

    @Test
    fun timeoutDiscardsLateResult() = runBlocking {
        val release = CountDownLatch(1)
        val aborted = AtomicInteger()
        try {
            bounded(150, { aborted.incrementAndGet() }) {
                release.await(5, TimeUnit.SECONDS)
                "late"
            }
            fail("expected timeout")
        } catch (_: WatchTimeout) {
            assertEquals(1, aborted.get())
        } finally {
            release.countDown()
        }
        assertEquals("new", bounded(2000, { fail() }) { "new" })
    }

    @Test
    fun manualStopDoesNotWaitForBlockedWorker() = runBlocking {
        val entered = CompletableDeferred<Unit>()
        val release = CountDownLatch(1)
        val aborted = AtomicInteger()
        val job = launch {
            bounded(35_000, { aborted.incrementAndGet() }) {
                entered.complete(Unit)
                release.await(5, TimeUnit.SECONDS)
            }
            fail("cancelled work resumed")
        }
        try {
            withTimeout(2000) {
                entered.await()
                job.cancelAndJoin()
            }
            assertEquals(1, aborted.get())
        } finally {
            release.countDown()
        }
    }
}
