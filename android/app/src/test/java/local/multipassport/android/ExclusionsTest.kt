package local.multipassport.android

import org.junit.Assert.*
import org.junit.Test

class ExclusionsTest {
    private val app = "org.example.photo"
    private val key = exclusionKey(app, "org.example.client", false, byteArrayOf(1))!!
    private val saved = setOf(key)

    @Test
    fun onlySelectedAndSigned() {
        val installed = AppChoice("Photo", app, key)
        assertEquals(setOf(app), selectExclusions(saved) { installed })
        assertTrue(selectExclusions(emptySet()) { error("No app query expected") }.isEmpty())
        assertTrue(selectExclusions(saved) { null }.isEmpty())
        assertTrue(selectExclusions(saved) { installed.copy(key = key + "a") }.isEmpty())
        assertNull(exclusionKey(app, app, false, byteArrayOf(1)))
        assertNull(exclusionKey(app, "other", true, byteArrayOf(1)))
        assertNull(exclusionKey(app, "other", false, null))
    }

    @Test
    fun sessionReplacement() {
        val active = VpnApps(saved, setOf(app), false)
        assertTrue(needsNewVpn(null, saved, false))
        assertFalse(needsNewVpn(active, saved, false))
        assertTrue(needsNewVpn(active, emptySet(), false))
        assertTrue(needsNewVpn(active, saved, true))
        assertTrue(needsNewVpn(active.copy(lockdown = true), saved, false))
        assertFalse(needsNewVpn(active.copy(applied = emptySet()), saved, false))
    }

    @Test
    fun pendingIsNotApplied() {
        val active = VpnApps(saved, setOf(app), false)
        assertTrue(exclusionsDetail(emptySet(), active).contains("переподключение"))
        assertTrue(exclusionsDetail(saved, active).contains("Вне VPN"))
        assertTrue(exclusionsDetail(saved, active.copy(lockdown = true)).contains("блокирует"))
        assertTrue(exclusionsDetail(saved, active.copy(applied = emptySet())).contains("0 из 1"))
    }
}
