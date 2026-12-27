package dev.adshield

import androidx.datastore.preferences.core.mutablePreferencesOf
import org.junit.Assert.*
import org.junit.Test

class BackupTest {
    @Test
    fun roundTrip() {
        val p =
            mutablePreferencesOf(
                profile to "Light",
                resolver to "DoH",
                threats to true,
                noData to setOf("net.example.a"),
                allowed to setOf("example.org"),
                logging to true,
                enabled to true,
                scheduleOn to true,
                startAt to 1439,
                phishingGuard to false,
                blockRiskyPorts to true,
                strictDns to true,
                wifiOnlyUpdates to false,
            )
        val dest = mutablePreferencesOf()
        restore(backup(p), dest)
        assertEquals(backup(p), backup(dest))
        assertNull(dest[logging])
        assertNull(dest[enabled])
        assertEquals(p[noData], dest[noData])
        assertEquals(false, dest[phishingGuard])
        assertEquals(true, dest[blockRiskyPorts])
        assertEquals(true, dest[strictDns])
        assertEquals(false, dest[wifiOnlyUpdates])
    }

    @Test
    fun invalidSettings() {
        val j = backup(mutablePreferencesOf(startAt to 999))
        for (s in listOf(j.replace("Balanced", "Unknown"), j.replace("999", "1500"), "{}")) {
            assertThrows(Exception::class.java) { restore(s, mutablePreferencesOf()) }
        }
    }
}
