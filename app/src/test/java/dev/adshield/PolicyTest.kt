package dev.adshield

import java.io.File
import org.junit.Assert.*
import org.junit.Test

class PolicyTest {
    @Test
    fun lists() {
        for (name in listOf("light", "normal", "pro", "threat")) {
            val entries = Filter.parse(File("src/main/assets/$name.txt").inputStream())
            assertFalse(Filter(entries).blocked("www.example.com"))
            assertTrue(entries.size > 50000)
        }
    }

    @Test
    fun profiles() {
        assertEquals(listOf("light"), activeLists("Light", false, false))
        assertEquals(listOf("normal", "threat"), activeLists("Balanced", false, true))
        assertEquals(listOf("pro", "threat"), activeLists("Light", true, true))
        assertEquals(listOf("pro"), activeLists("Aggressive", false, false))
    }

    @Test
    fun overnight() {
        assertTrue(inWindow(1320, 480, 0))
        assertTrue(inWindow(1320, 480, 1320))
        assertFalse(inWindow(1320, 480, 480))
        assertFalse(inWindow(1320, 480, 720))
    }

    @Test
    fun schedule() {
        assertTrue(inWindow(480, 1320, 480))
        assertFalse(inWindow(480, 1320, 1320))
        assertTrue(inWindow(360, 360, 120))
    }

    @Test
    fun releases() {
        assertTrue(newer("v2.10", "2.2"))
        assertTrue(newer("v2.0.1", "2.0"))
        assertFalse(newer("v2.0.0", "2.0"))
        assertFalse(newer("v1.0", "2.0"))
        assertFalse(newer("v3.0-beta", "2.0"))
    }

    @Test
    fun firewall() {
        assertTrue(denyFlow(10020, setOf(10020), true))
        assertTrue(denyFlow(10020, setOf(10020), false))
        assertFalse(denyFlow(10021, setOf(10020), false))
        assertTrue(denyFlow(-1, setOf(10020), false))
        assertFalse(denyFlow(-1, setOf(10020), true))
    }

    @Test
    fun bypass() {
        val b = ByteArray(28)
        b[0] = 69
        b.put(2, b.size)
        b[9] = 17
        b.put(20, 2345)
        b.put(22, 53)
        FlowKey.v4.address.copyInto(b, 16)
        assertTrue(FlowKey.parse(b)!!.virtual)
        assertFalse(FlowKey.parse(b)!!.suspicious)
        b.fill(8, 16, 20)
        for (port in listOf(53, 853, 443)) {
            b.put(22, port)
            assertTrue(FlowKey.parse(b)!!.suspicious)
        }
        b.put(6, 0x2000)
        assertNull(FlowKey.parse(b))
    }
}
