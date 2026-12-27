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

        fun mkFlow(dstIp: String, dstPort: Int, proto: Int = 6): FlowKey {
            val b = ByteArray(28)
            b[0] = 69
            b.put(2, b.size)
            b[9] = proto.toByte()
            b.put(20, 54321)
            b.put(22, dstPort)
            java.net.InetAddress.getByName(dstIp).address.copyInto(b, 16)
            return FlowKey.parse(b)!!
        }
        assertTrue(denyPacket(10050, emptySet(), mkFlow("198.51.100.5", 445), riskyPortBlock = true))
        assertTrue(denyPacket(10050, emptySet(), mkFlow("198.51.100.5", 5555), riskyPortBlock = true))
        assertFalse(denyPacket(10050, emptySet(), mkFlow("198.51.100.5", 443), riskyPortBlock = true))
        assertTrue(denyPacket(10050, emptySet(), mkFlow("8.8.8.8", 53, 17), strictDnsBlock = true))
        assertTrue(denyPacket(10050, emptySet(), mkFlow("1.1.1.1", 853, 6), strictDnsBlock = true))
        assertTrue(denyPacket(10050, emptySet(), mkFlow("8.8.8.8", 443, 6), strictDnsBlock = true))
        assertTrue(denyPacket(10050, emptySet(), mkFlow("9.9.9.9", 443, 17), strictDnsBlock = true))
        assertFalse(denyPacket(10050, emptySet(), mkFlow("198.51.100.5", 443, 6), strictDnsBlock = true))
        assertFalse(denyPacket(10050, emptySet(), mkFlow("10.111.222.2", 53, 17), strictDnsBlock = true))
        assertTrue(mkFlow("10.111.222.1", 8080, 6).tunSelf)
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

    @Test
    fun networkHandoverFallback() {
        val cell = NetState("cell", transport = 2, validated = true, hasV4 = false, hasV6 = true)
        val weakWifi = NetState("wifi", transport = 1, validated = false)
        assertEquals("cell", chooseUpstream("cell", listOf(cell, weakWifi))?.key)
        val goodWifi = weakWifi.copy(validated = true)
        assertEquals("wifi", chooseUpstream("wifi", listOf(cell, goodWifi))?.key)
        // When Wi-Fi drops, upstream falls back immediately to cellular rather than null.
        val recovered = chooseUpstream(null, listOf(cell))
        assertNotNull(recovered)
        assertEquals("cell", recovered!!.key)
        assertTrue(!recovered.hasV4 && recovered.hasV6)
        assertNull(chooseUpstream("wifi", emptyList()))
    }

    @Test
    fun dualStackEndpointsAndStatus() {
        assertEquals("https://1.1.1.1/dns-query", dohUrl("1.1.1.1"))
        assertEquals("https://[2606:4700:4700::1111]/dns-query", dohUrl("2606:4700:4700::1111"))
        assertEquals("1.1.1.1", cloudflareEndpoints(preferV6 = false).first())
        assertEquals("2606:4700:4700::1111", cloudflareEndpoints(preferV6 = true).first())
        assertEquals("1.0.0.1", cloudflareEndpoints(preferV6 = true, preferred = "1.0.0.1").first())
        assertTrue(Status.Active.running())
        assertTrue(Status.Paused.running())
        assertTrue(Status.Scheduled.running())
        assertFalse(Status.Off.running())
        assertFalse(Status.Starting.running())
        assertEquals("", compactCount(0))
        assertEquals("42", compactCount(42))
        assertEquals("1.5k", compactCount(1500))
        assertEquals("2k", compactCount(2000))
    }

    @Test
    fun zeroCopyBufferParseAndExactScheduleSleep() {
        val reusableBuffer = ByteArray(8192)
        reusableBuffer[0] = 69
        reusableBuffer.put(2, 28)
        reusableBuffer[9] = 6
        reusableBuffer.put(20, 44444)
        reusableBuffer.put(22, 443)
        java.net.InetAddress.getByName("198.51.100.10").address.copyInto(reusableBuffer, 16)
        // Trailing stale bytes past n=28 must be ignored by zero-copy FlowKey.parse(buffer, n)
        reusableBuffer.fill(99.toByte(), 28, 200)
        val parsed = FlowKey.parse(reusableBuffer, 28)
        assertNotNull(parsed)
        assertEquals(443, parsed!!.dst.port)

        // When neither pause nor schedule is active, timer sleep returns null (0 background wakeups)
        assertNull(
            nextStateTransitionDelayMs(
                scheduleEnabled = false,
                startMinute = 480,
                endMinute = 1320,
                pauseUntilMs = 0L,
                nowMs = 1_000_000L,
                secondOfDay = 3600,
            )
        )
        // Equal start/end means all-day -> 0 schedule wakeups
        assertNull(
            nextStateTransitionDelayMs(
                scheduleEnabled = true,
                startMinute = 480,
                endMinute = 480,
                pauseUntilMs = 0L,
                nowMs = 1_000_000L,
                secondOfDay = 3600,
            )
        )
        // 07:59:30 (28770s) until 08:00:00 (480m = 28800s) -> 30,250ms exact sleep
        assertEquals(
            30_250L,
            nextStateTransitionDelayMs(
                scheduleEnabled = true,
                startMinute = 480,
                endMinute = 1320,
                pauseUntilMs = 0L,
                nowMs = 1_000_000L,
                secondOfDay = 28770,
            ),
        )
        // Pause expiry sooner than schedule boundary takes precedence
        assertEquals(
            12_000L,
            nextStateTransitionDelayMs(
                scheduleEnabled = true,
                startMinute = 480,
                endMinute = 1320,
                pauseUntilMs = 1_012_000L,
                nowMs = 1_000_000L,
                secondOfDay = 28770,
            ),
        )
    }
}
