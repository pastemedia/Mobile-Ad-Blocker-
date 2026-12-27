package dev.adshield

import java.io.File
import org.junit.Assert.*
import org.junit.Test

class FilterTest {
    @Test
    fun bundledList() {
        val f = Filter(Filter.parse(File("src/main/assets/normal.txt").inputStream()))
        assertTrue(f.blocked("googleads.g.doubleclick.net"))
        assertTrue(f.blocked("config.unityads.unity3d.com"))
        assertTrue(f.blocked("a.applovin.com"))
        assertFalse(f.blocked("www.google.com"))
        assertFalse(f.blocked("example.com"))
    }

    @Test
    fun rules() {
        val f =
            Filter(
                setOf("ads.net"),
                setOf("ok.ads.net", "safe.com"),
                setOf("bad.org", "a.safe.com"),
            )
        assertTrue(f.blocked("A.Ads.NeT."))
        assertFalse(f.blocked("fineads.net"))
        assertFalse(f.blocked("d.ok.ads.net"))
        assertTrue(f.blocked("api.bad.org"))
        assertFalse(f.blocked("a.safe.com"))
    }

    @Test
    fun customInput() {
        assertNull(domain("https://ads.net/"))
        assertNull(domain("a..net"))
        assertNull(domain("localhost"))
        assertEquals("xn--bcher-kva.de", domain("Bücher.de."))
    }

    @Test
    fun rejectIncompleteUpdate() {
        for (text in listOf("", "<html>", "# Number of entries: 200000\nexample.com")) {
            assertTrue(runCatching { Filter.parse(text.byteInputStream()) }.isFailure)
        }
    }

    private val dns =
        byteArrayOf(
            12,
            34,
            1,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            3,
            97,
            100,
            115,
            3,
            110,
            101,
            116,
            0,
            0,
            1,
            0,
            1,
        )

    @Test
    fun blockedAnswer() {
        val q = Question(dns)
        assertEquals("ads.net", q.name)
        val a = q.error(3)
        assertEquals(dns.word(0), a.word(0))
        assertEquals(0x8183, a.word(2))
        assertArrayEquals(dns.copyOfRange(12, dns.size), a.copyOfRange(12, a.size))
    }

    @Test
    fun malformed() {
        for (n in 0 until dns.size) assertTrue(runCatching { Question(dns.copyOf(n)) }.isFailure)
        assertTrue(
            runCatching { Question(dns.clone().apply { this[12] = (-64).toByte() }) }.isFailure
        )
        assertTrue(runCatching { Datagram(ByteArray(80)) }.isFailure)
    }

    private fun packet(ip: Int) {
        val len = 8 + dns.size
        val n = if (ip == 20) 4 else 16
        val b = ByteArray(ip + len)
        if (ip == 20) {
            b[0] = 69
            b[9] = 17
            b.put(2, b.size)
        } else {
            b[0] = 96
            b[6] = 17
            b.put(4, len)
        }
        b[ip - 1] = 2
        b[ip - n - 1] = 1
        b.put(ip, 40001)
        b.put(ip + 2, 53)
        b.put(ip + 4, len)
        dns.copyInto(b, ip + 8)
        val d = Datagram(b)
        val r = d.reply(d.question.error(3))
        assertEquals(53, r.word(ip))
        assertEquals(40001, r.word(ip + 2))
        assertEquals(1, r.u(ip - 1))
        assertEquals(2, r.u(ip - n - 1))
        if (ip == 20) assertEquals(0, checksum(r, 0, 20))
        assertEquals(0, checksum(r, ip - 2 * n, len + 2 * n, 17 + len))
    }

    @Test fun ipv4() = packet(20)

    @Test fun ipv6() = packet(40)

    @Test
    fun packedDomainSetAndMultiFeedZeroCopyFilter() {
        val normalSet = Filter.parse(File("src/main/assets/normal.txt").inputStream())
        val threatSet = Filter.parse(File("src/main/assets/threat.txt").inputStream())
        assertTrue(normalSet is PackedDomainSet)
        assertTrue(threatSet is PackedDomainSet)

        // Verify iterator and contains consistency on PackedDomainSet
        val sample = normalSet.iterator().next()
        assertTrue(sample in normalSet)
        assertTrue(sample.uppercase() in normalSet)

        val multi =
            Filter(
                feeds = listOf(normalSet, threatSet),
                allow = setOf("allow.doubleclick.net"),
                deny = setOf("custom-bad.example"),
            )
        assertTrue(multi.blocked("GoogleAds.G.DoubleClick.Net."))
        assertFalse(multi.blocked("sub.allow.doubleclick.net"))
        assertTrue(multi.blocked("tracker.custom-bad.example"))
        assertFalse(multi.blocked("www.wikipedia.org"))
    }

    @Test
    fun dnsResponseCacheRespectsTtlRewritesTxIdAndSkipsServfail() {
        val q1 = Question(dns)
        val q2 = Question(dns.clone().apply { put(0, 0x7788) })

        // Build a valid NOERROR DNS response with 1 answer RR (A record, TTL = 60s)
        val validResp =
            ByteArray(dns.size + 16).apply {
                dns.copyInto(this, 0)
                put(2, 0x8180) // QR=1, RD=1, RA=1, NOERROR
                put(6, 1) // ANCOUNT = 1
                val rr = dns.size
                put(rr, 0xC00C) // Name pointer to offset 12
                put(rr + 2, 1) // TYPE A
                put(rr + 4, 1) // CLASS IN
                put(rr + 6, 0)
                put(rr + 8, 60) // TTL = 60s
                put(rr + 10, 4) // RDLENGTH = 4
                this[rr + 12] = 93.toByte()
                this[rr + 13] = 184.toByte()
                this[rr + 14] = 216.toByte()
                this[rr + 15] = 34.toByte()
            }
        assertEquals(60, extractDnsCacheTtlSeconds(validResp))

        val cache = DnsCache(maxEntries = 2)
        cache.put(q1, validResp, nowMs = 1_000L)
        val hit = cache.get(q2, nowMs = 30_000L)
        assertNotNull(hit)
        assertEquals(0x7788, hit!!.word(0)) // Transaction ID rewritten for caller q2
        assertNull(cache.get(q2, nowMs = 62_000L)) // Expired after 60s TTL

        // SERVFAIL (rcode 2) and truncated (TC=1) responses must never be cached
        val servfail = q1.error(2)
        assertNull(extractDnsCacheTtlSeconds(servfail))
        cache.put(q1, servfail, nowMs = 1_000L)
        assertNull(cache.get(q1, nowMs = 1_500L))

        val truncated = validResp.clone().apply { this[2] = (u(2) or 0x02).toByte() }
        assertNull(extractDnsCacheTtlSeconds(truncated))
    }
}
