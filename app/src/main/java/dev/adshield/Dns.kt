package dev.adshield

internal fun ByteArray.u(i: Int) = get(i).toInt() and 255

internal fun ByteArray.word(i: Int) = u(i) * 256 + u(i + 1)

internal fun ByteArray.put(i: Int, v: Int) {
    this[i] = (v ushr 8).toByte()
    this[i + 1] = v.toByte()
}

class Question(val bytes: ByteArray) {
    val name: String
    val qtype: Int
    val qclass: Int
    private val end: Int

    init {
        require(bytes.size >= 17 && bytes.word(4) == 1 && bytes.u(2) and 0xf8 == 0)
        var pos = 12
        val sb = StringBuilder(64)
        while (true) {
            val n = bytes.u(pos++)
            if (n == 0) break
            require(n <= 63 && pos + n <= 266 && pos + n < bytes.size)
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until n) {
                val c = bytes.u(pos + i)
                require(c in 33..126 && c != '.'.code)
                sb.append((if (c in 65..90) c + 32 else c).toChar())
            }
            pos += n
        }
        end = pos + 4
        require(end <= bytes.size)
        qtype = bytes.word(pos)
        qclass = bytes.word(pos + 2)
        name = sb.toString()
    }

    val cacheKey: String
        get() = "$qtype:$qclass:$name"

    fun error(code: Int) =
        bytes.copyOf(end).apply {
            put(2, 0x8080 or (word(2) and 0x110) or code)
            fill(0, 6, 12)
        }
}

internal fun checksum(b: ByteArray, off: Int, size: Int, initial: Int = 0): Int {
    var sum = initial
    var i = off
    while (i + 1 < off + size) {
        sum += b.word(i)
        i += 2
    }
    if (i < off + size) sum += b.u(i) * 256
    while (sum ushr 16 != 0) sum = (sum and 65535) + (sum ushr 16)
    return sum.inv() and 65535
}

// Only the two virtual DNS addresses are routed into the tunnel.
class Datagram(rawBuf: ByteArray, size: Int = rawBuf.size) {
    private val raw: ByteArray = if (size == rawBuf.size) rawBuf else rawBuf.copyOf(size)
    val v6 = raw.u(0) ushr 4 == 6
    val ip = if (v6) 40 else 20
    val question: Question

    init {
        require(size in 29..rawBuf.size)
        require(
            if (v6) size >= 49 && raw.u(6) == 17 && raw.word(4) + 40 == raw.size
            else
                raw.u(0) == 69 &&
                    raw.u(9) == 17 &&
                    raw.word(2) == raw.size &&
                    raw.word(6) and 0x3fff == 0
        )
        require(raw.word(ip + 2) == 53 && raw.word(ip + 4) == raw.size - ip)
        question = Question(raw.copyOfRange(ip + 8, raw.size))
    }

    fun reply(payload: ByteArray): ByteArray {
        val len = payload.size + 8
        val out = ByteArray(ip + len)
        val addr = if (v6) 16 else 4
        raw.copyInto(out, ip - addr * 2, ip - addr, ip)
        raw.copyInto(out, ip - addr, ip - addr * 2, ip - addr)
        if (v6) {
            out[0] = 96
            out.put(4, len)
            out[6] = 17
            out[7] = 64
        } else {
            out[0] = 69
            out.put(2, out.size)
            out[8] = 64
            out[9] = 17
            out.put(10, checksum(out, 0, 20))
        }
        out.put(ip, 53)
        out.put(ip + 2, raw.word(ip))
        out.put(ip + 4, len)
        payload.copyInto(out, ip + 8)
        val sum = checksum(out, ip - addr * 2, addr * 2 + len, 17 + len)
        out.put(ip + 6, if (sum == 0) 65535 else sum)
        return out
    }
}

private fun skipDnsName(msg: ByteArray, offset: Int): Int {
    var pos = offset
    var jumps = 0
    while (pos < msg.size) {
        val len = msg.u(pos)
        if (len == 0) return pos + 1
        if ((len and 0xC0) == 0xC0) {
            return if (pos + 1 < msg.size) pos + 2 else -1
        }
        if ((len and 0xC0) != 0) return -1
        pos += 1 + len
        jumps++
        if (jumps > 128 || pos > msg.size) return -1
    }
    return -1
}

/**
 * Extracts a safe cache TTL (in seconds) from a wire-format DNS response.
 * Caches only non-truncated NOERROR (rcode 0) and NXDOMAIN (rcode 3) responses with positive RR TTLs.
 */
internal fun extractDnsCacheTtlSeconds(response: ByteArray): Int? {
    if (response.size < 12) return null
    val flagsHi = response.u(2)
    val flagsLo = response.u(3)
    // Must be a response (QR=1) and not truncated (TC=0)
    if ((flagsHi and 0x80) == 0 || (flagsHi and 0x02) != 0) return null
    val rcode = flagsLo and 0x0F
    if (rcode != 0 && rcode != 3) return null

    val qdCount = response.word(4)
    val anCount = response.word(6)
    val nsCount = response.word(8)
    if (rcode == 0 && anCount == 0 && nsCount == 0) return null

    var pos = 12
    for (i in 0 until qdCount) {
        pos = skipDnsName(response, pos)
        if (pos < 0 || pos + 4 > response.size) return null
        pos += 4
    }

    val rrToInspect = anCount + nsCount
    if (rrToInspect <= 0) return null
    var minTtl = Long.MAX_VALUE
    var inspected = 0
    for (i in 0 until rrToInspect) {
        pos = skipDnsName(response, pos)
        if (pos < 0 || pos + 10 > response.size) return null
        val rtype = response.word(pos)
        val ttl =
            ((response.u(pos + 4).toLong()) shl 24) or
                ((response.u(pos + 5).toLong()) shl 16) or
                ((response.u(pos + 6).toLong()) shl 8) or
                (response.u(pos + 7).toLong())
        val rdLen = response.word(pos + 8)
        pos += 10 + rdLen
        if (pos > response.size) return null
        // Ignore OPT pseudo-RR (type 41) when computing answer TTL
        if (rtype != 41) {
            inspected++
            if (ttl < minTtl) minTtl = ttl
        }
    }
    if (inspected == 0 || minTtl <= 0L) return null
    val maxCap = if (rcode == 3) 120L else 300L
    return minTtl.coerceIn(15L, maxCap).toInt()
}

/**
 * Bounded LRU DNS wire-response cache (~100 KB max at 512 entries) to avoid redundant upstream
 * radio wakeups and DoH/DoT queries for repeated domain lookups.
 */
class DnsCache(private val maxEntries: Int = 512) {
    private class Entry(val payload: ByteArray, val expiresAtMs: Long)

    private val map =
        object : LinkedHashMap<String, Entry>(64, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Entry>?): Boolean =
                size > maxEntries
        }

    @Synchronized
    fun get(q: Question, nowMs: Long): ByteArray? {
        val key = q.cacheKey
        val hit = map[key] ?: return null
        if (nowMs >= hit.expiresAtMs) {
            map.remove(key)
            return null
        }
        return hit.payload.clone().apply { put(0, q.bytes.word(0)) }
    }

    @Synchronized
    fun put(q: Question, response: ByteArray, nowMs: Long) {
        val ttlSec = extractDnsCacheTtlSeconds(response) ?: return
        map[q.cacheKey] = Entry(response.clone(), nowMs + ttlSec * 1000L)
    }

    @Synchronized
    fun clear() {
        map.clear()
    }

    @Synchronized
    fun size(): Int = map.size
}
