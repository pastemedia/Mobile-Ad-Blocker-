package dev.adshield

internal fun ByteArray.u(i: Int) = get(i).toInt() and 255

internal fun ByteArray.word(i: Int) = u(i) * 256 + u(i + 1)

internal fun ByteArray.put(i: Int, v: Int) {
    this[i] = (v ushr 8).toByte()
    this[i + 1] = v.toByte()
}

class Question(val bytes: ByteArray) {
    val name: String
    private val end: Int

    init {
        require(bytes.size >= 17 && bytes.word(4) == 1 && bytes.u(2) and 0xf8 == 0)
        var pos = 12
        val parts = mutableListOf<String>()
        while (true) {
            val n = bytes.u(pos++)
            if (n == 0) break
            require(n <= 63 && pos + n <= 266 && pos + n < bytes.size)
            val label = String(bytes, pos, n, Charsets.US_ASCII)
            require(label.all { it.code in 33..126 && it != '.' })
            parts.add(label)
            pos += n
        }
        end = pos + 4
        require(end <= bytes.size)
        name = parts.joinToString(".").lowercase()
    }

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
class Datagram(private val raw: ByteArray) {
    val v6 = raw.u(0) ushr 4 == 6
    val ip = if (v6) 40 else 20
    val question: Question

    init {
        require(
            if (v6) raw.u(6) == 17 && raw.word(4) + 40 == raw.size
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
