package dev.adshield

import java.io.InputStream
import java.net.IDN

fun domain(raw: String): String? =
    runCatching {
            IDN.toASCII(raw.trim().removeSuffix("."), IDN.USE_STD3_ASCII_RULES).lowercase().takeIf {
                it.length in 3..253 && '.' in it && it.last().isLetter()
            }
        }
        .getOrNull()

class Filter(
    val entries: Set<String>,
    val allow: Set<String> = emptySet(),
    val deny: Set<String> = emptySet(),
) {
    fun allowedHost(host: String): Boolean {
        var part = host.lowercase().removeSuffix(".")
        while (true) {
            if (part in allow) return true
            val i = part.indexOf('.')
            if (i < 0) return false
            part = part.substring(i + 1)
        }
    }

    fun blocked(name: String): Boolean {
        var part = name.lowercase().removeSuffix(".")
        var hit = false
        while (true) {
            if (part in allow) return false
            if (part in deny || part in entries) hit = true
            val dot = part.indexOf('.')
            if (dot < 0) return hit
            part = part.substring(dot + 1)
        }
    }

    companion object {
        fun parse(stream: InputStream): Set<String> {
            var names = HashSet<String>()
            var expected = 0
            stream.bufferedReader().useLines { lines ->
                lines.forEach { line ->
                    if (line.startsWith("# Number of entries:")) {
                        expected = line.substringAfter(':').trim().toInt()
                        if (names.isEmpty() && expected in 50000..500000)
                            names = HashSet(expected * 4 / 3 + 16)
                    }
                    if (line.isNotBlank() && !line.startsWith('#')) {
                        require(
                            line.length in 3..253 &&
                                '.' in line &&
                                line.all { it in 'a'..'z' || it in '0'..'9' || it in "._-" }
                        )
                        require(names.size < 500000)
                        names.add(line)
                    }
                }
            }
            require(expected >= 50000 && names.size == expected)
            return names
        }
    }
}
