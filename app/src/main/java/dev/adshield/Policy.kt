package dev.adshield

import java.net.InetAddress
import java.net.InetSocketAddress
import java.time.LocalTime

fun inWindow(start: Int, end: Int, minute: Int): Boolean =
    if (start < end) minute in start until end else minute >= start || minute < end

fun minuteNow() = LocalTime.now().toSecondOfDay() / 60

fun newer(tag: String, current: String): Boolean {
    fun parts(v: String): List<Int>? {
        if (!v.matches(Regex("v?[0-9]{1,5}(\\.[0-9]{1,5}){1,2}"))) return null
        return v.removePrefix("v").split('.').map { it.toInt() }
    }
    val a = parts(tag) ?: return false
    val b = parts(current) ?: return false
    for (i in 0..2) {
        val x = a.getOrNull(i) ?: 0
        val y = b.getOrNull(i) ?: 0
        if (x != y) return x > y
    }
    return false
}

data class FlowKey(val proto: Int, val src: InetSocketAddress, val dst: InetSocketAddress) {
    val dns
        get() = proto == 17 && dst.port == 53

    val virtual
        get() = dst.address == v4 || dst.address == v6

    val tunSelf
        get() = dst.address == selfV4 || dst.address == selfV6

    val suspicious
        get() =
            (!virtual && dst.port == 53) ||
                dst.port == 853 ||
                (dst.port == 443 && dst.address in known)

    companion object {
        val selfV4 = InetAddress.getByName("10.111.222.1")
        val selfV6 = InetAddress.getByName("fd77:ad::1")
        val v4 = InetAddress.getByName("10.111.222.2")
        val v6 = InetAddress.getByName("fd77:ad::2")
        val known =
            listOf(
                    "1.1.1.1",
                    "1.0.0.1",
                    "8.8.8.8",
                    "8.8.4.4",
                    "9.9.9.9",
                    "149.112.112.112",
                    "208.67.222.222",
                    "208.67.220.220",
                    "94.140.14.14",
                    "94.140.15.15",
                    "2606:4700:4700::1111",
                    "2606:4700:4700::1001",
                    "2001:4860:4860::8888",
                    "2001:4860:4860::8844",
                    "2620:fe::fe",
                    "2620:fe::9",
                    "2620:119:35::35",
                    "2a10:50c0::ad1:ff",
                )
                .map { InetAddress.getByName(it) }
                .toSet()

        // Drop fragments and IP extension chains rather than forwarding packets without an owner
        // check.
        fun parse(b: ByteArray, size: Int = b.size): FlowKey? {
            if (size < 28 || size > b.size) return null
            val six = b.u(0) ushr 4 == 6
            val off = if (six) 40 else 20
            if (six) {
                if (size < 48 || b.word(4) + 40 != size) return null
            } else if (b.u(0) != 69 || b.word(2) != size || b.word(6) and 0x3fff != 0) return null
            val proto = b.u(if (six) 6 else 9)
            if (proto != 17 && proto != 6) return null
            val len = if (six) 16 else 4
            fun address(from: Int, port: Int) =
                InetSocketAddress(InetAddress.getByAddress(b.copyOfRange(from, from + len)), port)
            return FlowKey(
                proto,
                address(off - 2 * len, b.word(off)),
                address(off - len, b.word(off + 2)),
            )
        }
    }
}

/**
 * Computes exact sleep duration until the next pause expiration or daily schedule boundary.
 * Returns null when neither a pause nor a non-24h schedule is active so no timer wakeup runs.
 */
fun nextStateTransitionDelayMs(
    scheduleEnabled: Boolean,
    startMinute: Int,
    endMinute: Int,
    pauseUntilMs: Long,
    nowMs: Long,
    secondOfDay: Int = LocalTime.now().toSecondOfDay(),
): Long? {
    var best: Long? = null
    if (pauseUntilMs > nowMs) {
        best = (pauseUntilMs - nowMs).coerceAtLeast(50L)
    }
    if (scheduleEnabled && startMinute != endMinute) {
        val secNow = secondOfDay.coerceIn(0, 86399)
        fun secondsUntil(targetMin: Int): Int {
            val targetSec = (targetMin.coerceIn(0, 1439)) * 60
            val diff = targetSec - secNow
            return if (diff > 0) diff else diff + 86400
        }
        val minSec = minOf(secondsUntil(startMinute), secondsUntil(endMinute))
        val schedDelay = minOf(minSec * 1000L + 250L, 3_600_000L)
        best = if (best == null) schedDelay else minOf(best, schedDelay)
    }
    return best
}

val riskyPorts = setOf(23, 135, 137, 138, 139, 445, 5555)

fun denyFlow(uid: Int, blocked: Set<Int>, dns: Boolean): Boolean =
    uid in blocked || (uid < 0 && blocked.isNotEmpty() && !dns)

fun denyPacket(
    uid: Int,
    blocked: Set<Int>,
    flow: FlowKey,
    riskyPortBlock: Boolean = false,
    strictDnsBlock: Boolean = false,
): Boolean {
    if (denyFlow(uid, blocked, flow.dns)) return true
    if (riskyPortBlock && (flow.dst.port in riskyPorts || flow.src.port in riskyPorts)) return true
    if (strictDnsBlock && flow.suspicious) return true
    return false
}

fun activeLists(mode: String, game: Boolean, secure: Boolean) = buildList {
    add(
        if (game) "pro"
        else
            when (mode) {
                "Light" -> "light"
                "Aggressive" -> "pro"
                else -> "normal"
            }
    )
    if (secure) add("threat")
}

val cloudflareV4 = listOf("1.1.1.1", "1.0.0.1")
val cloudflareV6 = listOf("2606:4700:4700::1111", "2606:4700:4700::1001")

fun cloudflareEndpoints(preferV6: Boolean, preferred: String? = null): List<String> {
    val base = if (preferV6) cloudflareV6 + cloudflareV4 else cloudflareV4 + cloudflareV6
    return if (preferred != null && preferred in base) listOf(preferred) + (base - preferred)
    else base
}

fun dohUrl(ip: String): String =
    if (':' in ip) "https://[$ip]/dns-query" else "https://$ip/dns-query"

data class NetState<K>(
    val key: K,
    val transport: Int,
    val validated: Boolean,
    val captive: Boolean = false,
    val privateDns: Boolean = false,
    val hasV4: Boolean = true,
    val hasV6: Boolean = false,
)

fun <K> chooseUpstream(active: K?, candidates: Collection<NetState<K>>): NetState<K>? {
    if (candidates.isEmpty()) return null
    candidates.firstOrNull { it.key == active && it.validated }?.let { return it }
    candidates.firstOrNull { it.validated && it.transport == 1 }?.let { return it }
    candidates.firstOrNull { it.validated && it.transport == 2 }?.let { return it }
    candidates.firstOrNull { it.validated }?.let { return it }
    candidates.firstOrNull { it.key == active }?.let { return it }
    candidates.firstOrNull { it.transport == 1 }?.let { return it }
    candidates.firstOrNull { it.transport == 2 }?.let { return it }
    return candidates.first()
}
