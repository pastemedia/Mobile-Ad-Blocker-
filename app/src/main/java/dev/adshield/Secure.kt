package dev.adshield

import android.content.Context
import android.content.pm.PackageManager
import android.net.Network
import androidx.datastore.preferences.core.edit
import androidx.work.*
import java.io.*
import java.net.*
import java.security.MessageDigest
import javax.net.ssl.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import org.json.JSONObject

fun InputStream.copyBounded(out: OutputStream, limit: Int) {
    val buf = ByteArray(8192)
    var total = 0
    while (true) {
        val n = read(buf)
        if (n < 0) break
        total += n
        require(total <= limit)
        out.write(buf, 0, n)
    }
}

fun InputStream.bytes(limit: Int): ByteArray = use { input ->
    ByteArrayOutputStream().apply { input.copyBounded(this, limit) }.toByteArray()
}

private class PooledDot(
    val network: Network,
    val endpoint: String,
    val socket: SSLSocket,
    val touchedMs: Long,
) {
    fun alive(nowMs: Long) =
        nowMs - touchedMs < 25_000L &&
            !socket.isClosed &&
            socket.isConnected &&
            !socket.isInputShutdown &&
            !socket.isOutputShutdown
}

private val dotPool = ArrayDeque<PooledDot>()
@Volatile private var preferredCloudflare: String? = null

private fun nowMs() = System.nanoTime() / 1_000_000L

private fun takeDot(network: Network, endpoint: String): SSLSocket? {
    val expired = mutableListOf<SSLSocket>()
    var match: SSLSocket? = null
    val now = nowMs()
    synchronized(dotPool) {
        val it = dotPool.iterator()
        while (it.hasNext()) {
            val item = it.next()
            if (!item.alive(now)) {
                it.remove()
                expired.add(item.socket)
            } else if (match == null && item.network == network && item.endpoint == endpoint) {
                it.remove()
                match = item.socket
            }
        }
    }
    expired.forEach { runCatching { it.close() } }
    return match
}

private fun giveDot(network: Network, endpoint: String, socket: SSLSocket) {
    var evicted: SSLSocket? = null
    synchronized(dotPool) {
        if (dotPool.size >= 4) evicted = dotPool.removeFirst().socket
        dotPool.addLast(PooledDot(network, endpoint, socket, nowMs()))
    }
    evicted?.let { runCatching { it.close() } }
}

internal fun clearDotPool() {
    val all = mutableListOf<SSLSocket>()
    synchronized(dotPool) {
        while (dotPool.isNotEmpty()) all.add(dotPool.removeFirst().socket)
    }
    all.forEach { runCatching { it.close() } }
}

private fun exchangeDot(socket: SSLSocket, data: ByteArray): ByteArray {
    val out = DataOutputStream(socket.outputStream)
    out.writeShort(data.size)
    out.write(data)
    out.flush()
    val input = DataInputStream(socket.inputStream)
    return ByteArray(input.readUnsignedShort().also { require(it in 12..8144) }).also {
        input.readFully(it)
    }
}

private fun queryDot(network: Network, endpoint: String, data: ByteArray): ByteArray {
    takeDot(network, endpoint)?.let { pooled ->
        try {
            val answer = exchangeDot(pooled, data)
            giveDot(network, endpoint, pooled)
            return answer
        } catch (_: Exception) {
            runCatching { pooled.close() }
        }
    }
    val raw = network.socketFactory.createSocket()
    var pooled = false
    try {
        raw.connect(InetSocketAddress(endpoint, 853), 3000)
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val socket = factory.createSocket(raw, "one.one.one.one", 853, true) as SSLSocket
        try {
            socket.soTimeout = 4000
            socket.sslParameters =
                socket.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
            socket.startHandshake()
            val answer = exchangeDot(socket, data)
            pooled = true
            giveDot(network, endpoint, socket)
            return answer
        } finally {
            if (!pooled) runCatching { socket.close() }
        }
    } finally {
        if (!pooled) runCatching { raw.close() }
    }
}

private fun queryDoh(network: Network, endpoint: String, data: ByteArray): ByteArray {
    val conn = network.openConnection(URL(dohUrl(endpoint)), Proxy.NO_PROXY) as HttpsURLConnection
    return try {
        conn.connectTimeout = 3000
        conn.readTimeout = 4000
        conn.instanceFollowRedirects = false
        conn.requestMethod = "POST"
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/dns-message")
        conn.setRequestProperty("Accept", "application/dns-message")
        conn.setFixedLengthStreamingMode(data.size)
        conn.outputStream.use { it.write(data) }
        require(
            conn.responseCode == 200 &&
                conn.contentType?.startsWith("application/dns-message") == true
        )
        conn.inputStream.bytes(8144)
    } finally {
        conn.disconnect()
    }
}

// Hostname validation stays enabled for both encrypted transports across IPv4 and IPv6 endpoints.
fun encrypted(network: Network, q: Question, mode: String, preferV6: Boolean = false): ByteArray {
    val data = q.bytes
    var lastError: Exception? = null
    for (endpoint in cloudflareEndpoints(preferV6, preferredCloudflare)) {
        try {
            val answer =
                if (mode == "DoT") queryDot(network, endpoint, data)
                else queryDoh(network, endpoint, data)
            require(
                answer.size >= 12 && answer.word(0) == data.word(0) && answer.u(2) and 128 != 0
            )
            preferredCloudflare = endpoint
            return answer
        } catch (e: Exception) {
            lastError = e
        }
    }
    throw lastError ?: IOException("Encrypted DNS lookup failed")
}

private const val REPO = "pastemedia/Mobile-Ad-Blocker-"

private fun fetch(url: String): InputStream {
    val c = URL(url).openConnection(Proxy.NO_PROXY) as HttpsURLConnection
    c.setRequestProperty("User-Agent", "AdShield-Android")
    c.connectTimeout = 12000
    c.readTimeout = 30000
    return c.inputStream
}

internal fun hasApkSigningBlockV2OrV3(file: File): Boolean {
    val len = file.length()
    if (len < 64L) return false
    return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val tailSize = minOf(len, 65557L).toInt()
                val tail = ByteArray(tailSize)
                raf.seek(len - tailSize)
                raf.readFully(tail)
                var eocdPos = -1
                for (i in tail.size - 22 downTo 0) {
                    if (
                        tail[i] == 0x50.toByte() &&
                            tail[i + 1] == 0x4B.toByte() &&
                            tail[i + 2] == 0x05.toByte() &&
                            tail[i + 3] == 0x06.toByte()
                    ) {
                        eocdPos = i
                        break
                    }
                }
                if (eocdPos < 0) return@use false
                val cdOffset =
                    (tail[eocdPos + 16].toLong() and 0xFF) or
                        ((tail[eocdPos + 17].toLong() and 0xFF) shl 8) or
                        ((tail[eocdPos + 18].toLong() and 0xFF) shl 16) or
                        ((tail[eocdPos + 19].toLong() and 0xFF) shl 24)
                if (cdOffset < 32L || cdOffset > len) return@use false
                val magic = ByteArray(16)
                raf.seek(cdOffset - 16L)
                raf.readFully(magic)
                String(magic, Charsets.US_ASCII) == "APK Sig Block 42"
            }
        }
        .getOrDefault(false)
}

@Suppress("DEPRECATION")
fun Context.verifyApk(file: File): String {
    require(hasApkSigningBlockV2OrV3(file)) { "Missing APK Signature Scheme v2/v3 block" }
    val pm = packageManager
    val me = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
    val next =
        checkNotNull(pm.getPackageArchiveInfo(file.path, PackageManager.GET_SIGNING_CERTIFICATES))
    require(next.packageName == packageName && next.longVersionCode > me.longVersionCode)
    val signers = checkNotNull(me.signingInfo).apkContentsSigners
    require(
        signers.isNotEmpty() &&
            signers.toSet() == checkNotNull(next.signingInfo).apkContentsSigners.toSet()
    )
    return checkNotNull(next.versionName)
}

class ReleaseCheck(c: Context, p: WorkerParameters) : CoroutineWorker(c, p) {
    override suspend fun doWork(): Result =
        withContext(Dispatchers.IO) {
            val c = applicationContext
            val conf = c.prefs.data.first()
            if (conf[checkApk] == false && !inputData.getBoolean("manual", false))
                return@withContext Result.success()
            val file = File(c.cacheDir, "update-$id.apk")
            try {
                val meta =
                    JSONObject(
                        fetch("https://api.github.com/repos/$REPO/releases/latest")
                            .bytes(512000)
                            .decodeToString()
                    )
                val tag = meta.getString("tag_name")
                val installed = c.packageManager.getPackageInfo(c.packageName, 0).versionName!!
                if (!newer(tag, installed)) {
                    File(c.cacheDir, "verified.apk").delete()
                    c.prefs.edit {
                        it[updateMessage] = "No newer stable release • " + java.time.LocalDate.now()
                        it.remove(updatePath)
                        it.remove(updateSha256)
                    }
                    return@withContext Result.success()
                }
                val assets = meta.getJSONArray("assets")
                val asset =
                    (0 until assets.length())
                        .map { assets.getJSONObject(it) }
                        .first { it.getString("name") == "AdShield.apk" }
                val link = asset.getString("browser_download_url")
                require(link == "https://github.com/$REPO/releases/download/$tag/AdShield.apk")
                val hash = MessageDigest.getInstance("SHA-256")
                fetch(link).use { input ->
                    java.security.DigestInputStream(input, hash).use { stream ->
                        file.outputStream().use { stream.copyBounded(it, 100000000) }
                    }
                }
                val hexDigest = hash.digest().joinToString("") { "%02x".format(it) }
                require("sha256:$hexDigest" == asset.getString("digest"))
                val version = c.verifyApk(file)
                require(tag == "v$version")
                val ready = File(c.cacheDir, "verified.apk")
                if (ready.exists()) ready.delete()
                check(file.renameTo(ready))
                c.prefs.edit {
                    it[updatePath] = ready.name
                    it[updateSha256] = hexDigest
                    it[updateMessage] = "Version $version • signature verified"
                }
                Result.success()
            } catch (e: IOException) {
                val existing = File(c.cacheDir, "verified.apk").exists()
                c.prefs.edit {
                    it[updateMessage] = "Couldn’t reach GitHub. Retry later."
                    if (!existing) {
                        it.remove(updatePath)
                        it.remove(updateSha256)
                    }
                }
                Result.failure()
            } catch (e: Exception) {
                File(c.cacheDir, "verified.apk").delete()
                c.prefs.edit {
                    it[updateMessage] = "Release verification failed. APK rejected."
                    it.remove(updatePath)
                    it.remove(updateSha256)
                }
                Result.failure()
            } finally {
                file.delete()
            }
        }
}
