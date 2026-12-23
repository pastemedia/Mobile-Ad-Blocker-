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

// Hostname validation stays enabled for both encrypted transports.
fun encrypted(network: Network, q: Question, mode: String): ByteArray {
    val data = q.bytes
    val answer =
        if (mode == "DoT") {
            network.socketFactory.createSocket().use { raw ->
                raw.connect(InetSocketAddress("1.1.1.1", 853), 3500)
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                (factory.createSocket(raw, "one.one.one.one", 853, true) as SSLSocket).use { socket
                    ->
                    socket.soTimeout = 4500
                    socket.sslParameters =
                        socket.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                    socket.startHandshake()
                    val out = DataOutputStream(socket.outputStream)
                    out.writeShort(data.size)
                    out.write(data)
                    out.flush()
                    val input = DataInputStream(socket.inputStream)
                    ByteArray(input.readUnsignedShort().also { require(it in 12..8144) }).also {
                        input.readFully(it)
                    }
                }
            }
        } else {
            val conn =
                network.openConnection(URL("https://1.1.1.1/dns-query"), Proxy.NO_PROXY)
                    as HttpsURLConnection
            try {
                conn.connectTimeout = 3500
                conn.readTimeout = 4500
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
    require(answer.size >= 12 && answer.word(0) == data.word(0) && answer.u(2) and 128 != 0)
    return answer
}

private const val REPO = "pastemedia/Mobile-Ad-Blocker-"

private fun fetch(url: String): InputStream {
    val c = URL(url).openConnection() as HttpsURLConnection
    c.setRequestProperty("User-Agent", "AdShield-Android")
    c.connectTimeout = 12000
    c.readTimeout = 30000
    return c.inputStream
}

@Suppress("DEPRECATION")
fun Context.verifyApk(file: File): String {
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
                    c.prefs.edit {
                        it[updateMessage] = "No newer stable release • " + java.time.LocalDate.now()
                        it.remove(updatePath)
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
                require(
                    "sha256:" + hash.digest().joinToString("") { "%02x".format(it) } ==
                        asset.getString("digest")
                )
                val version = c.verifyApk(file)
                require(tag == "v$version")
                val ready = File(c.cacheDir, "verified.apk")
                check(file.renameTo(ready))
                c.prefs.edit {
                    it[updatePath] = ready.name
                    it[updateMessage] = "Version $version • signature verified"
                }
                Result.success()
            } catch (e: Exception) {
                c.prefs.edit {
                    it[updateMessage] = "Could not verify a release. Retry later."
                    it.remove(updatePath)
                }
                Result.failure()
            } finally {
                file.delete()
            }
        }
}
