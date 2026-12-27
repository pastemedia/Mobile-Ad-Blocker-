package dev.adshield

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Environment
import android.os.ParcelFileDescriptor
import android.os.Process
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.system.Os
import android.system.OsConstants
import android.webkit.CookieManager
import android.webkit.WebStorage
import android.webkit.WebView
import androidx.datastore.preferences.core.edit
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.net.InetAddress
import java.net.Proxy
import java.net.URI
import java.net.URL
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID
import java.util.zip.ZipInputStream
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

enum class SandboxState {
    Downloading,
    Scanning,
    Verified,
    Review,
    Blocked,
    Released,
    Failed,
}

data class SandboxEntry(
    val id: String,
    val originalName: String,
    val source: String,
    val mimeType: String,
    val sizeBytes: Long,
    val createdAt: Long,
    val state: SandboxState,
    val level: RiskLevel,
    val sha256: String,
    val detectedFormat: String,
    val findings: List<String>,
    val releasedPath: String? = null,
    val releasedUri: String? = null,
) {
    val canReleaseSafely: Boolean
        get() = state == SandboxState.Verified

    val canReleaseWithOverride: Boolean
        get() = state == SandboxState.Review
}

fun sanitizeReleaseName(raw: String): String {
    val base = raw.trim().trimEnd('/', '\\').substringAfterLast('/').substringAfterLast('\\')
    val stripped =
        base
            .filter { ch ->
                ch.code >= 32 &&
                    ch !in charArrayOf('\u202E', '\u202D', '\u202A', '\u202B', '\u200F', '\u2067', ':', '*', '?', '"', '<', '>', '|')
            }
            .trim()
            .trimStart('.', ' ')
    return stripped.takeIf { it.isNotBlank() }?.take(160) ?: "download.bin"
}

internal fun parseDispositionFileName(disposition: String?): String? {
    if (disposition.isNullOrBlank()) return null
    val utf8Match =
        Regex("""filename\*\s*=\s*UTF-8''([^;\r\n]+)""", RegexOption.IGNORE_CASE)
            .find(disposition)
    if (utf8Match != null) {
        val decoded =
            runCatching { java.net.URLDecoder.decode(utf8Match.groupValues[1].trim('"', ' '), "UTF-8") }
                .getOrNull()
        if (!decoded.isNullOrBlank()) return sanitizeReleaseName(decoded)
    }
    val plainMatch =
        Regex("""filename\s*=\s*(?:"([^"]+)"|([^;\s]+))""", RegexOption.IGNORE_CASE)
            .find(disposition)
    if (plainMatch != null) {
        val candidate =
            plainMatch.groupValues[1].ifBlank { plainMatch.groupValues[2] }.trim('"', '\'', ' ')
        if (candidate.isNotBlank()) return sanitizeReleaseName(candidate)
    }
    return null
}

internal fun isUnexpectedHtmlForBinaryTarget(
    fileName: String,
    requestedMime: String,
    responseMime: String,
    headBytes: ByteArray,
    headLen: Int,
): Boolean {
    val ext = fileName.trim().lowercase().substringAfterLast('.', "")
    val expectedBinaryExts =
        setOf(
            "pdf",
            "apk",
            "xapk",
            "apks",
            "aab",
            "zip",
            "rar",
            "7z",
            "tar",
            "gz",
            "docx",
            "xlsx",
            "pptx",
            "odt",
            "epub",
            "png",
            "jpg",
            "jpeg",
            "webp",
            "gif",
            "mp3",
            "mp4",
            "dmg",
            "exe",
            "msi",
        )
    val expectedBinaryMime =
        requestedMime.lowercase().let {
            it.startsWith("application/pdf") ||
                it.startsWith("application/zip") ||
                it.startsWith("application/vnd.android.package-archive") ||
                it.startsWith("application/vnd.openxmlformats") ||
                it.startsWith("image/") ||
                it.startsWith("audio/") ||
                it.startsWith("video/")
        }
    if (ext !in expectedBinaryExts && !expectedBinaryMime) return false
    val normResp = responseMime.substringBefore(';').trim().lowercase()
    if (normResp == "text/html" || normResp == "application/xhtml+xml") return true
    if (headLen > 0) {
        val prefix =
            String(headBytes, 0, minOf(headLen, 512), Charsets.ISO_8859_1).trimStart().lowercase()
        if (prefix.startsWith("<!doctype html") || prefix.startsWith("<html")) return true
    }
    return false
}

internal fun shouldForwardFirstPartyCookies(initialHost: String, hopHost: String): Boolean =
    initialHost.isNotBlank() && hopHost.isNotBlank() && initialHost.equals(hopHost, ignoreCase = true)

internal fun describeTransferFailure(e: Throwable): String {
    val msg = e.message.orEmpty()
    return when {
        msg.contains("Response too large", ignoreCase = true) ->
            "File exceeds the 150 MB scan limit."
        msg.startsWith("HTTP ") ->
            "Server returned $msg (the link may require login or is unavailable)."
        e is java.net.UnknownHostException || msg.contains("Unresolvable host", ignoreCase = true) ->
            "Could not resolve website address (check connection or domain)."
        e is java.net.SocketTimeoutException ->
            "Connection timed out while transferring file."
        e is javax.net.ssl.SSLException ->
            "HTTPS/TLS certificate check failed."
        msg.contains("private or local", ignoreCase = true) ->
            "Blocked transfer targeting a private or local network address."
        msg.contains("Too many redirects", ignoreCase = true) ->
            "Blocked download exceeding 5 redirect hops."
        msg.contains("Refusing internal", ignoreCase = true) ||
            msg.contains("Only regular files", ignoreCase = true) ->
            "Blocked unsafe file descriptor."
        else -> "Transfer could not be completed (${msg.ifBlank { e.javaClass.simpleName }})."
    }
}

fun formatBytes(bytes: Long): String =
    when {
        bytes <= 0L -> "0 B"
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> "%.1f KB".format(Locale.US, bytes / 1024.0)
        bytes < 1024L * 1024L * 1024L -> "%.1f MB".format(Locale.US, bytes / (1024.0 * 1024.0))
        else -> "%.2f GB".format(Locale.US, bytes / (1024.0 * 1024.0 * 1024.0))
    }

internal fun isPermittedExternalStat(fdUid: Int, appUid: Int, isReg: Boolean, isFifo: Boolean): Boolean =
    fdUid != appUid && (isReg || isFifo)

/**
 * Prevents confused-deputy exfiltration of AdShield's own /data/data/dev.adshield files
 * via file:// URIs or symlinked ContentProvider ParcelFileDescriptors while permitting
 * regular local files and external cloud SAF pipe streams (Google Drive / OneDrive).
 */
fun openExternalContentStream(context: Context, uri: Uri): InputStream {
    require(uri.scheme == "content") { "Only content:// URIs are permitted" }
    val pfd =
        checkNotNull(context.contentResolver.openFileDescriptor(uri, "r")) {
            "Unable to open file descriptor"
        }
    var ok = false
    try {
        val st = Os.fstat(pfd.fileDescriptor)
        require(st.st_uid != Process.myUid()) {
            "Refusing internal application file descriptor"
        }
        require(
            isPermittedExternalStat(
                fdUid = st.st_uid,
                appUid = Process.myUid(),
                isReg = OsConstants.S_ISREG(st.st_mode),
                isFifo = OsConstants.S_ISFIFO(st.st_mode),
            )
        ) {
            "Only regular files or external cloud streams can be imported"
        }
        ok = true
        return ParcelFileDescriptor.AutoCloseInputStream(pfd)
    } finally {
        if (!ok) runCatching { pfd.close() }
    }
}

private fun verifyPublicResolvedAddresses(host: String) {
    require(!isPrivateOrLocalHost(host)) { "Private or local host blocked" }
    val addresses = InetAddress.getAllByName(host)
    require(addresses.isNotEmpty()) { "Unresolvable host" }
    for (addr in addresses) {
        require(
            !addr.isLoopbackAddress &&
                !addr.isLinkLocalAddress &&
                !addr.isSiteLocalAddress &&
                !addr.isAnyLocalAddress &&
                !addr.isMulticastAddress &&
                !isPrivateOrLocalHost(addr.hostAddress.orEmpty())
        ) {
            "Resolved to private or local address"
        }
    }
}

object SandboxStore {
    private val lock = Any()
    private var loaded = false
    private val _entries = MutableStateFlow<List<SandboxEntry>>(emptyList())
    val entries: StateFlow<List<SandboxEntry>> = _entries

    private fun dir(context: Context): File =
        File(context.filesDir, "sandbox").apply { if (!exists()) mkdirs() }

    private fun quarantineFile(context: Context, id: String): File =
        File(dir(context), "$id.quarantine")

    private fun indexFile(context: Context): File = File(dir(context), "index.json")

    fun ensureLoaded(context: Context) {
        synchronized(lock) {
            if (loaded) return
            loaded = true
            val idx = indexFile(context)
            if (!idx.exists()) {
                _entries.value = emptyList()
                return
            }
            val parsed =
                runCatching {
                        val arr = JSONArray(idx.readText())
                        (0 until arr.length()).map { i ->
                            val o = arr.getJSONObject(i)
                            val findingsJson = o.optJSONArray("findings") ?: JSONArray()
                            SandboxEntry(
                                id = o.getString("id"),
                                originalName = o.getString("originalName"),
                                source = o.optString("source", "Local"),
                                mimeType = o.optString("mimeType", "application/octet-stream"),
                                sizeBytes = o.optLong("sizeBytes", 0L),
                                createdAt = o.optLong("createdAt", 0L),
                                state =
                                    runCatching { SandboxState.valueOf(o.getString("state")) }
                                        .getOrDefault(SandboxState.Failed),
                                level =
                                    runCatching { RiskLevel.valueOf(o.optString("level", "Clean")) }
                                        .getOrDefault(RiskLevel.Clean),
                                sha256 = o.optString("sha256", ""),
                                detectedFormat = o.optString("detectedFormat", "DATA"),
                                findings =
                                    (0 until findingsJson.length()).map { findingsJson.getString(it) },
                                releasedPath = o.optString("releasedPath", "").takeIf { it.isNotEmpty() },
                                releasedUri = o.optString("releasedUri", "").takeIf { it.isNotEmpty() },
                            )
                        }
                    }
                    .getOrDefault(emptyList())
            _entries.value = parsed.sortedByDescending { it.createdAt }
        }
    }

    private fun persistLocked(context: Context, list: List<SandboxEntry>) {
        val sorted = list.sortedByDescending { it.createdAt }.take(100)
        val arr = JSONArray()
        for (e in sorted) {
            arr.put(
                JSONObject().apply {
                    put("id", e.id)
                    put("originalName", e.originalName)
                    put("source", e.source)
                    put("mimeType", e.mimeType)
                    put("sizeBytes", e.sizeBytes)
                    put("createdAt", e.createdAt)
                    put("state", e.state.name)
                    put("level", e.level.name)
                    put("sha256", e.sha256)
                    put("detectedFormat", e.detectedFormat)
                    put("findings", JSONArray(e.findings))
                    if (e.releasedPath != null) put("releasedPath", e.releasedPath)
                    if (e.releasedUri != null) put("releasedUri", e.releasedUri)
                }
            )
        }
        val tmp = File(dir(context), "index.tmp")
        tmp.writeText(arr.toString())
        val dest = indexFile(context)
        if (dest.exists()) dest.delete()
        tmp.renameTo(dest)
        _entries.value = sorted
    }

    private fun activeUnfinishedCountLocked(): Int =
        _entries.value.count {
            it.state != SandboxState.Released && it.state != SandboxState.Failed
        }

    private fun upsert(context: Context, entry: SandboxEntry) {
        synchronized(lock) {
            ensureLoaded(context)
            val next = _entries.value.filterNot { it.id == entry.id } + entry
            persistLocked(context, next)
        }
    }

    private suspend fun loadThreatFilter(context: Context): Filter? =
        withContext(Dispatchers.IO) {
            runCatching {
                    val p = context.prefs.data.first()
                    Filter(context.cachedFeed("threat"), p[allowed].orEmpty(), p[denied].orEmpty())
                }
                .getOrNull()
        }

    suspend fun downloadToSandbox(
        context: Context,
        url: String,
        suggestedName: String?,
        mimeType: String?,
        initialCookie: String? = null,
        userAgent: String? = null,
        referer: String? = null,
    ): SandboxEntry =
        withContext(Dispatchers.IO) {
            val appCtx = context.applicationContext
            ensureLoaded(appCtx)
            val id = UUID.randomUUID().toString()
            val fallbackName =
                suggestedName?.takeIf { it.isNotBlank() }
                    ?: Uri.parse(url).lastPathSegment?.takeIf { it.isNotBlank() }
                    ?: "download.bin"
            val mime = mimeType?.takeIf { it.isNotBlank() } ?: "application/octet-stream"
            val now = System.currentTimeMillis()

            val overLimit = synchronized(lock) { activeUnfinishedCountLocked() >= 25 }
            if (overLimit) {
                return@withContext SandboxEntry(
                    id = id,
                    originalName = fallbackName,
                    source = url.take(120),
                    mimeType = mime,
                    sizeBytes = 0L,
                    createdAt = now,
                    state = SandboxState.Failed,
                    level = RiskLevel.Medium,
                    sha256 = "",
                    detectedFormat = "NONE",
                    findings = listOf("Sandbox queue full (25 items). Release or delete existing items first."),
                )
            }

            if (!safeWebUrl(url)) {
                val rejected =
                    SandboxEntry(
                        id = id,
                        originalName = fallbackName,
                        source = url.take(120),
                        mimeType = mime,
                        sizeBytes = 0L,
                        createdAt = now,
                        state = SandboxState.Failed,
                        level = RiskLevel.High,
                        sha256 = "",
                        detectedFormat = "NONE",
                        findings =
                            listOf("Blocked non-HTTPS or local/private network download URL."),
                    )
                upsert(appCtx, rejected)
                return@withContext rejected
            }

            val initialHost = runCatching { URI(url).host?.lowercase() }.getOrNull().orEmpty()
            val initial =
                SandboxEntry(
                    id = id,
                    originalName = fallbackName,
                    source = Uri.parse(url).host.orEmpty(),
                    mimeType = mime,
                    sizeBytes = 0L,
                    createdAt = now,
                    state = SandboxState.Downloading,
                    level = RiskLevel.Clean,
                    sha256 = "",
                    detectedFormat = "PENDING",
                    findings = emptyList(),
                )
            upsert(appCtx, initial)

            val threatFilter = loadThreatFilter(appCtx)
            val hopChecks = mutableListOf<PhishingAssessment>()
            val qFile = quarantineFile(appCtx, id)

            try {
                var currentUrl = url
                var downloaded = false
                var resolvedName = fallbackName
                var responseContentType = ""
                for (hop in 0..5) {
                    if (!safeWebUrl(currentUrl)) {
                        qFile.delete()
                        val blocked =
                            initial.copy(
                                state = SandboxState.Blocked,
                                level = RiskLevel.High,
                                findings =
                                    listOf(
                                        "Redirected to an insecure or private/local network address."
                                    ),
                            )
                        upsert(appCtx, blocked)
                        return@withContext blocked
                    }
                    val verdict = assessPhishing(currentUrl, threatFilter)
                    hopChecks.add(verdict)
                    if (verdict.level == RiskLevel.High) {
                        qFile.delete()
                        val blocked =
                            initial.copy(
                                state = SandboxState.Blocked,
                                level = RiskLevel.High,
                                findings =
                                    listOf("Download blocked before connecting to '${verdict.host}':") +
                                        verdict.reasons,
                            )
                        upsert(appCtx, blocked)
                        return@withContext blocked
                    }
                    val hopHost = checkNotNull(URI(currentUrl).host)
                    verifyPublicResolvedAddresses(hopHost)

                    val conn =
                        URL(currentUrl).openConnection(Proxy.NO_PROXY) as HttpsURLConnection
                    try {
                        conn.connectTimeout = 12000
                        conn.readTimeout = 25000
                        conn.instanceFollowRedirects = false
                        conn.setRequestProperty(
                            "User-Agent",
                            userAgent?.takeIf { it.isNotBlank() } ?: "AdShield-Sandbox",
                        )
                        if (shouldForwardFirstPartyCookies(initialHost, hopHost)) {
                            if (!initialCookie.isNullOrBlank()) {
                                conn.setRequestProperty("Cookie", initialCookie)
                            }
                            if (!referer.isNullOrBlank() && safeWebUrl(referer)) {
                                conn.setRequestProperty("Referer", referer)
                            }
                        }
                        val code = conn.responseCode
                        if (code in setOf(301, 302, 303, 307, 308)) {
                            require(hop < 5) { "Too many redirects" }
                            val location =
                                checkNotNull(conn.getHeaderField("Location")) {
                                    "Missing redirect Location"
                                }
                            currentUrl = URI(currentUrl).resolve(location).toString()
                            continue
                        }
                        require(code in 200..299) { "HTTP $code" }
                        responseContentType = conn.contentType.orEmpty()
                        parseDispositionFileName(conn.getHeaderField("Content-Disposition"))?.let {
                            resolvedName = it
                        }
                        conn.inputStream.use { input ->
                            qFile.outputStream().use { out ->
                                input.copyBounded(out, 150_000_000)
                            }
                        }
                        downloaded = true
                        break
                    } finally {
                        conn.disconnect()
                    }
                }
                check(downloaded) { "Download did not complete" }

                val headBuf = ByteArray(512)
                val headRead =
                    qFile.inputStream().use { ins -> ins.read(headBuf).coerceAtLeast(0) }
                val unexpectedHtml =
                    isUnexpectedHtmlForBinaryTarget(
                        fileName = resolvedName,
                        requestedMime = mime,
                        responseMime = responseContentType,
                        headBytes = headBuf,
                        headLen = headRead,
                    )

                upsert(
                    appCtx,
                    initial.copy(
                        originalName = resolvedName,
                        sizeBytes = qFile.length(),
                        state = SandboxState.Scanning,
                    ),
                )
                val report = scanFile(qFile, resolvedName, threatFilter)
                val urlReasons = hopChecks.flatMap { it.reasons }
                val htmlWarning =
                    if (unexpectedHtml)
                        listOf(
                            "Website returned an HTML web page instead of '$resolvedName' (a login session or confirmation step may be required)."
                        )
                    else emptyList()
                val worstUrlLevel =
                    hopChecks.maxOfOrNull { it.level } ?: RiskLevel.Clean
                val mergedFindings = (htmlWarning + urlReasons + report.findings).distinct()
                val finalLevel =
                    maxOf(
                        worstUrlLevel,
                        maxOf(
                            report.level,
                            if (unexpectedHtml) RiskLevel.Medium else RiskLevel.Clean,
                        ),
                    )
                val finalState =
                    when (finalLevel) {
                        RiskLevel.High -> SandboxState.Blocked
                        RiskLevel.Medium -> SandboxState.Review
                        RiskLevel.Clean -> SandboxState.Verified
                    }
                val finalMime =
                    responseContentType
                        .substringBefore(';')
                        .trim()
                        .takeIf { it.isNotBlank() && !unexpectedHtml }
                        ?: mime
                val completed =
                    initial.copy(
                        originalName = resolvedName,
                        mimeType = finalMime,
                        sizeBytes = report.sizeBytes,
                        state = finalState,
                        level = finalLevel,
                        sha256 = report.sha256,
                        detectedFormat = if (unexpectedHtml && report.detectedFormat == "DATA") "HTML" else report.detectedFormat,
                        findings = mergedFindings,
                    )
                upsert(appCtx, completed)
                completed
            } catch (e: Exception) {
                qFile.delete()
                val failed =
                    initial.copy(
                        state = SandboxState.Failed,
                        findings = listOf(describeTransferFailure(e)),
                    )
                upsert(appCtx, failed)
                failed
            }
        }

    suspend fun importUriToSandbox(context: Context, uri: Uri): SandboxEntry =
        withContext(Dispatchers.IO) {
            val appCtx = context.applicationContext
            ensureLoaded(appCtx)
            val id = UUID.randomUUID().toString()
            val now = System.currentTimeMillis()

            if (uri.scheme != "content") {
                val rejected =
                    SandboxEntry(
                        id = id,
                        originalName = "rejected_uri",
                        source = "External intent",
                        mimeType = "application/octet-stream",
                        sizeBytes = 0L,
                        createdAt = now,
                        state = SandboxState.Failed,
                        level = RiskLevel.High,
                        sha256 = "",
                        detectedFormat = "NONE",
                        findings = listOf("Blocked unsafe non-content:// URI."),
                    )
                upsert(appCtx, rejected)
                return@withContext rejected
            }

            val overLimit = synchronized(lock) { activeUnfinishedCountLocked() >= 25 }
            if (overLimit) {
                return@withContext SandboxEntry(
                    id = id,
                    originalName = "queue_full",
                    source = "Imported file",
                    mimeType = "application/octet-stream",
                    sizeBytes = 0L,
                    createdAt = now,
                    state = SandboxState.Failed,
                    level = RiskLevel.Medium,
                    sha256 = "",
                    detectedFormat = "NONE",
                    findings = listOf("Sandbox queue full (25 items). Release or delete existing items first."),
                )
            }

            val cr = appCtx.contentResolver
            var displayName = "imported.bin"
            runCatching {
                cr.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                    if (c.moveToFirst()) {
                        val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (idx >= 0 && !c.isNull(idx)) {
                            displayName = c.getString(idx)
                        }
                    }
                }
            }
            val mime = cr.getType(uri) ?: "application/octet-stream"
            val qFile = quarantineFile(appCtx, id)

            val staging =
                SandboxEntry(
                    id = id,
                    originalName = displayName,
                    source = "Imported file",
                    mimeType = mime,
                    sizeBytes = 0L,
                    createdAt = now,
                    state = SandboxState.Scanning,
                    level = RiskLevel.Clean,
                    sha256 = "",
                    detectedFormat = "PENDING",
                    findings = emptyList(),
                )
            upsert(appCtx, staging)

            try {
                openExternalContentStream(appCtx, uri).use { input ->
                    qFile.outputStream().use { out -> input.copyBounded(out, 150_000_000) }
                }
                val threatFilter = loadThreatFilter(appCtx)
                val report = scanFile(qFile, displayName, threatFilter)
                val finalState =
                    when (report.level) {
                        RiskLevel.High -> SandboxState.Blocked
                        RiskLevel.Medium -> SandboxState.Review
                        RiskLevel.Clean -> SandboxState.Verified
                    }
                val scanned =
                    staging.copy(
                        sizeBytes = report.sizeBytes,
                        state = finalState,
                        level = report.level,
                        sha256 = report.sha256,
                        detectedFormat = report.detectedFormat,
                        findings = report.findings,
                    )
                upsert(appCtx, scanned)
                scanned
            } catch (e: Exception) {
                qFile.delete()
                val failed =
                    staging.copy(
                        state = SandboxState.Failed,
                        findings = listOf(describeTransferFailure(e)),
                    )
                upsert(appCtx, failed)
                failed
            }
        }

    suspend fun stageEicarSelfTest(context: Context): SandboxEntry =
        withContext(Dispatchers.IO) {
            val appCtx = context.applicationContext
            ensureLoaded(appCtx)
            val id = UUID.randomUUID().toString()
            val qFile = quarantineFile(appCtx, id)
            qFile.writeBytes(buildEicarBytes())
            val report = scanFile(qFile, "eicar_antivirus_test.com", null)
            val entry =
                SandboxEntry(
                    id = id,
                    originalName = "eicar_antivirus_test.com",
                    source = "Built-in EICAR self-test",
                    mimeType = "application/octet-stream",
                    sizeBytes = report.sizeBytes,
                    createdAt = System.currentTimeMillis(),
                    state = SandboxState.Blocked,
                    level = report.level,
                    sha256 = report.sha256,
                    detectedFormat = report.detectedFormat,
                    findings = report.findings,
                )
            upsert(appCtx, entry)
            entry
        }

    private fun verifyQuarantineHash(qFile: File, expectedSha256: String) {
        require(qFile.exists() && expectedSha256.isNotEmpty()) { "Quarantined payload missing" }
        val hash = MessageDigest.getInstance("SHA-256")
        qFile.inputStream().use { input ->
            val buf = ByteArray(16384)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                hash.update(buf, 0, n)
            }
        }
        val actual = hash.digest().joinToString("") { "%02x".format(it) }
        require(actual == expectedSha256) { "Integrity mismatch before release" }
    }

    suspend fun releaseToDownloads(
        context: Context,
        id: String,
        allowMediumOverride: Boolean = false,
    ): String =
        withContext(Dispatchers.IO) {
            val appCtx = context.applicationContext
            ensureLoaded(appCtx)
            val entry =
                checkNotNull(_entries.value.firstOrNull { it.id == id }) { "Entry not found" }
            require(
                entry.state == SandboxState.Verified ||
                    (entry.state == SandboxState.Review && allowMediumOverride)
            ) {
                "Blocked threats cannot be released from quarantine"
            }
            val qFile = quarantineFile(appCtx, id)
            verifyQuarantineHash(qFile, entry.sha256)

            val cleanName = sanitizeReleaseName(entry.originalName)
            val resolver = appCtx.contentResolver
            val values =
                ContentValues().apply {
                    put(MediaStore.MediaColumns.DISPLAY_NAME, cleanName)
                    put(MediaStore.MediaColumns.MIME_TYPE, entry.mimeType)
                    put(
                        MediaStore.MediaColumns.RELATIVE_PATH,
                        Environment.DIRECTORY_DOWNLOADS + "/AdShield",
                    )
                    put(MediaStore.MediaColumns.IS_PENDING, 1)
                }
            val destUri =
                checkNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)) {
                    "Could not create Downloads entry"
                }
            try {
                checkNotNull(resolver.openOutputStream(destUri, "wt")).use { out ->
                    qFile.inputStream().use { it.copyTo(out) }
                }
                val doneValues =
                    ContentValues().apply { put(MediaStore.MediaColumns.IS_PENDING, 0) }
                resolver.update(destUri, doneValues, null, null)
            } catch (e: Exception) {
                runCatching { resolver.delete(destUri, null, null) }
                throw e
            }

            qFile.delete()
            val location = "Downloads/AdShield/$cleanName"
            upsert(
                appCtx,
                entry.copy(
                    state = SandboxState.Released,
                    releasedPath = location,
                    releasedUri = destUri.toString(),
                ),
            )
            location
        }

    suspend fun releaseToCustomUri(
        context: Context,
        id: String,
        targetUri: Uri,
        allowMediumOverride: Boolean = false,
    ) =
        withContext(Dispatchers.IO) {
            val appCtx = context.applicationContext
            ensureLoaded(appCtx)
            val entry =
                checkNotNull(_entries.value.firstOrNull { it.id == id }) { "Entry not found" }
            require(
                entry.state == SandboxState.Verified ||
                    (entry.state == SandboxState.Review && allowMediumOverride)
            ) {
                "Blocked threats cannot be released from quarantine"
            }
            val qFile = quarantineFile(appCtx, id)
            verifyQuarantineHash(qFile, entry.sha256)
            checkNotNull(appCtx.contentResolver.openOutputStream(targetUri, "wt")).use { out ->
                qFile.inputStream().use { it.copyTo(out) }
            }
            qFile.delete()
            upsert(
                appCtx,
                entry.copy(
                    state = SandboxState.Released,
                    releasedPath = sanitizeReleaseName(entry.originalName),
                    releasedUri = targetUri.toString(),
                ),
            )
        }

    fun deleteEntry(context: Context, id: String) {
        val appCtx = context.applicationContext
        synchronized(lock) {
            ensureLoaded(appCtx)
            quarantineFile(appCtx, id).delete()
            val next = _entries.value.filterNot { it.id == id }
            persistLocked(appCtx, next)
        }
    }

    fun clearFinishedEntries(context: Context): Long {
        val appCtx = context.applicationContext
        var freed = 0L
        synchronized(lock) {
            ensureLoaded(appCtx)
            val keep =
                _entries.value.filter {
                    it.state != SandboxState.Released && it.state != SandboxState.Failed
                }
            val activeIds = keep.map { "${it.id}.quarantine" }.toSet()
            dir(appCtx).listFiles()?.forEach { f ->
                if (
                    f.name.endsWith(".quarantine") &&
                        f.name !in activeIds &&
                        !Files.isSymbolicLink(f.toPath())
                ) {
                    freed += f.length()
                    f.delete()
                }
            }
            persistLocked(appCtx, keep)
        }
        return freed
    }
}

// --- Non-Destructive Android Optimization, Update Remains & Uninstall Remains Engine ---

enum class RemainsKind(val label: String) {
    Update("Update remain"),
    Uninstall("Uninstall remain"),
    Junk("Cache / temp"),
}

data class ApkManifestInfo(
    val packageName: String,
    val versionCode: Long,
    val versionName: String?,
)

data class CacheCategory(
    val key: String,
    val title: String,
    val description: String,
    val bytes: Long,
    val defaultSelected: Boolean,
    val badge: String? = null,
    val itemCount: Int = 0,
)

data class FolderJunkItem(
    val uri: Uri,
    val name: String,
    val sizeBytes: Long,
    val reason: String,
    val defaultSelected: Boolean,
    val kind: RemainsKind = RemainsKind.Junk,
    val isDirectory: Boolean = false,
)

data class CleanupRunSummary(
    val freedBytes: Long,
    val prunedGhostApps: Int,
)

private fun u16le(b: ByteArray, o: Int): Int =
    (b[o].toInt() and 0xFF) or ((b[o + 1].toInt() and 0xFF) shl 8)

private fun s32le(b: ByteArray, o: Int): Int =
    (b[o].toInt() and 0xFF) or
        ((b[o + 1].toInt() and 0xFF) shl 8) or
        ((b[o + 2].toInt() and 0xFF) shl 16) or
        ((b[o + 3].toInt() and 0xFF) shl 24)

/**
 * Lightweight pure-Kotlin parser for compiled Android binary XML (AXML) inside APK streams.
 * Extracts <manifest package="..." android:versionCode="..." android:versionName="..."> without
 * copying multi-hundred-MB APK files to disk.
 */
internal fun parseBinaryManifestMetadata(axml: ByteArray): ApkManifestInfo? {
    if (axml.size < 16 || u16le(axml, 0) != 0x0003) return null
    var pos = u16le(axml, 2)
    if (pos !in 8..axml.size) return null

    var strings: Array<String?> = emptyArray()
    var resIds = IntArray(0)

    while (pos + 8 <= axml.size) {
        val chunkType = u16le(axml, pos)
        val headerSize = u16le(axml, pos + 2)
        val chunkSize = s32le(axml, pos + 4)
        if (chunkSize < 8 || headerSize < 8 || pos + chunkSize > axml.size) break

        when (chunkType) {
            0x0001 -> { // RES_STRING_POOL_TYPE
                if (pos + 28 <= axml.size) {
                    val strCount = s32le(axml, pos + 8)
                    val flags = s32le(axml, pos + 16)
                    val utf8 = (flags and 0x100) != 0
                    val stringsStart = pos + s32le(axml, pos + 20)
                    val offsetsBase = pos + headerSize
                    if (
                        strCount in 1..65535 &&
                            stringsStart in pos..(pos + chunkSize) &&
                            offsetsBase + strCount * 4 <= pos + chunkSize
                    ) {
                        strings =
                            Array(strCount) { i ->
                                val rel = s32le(axml, offsetsBase + i * 4)
                                val p = stringsStart + rel
                                if (rel < 0 || p < stringsStart || p >= pos + chunkSize) null
                                else if (utf8) {
                                    var cur = p
                                    if (cur >= pos + chunkSize) null
                                    else {
                                        val b0 = axml[cur++].toInt() and 0xFF
                                        if ((b0 and 0x80) != 0) cur++
                                        if (cur >= pos + chunkSize) null
                                        else {
                                            val l0 = axml[cur++].toInt() and 0xFF
                                            val byteLen =
                                                if ((l0 and 0x80) != 0) {
                                                    if (cur >= pos + chunkSize) -1
                                                    else ((l0 and 0x7F) shl 8) or (axml[cur++].toInt() and 0xFF)
                                                } else l0
                                            if (byteLen < 0 || cur + byteLen > pos + chunkSize) null
                                            else String(axml, cur, byteLen, Charsets.UTF_8)
                                        }
                                    }
                                } else {
                                    if (p + 2 > pos + chunkSize) null
                                    else {
                                        var cur = p
                                        val u0 = u16le(axml, cur)
                                        cur += 2
                                        val charLen =
                                            if ((u0 and 0x8000) != 0) {
                                                if (cur + 2 > pos + chunkSize) -1
                                                else {
                                                    val u1 = u16le(axml, cur)
                                                    cur += 2
                                                    ((u0 and 0x7FFF) shl 16) or u1
                                                }
                                            } else u0
                                        val byteLen = charLen * 2
                                        if (charLen < 0 || byteLen < 0 || cur + byteLen > pos + chunkSize) null
                                        else String(axml, cur, byteLen, Charsets.UTF_16LE)
                                    }
                                }
                            }
                    }
                }
            }
            0x0180 -> { // RES_XML_RESOURCE_MAP_TYPE
                val count = (chunkSize - headerSize) / 4
                if (count in 1..65535 && pos + headerSize + count * 4 <= pos + chunkSize) {
                    resIds = IntArray(count) { i -> s32le(axml, pos + headerSize + i * 4) }
                }
            }
            0x0102 -> { // RES_XML_START_ELEMENT_TYPE
                val ext = pos + headerSize
                if (ext + 16 <= pos + chunkSize) {
                    val nameIdx = s32le(axml, ext + 4)
                    val elemName = strings.getOrNull(nameIdx)
                    if (elemName == "manifest") {
                        val attrStart = u16le(axml, ext + 8)
                        val attrSize = u16le(axml, ext + 10)
                        val attrCount = minOf(u16le(axml, ext + 12), 128)
                        if (attrSize >= 20) {
                            var pkg: String? = null
                            var verLow = 0L
                            var verHigh = 0L
                            var verName: String? = null
                            for (k in 0 until attrCount) {
                                val a = ext + attrStart + k * attrSize
                                if (a + 20 > pos + chunkSize) break
                                val attrNameIdx = s32le(axml, a + 4)
                                val rawValIdx = s32le(axml, a + 8)
                                val dataType = axml[a + 15].toInt() and 0xFF
                                val data = s32le(axml, a + 16)
                                val attrName = strings.getOrNull(attrNameIdx).orEmpty()
                                val resId =
                                    if (attrNameIdx in resIds.indices) resIds[attrNameIdx] else 0
                                val strVal =
                                    strings.getOrNull(rawValIdx)
                                        ?: if (dataType == 0x03) strings.getOrNull(data) else null
                                when {
                                    attrName == "package" && !strVal.isNullOrBlank() ->
                                        pkg = strVal
                                    (resId == 0x0101021b || attrName == "versionCode") &&
                                        dataType in 0x10..0x11 ->
                                        verLow = data.toLong() and 0xFFFF_FFFFL
                                    (resId == 0x01010577 || attrName == "versionCodeMajor") &&
                                        dataType in 0x10..0x11 ->
                                        verHigh = data.toLong() and 0xFFFF_FFFFL
                                    (resId == 0x0101021c || attrName == "versionName") &&
                                        !strVal.isNullOrBlank() ->
                                        verName = strVal
                                }
                            }
                            if (!pkg.isNullOrBlank()) {
                                return ApkManifestInfo(pkg, (verHigh shl 32) or verLow, verName)
                            }
                        }
                        return null
                    }
                }
            }
        }
        pos += chunkSize
    }
    return null
}

internal fun extractApkManifestFromStream(input: InputStream): ApkManifestInfo? =
    runCatching {
            ZipInputStream(input.buffered()).use { zis ->
                var entries = 0
                while (entries < 256) {
                    val entry = zis.nextEntry ?: break
                    entries++
                    if (entry.name == "AndroidManifest.xml") {
                        val out = ByteArrayOutputStream(16384)
                        zis.copyBounded(out, 524_288)
                        return@use parseBinaryManifestMetadata(out.toByteArray())
                    }
                    zis.closeEntry()
                }
                null
            }
        }
        .getOrNull()

private val packageDirRegex =
    Regex(
        """^(?:com|org|net|io|dev|in|co|me|app|tv|ai|edu|gov)\.[a-z0-9_]+(?:\.[a-z0-9_]+)+$""",
        RegexOption.IGNORE_CASE,
    )

private val otaArchiveRegex =
    Regex(
        """(?:^|[-_.])(ota|ota_update|incremental_ota|full_ota|firmware_update|system_update)(?:[-_.]|$)""",
        RegexOption.IGNORE_CASE,
    )

internal fun looksLikeAndroidPackageDir(name: String): Boolean {
    val clean = name.trim()
    return clean.length in 7..160 &&
        !clean.equals("dev.adshield", ignoreCase = true) &&
        packageDirRegex.matches(clean)
}

internal fun isDisposableCacheEntryName(name: String): Boolean {
    val lower = name.trim().lowercase()
    if (
        lower in setOf(".nomedia", "thumbs.db", ".ds_store", "desktop.ini") ||
            lower.startsWith(".thumbdata")
    ) {
        return true
    }
    val ext = lower.substringAfterLast('.', "")
    return ext in setOf("tmp", "temp", "cache", "exo", "log", "cnt", "part", "crdownload")
}

internal fun classifyApkRemain(
    manifest: ApkManifestInfo,
    installedVersions: Map<String, Long>,
    ageMinutes: Long,
): Triple<String, Boolean, RemainsKind>? {
    val pkg = manifest.packageName
    val installedVer = installedVersions[pkg]
    return if (installedVer != null) {
        // Never touch a newer pending update APK or a freshly downloaded (<1h) installer!
        if (ageMinutes < 60L || manifest.versionCode <= 0L || manifest.versionCode > installedVer) {
            null
        } else {
            val verLabel = manifest.versionName ?: manifest.versionCode.toString()
            val status =
                if (manifest.versionCode < installedVer) "older update v$verLabel"
                else "already installed v$verLabel"
            Triple(
                "Superseded app update APK ($pkg • $status)",
                true,
                RemainsKind.Update,
            )
        }
    } else if (ageMinutes >= 1440L) {
        val verLabel = manifest.versionName?.let { " v$it" }.orEmpty()
        Triple(
            "Leftover installer APK from uninstalled app ($pkg$verLabel — review before deleting)",
            false,
            RemainsKind.Uninstall,
        )
    } else {
        null
    }
}

internal fun classifyUninstalledPackageFolder(
    folderName: String,
    installedLowerPackages: Set<String>,
    ageMinutes: Long,
    fileCount: Int,
    allFilesDisposableCache: Boolean,
): Triple<String, Boolean, RemainsKind>? {
    val trimmed = folderName.trim()
    val lower = trimmed.lowercase()
    if (looksLikeAndroidPackageDir(trimmed)) {
        if (lower in installedLowerPackages || ageMinutes < 1440L) return null
        return if (fileCount == 0 || allFilesDisposableCache) {
            Triple(
                "Uninstalled app leftover folder ($trimmed • empty/cache remain)",
                true,
                RemainsKind.Uninstall,
            )
        } else {
            Triple(
                "Uninstalled app leftover folder ($trimmed • $fileCount file(s), review before deleting)",
                false,
                RemainsKind.Uninstall,
            )
        }
    }
    if (
        fileCount == 0 &&
            ageMinutes >= 1440L &&
            lower in setOf("cache", "temp", "tmp", ".thumbnails", "crash", "logs", "oat")
    ) {
        return Triple(
            "Empty leftover '$trimmed' skeleton directory",
            true,
            RemainsKind.Junk,
        )
    }
    return null
}

internal fun classifyRemainOrSafeJunk(
    name: String,
    sizeBytes: Long,
    lastModifiedMs: Long,
    nowMs: Long = System.currentTimeMillis(),
): Triple<String, Boolean, RemainsKind>? {
    val trimmed = name.trim()
    val lower = trimmed.lowercase()
    if (lower in setOf("thumbs.db", ".ds_store", "desktop.ini")) {
        return Triple("OS folder thumbnail/metadata cache", true, RemainsKind.Junk)
    }
    val ageMinutes = if (lastModifiedMs > 0L) (nowMs - lastModifiedMs) / 60_000L else 120L

    // System & OTA update staging remains
    if (
        ageMinutes >= 60L &&
            (lower.endsWith(".ota.tmp") ||
                lower == "payload_properties.txt" ||
                lower == "care_map.pb" ||
                lower == "care_map.txt" ||
                (otaArchiveRegex.containsMatchIn(lower) &&
                    (lower.endsWith(".part") ||
                        lower.endsWith(".crdownload") ||
                        lower.endsWith(".tmp"))))
    ) {
        return Triple(
            "Abandoned Android system/OTA update staging remain",
            true,
            RemainsKind.Update,
        )
    }
    if (
        ageMinutes >= 7 * 1440L &&
            sizeBytes >= 10_000_000L &&
            (lower.endsWith(".zip") || lower.endsWith(".bin")) &&
            otaArchiveRegex.containsMatchIn(lower)
    ) {
        return Triple(
            "Old system/OTA update archive (>7d old — review before deleting)",
            false,
            RemainsKind.Update,
        )
    }

    // Split-APK installer bundles left behind after installation
    val ext = lower.substringAfterLast('.', "")
    if (ext in setOf("apks", "xapk") && ageMinutes >= 7 * 1440L) {
        return Triple(
            "Old split-APK update bundle (>7d old — review before deleting)",
            false,
            RemainsKind.Update,
        )
    }

    // Partial downloads & interrupted update stubs
    val partialExts = listOf(".crdownload", ".part", ".partial", ".download", ".tmp", ".temp")
    if (partialExts.any { lower.endsWith(it) } && ageMinutes >= 60L) {
        return Triple(
            "Abandoned partial download or temp stub (>1h old)",
            true,
            RemainsKind.Junk,
        )
    }
    if (sizeBytes == 0L && ext in setOf("tmp", "temp", "log", "bak", "old", "cache")) {
        return Triple("Empty 0-byte temporary file", true, RemainsKind.Junk)
    }

    // Orphaned media-player & gallery thumbnail cache blobs
    if ((ext == "exo" || lower.startsWith(".thumbdata")) && ageMinutes >= 1440L) {
        return Triple(
            "Orphaned media/thumbnail cache blob (>24h old)",
            true,
            RemainsKind.Junk,
        )
    }

    // Crash dumps, tombstones, heap dumps & diagnostic logs
    if (
        ageMinutes >= 1440L &&
            (lower.startsWith("hs_err_pid") ||
                lower.startsWith("tombstone_") ||
                ext in setOf("dmp", "mdmp", "hprof"))
    ) {
        return Triple(
            "Old crash/diagnostic dump (>24h old — review before deleting)",
            false,
            RemainsKind.Junk,
        )
    }
    if (ext in setOf("log", "bak", "old") && ageMinutes >= 1440L) {
        return Triple(
            "Old diagnostic log or .bak backup (>24h old — review before deleting)",
            false,
            RemainsKind.Junk,
        )
    }
    return null
}

fun classifySafeJunk(
    name: String,
    sizeBytes: Long,
    lastModifiedMs: Long,
    nowMs: Long = System.currentTimeMillis(),
): Pair<String, Boolean>? =
    classifyRemainOrSafeJunk(name, sizeBytes, lastModifiedMs, nowMs)?.let { it.first to it.second }

private const val ACTIVE_TEMP_GRACE_MS = 10 * 60_000L

@Suppress("DEPRECATION")
private fun queryInstalledVersionMap(context: Context): Map<String, Long> =
    runCatching {
            context.packageManager
                .getInstalledPackages(0)
                .associate { it.packageName to it.longVersionCode }
        }
        .getOrDefault(emptyMap())

@Suppress("DEPRECATION")
private fun isSupersededSelfUpdateApk(context: Context, apkFile: File): Boolean {
    if (!apkFile.exists() || Files.isSymbolicLink(apkFile.toPath())) return false
    return runCatching {
            val pm = context.packageManager
            val myCode = pm.getPackageInfo(context.packageName, 0).longVersionCode
            val archive = pm.getPackageArchiveInfo(apkFile.path, 0)
            archive == null ||
                archive.packageName != context.packageName ||
                archive.longVersionCode <= myCode
        }
        .getOrDefault(false)
}

private fun isProtectedActiveCacheFile(
    f: File,
    nowMs: Long,
    supersededVerifiedApk: Boolean = false,
): Boolean {
    val name = f.name
    if (name == "index.tmp") return true
    if (name == "verified.apk") return !supersededVerifiedApk
    if (
        (name.startsWith("scan-") ||
            name.startsWith("update-") ||
            name.endsWith(".tmp") ||
            name.endsWith(".temp")) &&
            nowMs - f.lastModified() < ACTIVE_TEMP_GRACE_MS
    ) {
        return true
    }
    return false
}

private fun folderBytes(
    dir: File?,
    nowMs: Long = System.currentTimeMillis(),
    skipActive: Boolean = false,
): Long {
    if (dir == null || !dir.exists() || Files.isSymbolicLink(dir.toPath())) return 0L
    var sum = 0L
    dir.listFiles()?.forEach { child ->
        if (Files.isSymbolicLink(child.toPath())) return@forEach
        if (child.isDirectory) {
            sum += folderBytes(child, nowMs, skipActive)
        } else if (!skipActive || !isProtectedActiveCacheFile(child, nowMs)) {
            sum += child.length()
        }
    }
    return sum
}

suspend fun inspectAppCaches(context: Context): List<CacheCategory> =
    withContext(Dispatchers.IO) {
        val appCtx = context.applicationContext
        val now = System.currentTimeMillis()
        val verifiedApk = File(appCtx.cacheDir, "verified.apk")
        val supersededSelfApk = isSupersededSelfUpdateApk(appCtx, verifiedApk)
        val supersededApkBytes =
            if (supersededSelfApk && verifiedApk.exists()) verifiedApk.length() else 0L

        val staleUpdateApksBytes =
            appCtx.cacheDir
                .listFiles()
                .orEmpty()
                .filter {
                    it.isFile &&
                        !Files.isSymbolicLink(it.toPath()) &&
                        it.name.startsWith("update-") &&
                        it.name.endsWith(".apk") &&
                        now - it.lastModified() >= ACTIVE_TEMP_GRACE_MS
                }
                .sumOf { it.length() }

        val staleListTmpBytes =
            appCtx.filesDir
                .listFiles()
                .orEmpty()
                .filter {
                    it.isFile &&
                        !Files.isSymbolicLink(it.toPath()) &&
                        (it.name.endsWith(".tmp") || it.name.endsWith(".temp")) &&
                        !isProtectedActiveCacheFile(it, now)
                }
                .sumOf { it.length() }

        val webviewRoot = File(appCtx.applicationInfo.dataDir, "app_webview")
        val updateCompilerDirs =
            listOf(
                File(webviewRoot, "Default/Code Cache"),
                File(webviewRoot, "Default/GPUCache"),
                File(webviewRoot, "Crashpad/completed"),
                File(webviewRoot, "Crashpad/new"),
            )
        val updateCompilerBytes = updateCompilerDirs.sumOf { folderBytes(it, now) }
        val totalUpdateRemainsBytes =
            supersededApkBytes + staleUpdateApksBytes + staleListTmpBytes + updateCompilerBytes

        val rawCacheBytes =
            folderBytes(appCtx.cacheDir, now, skipActive = true) +
                folderBytes(appCtx.externalCacheDir, now, skipActive = true)
        val appCacheBytes = (rawCacheBytes - staleUpdateApksBytes).coerceAtLeast(0L)

        val webHttpCacheDirs =
            listOf(
                File(webviewRoot, "Default/Cache"),
                File(webviewRoot, "Cache"),
            )
        val webCacheBytes = webHttpCacheDirs.sumOf { folderBytes(it, now) }

        val webCookieStorageBytes =
            folderBytes(File(webviewRoot, "Default/Local Storage"), now) +
                folderBytes(File(webviewRoot, "Default/IndexedDB"), now) +
                (File(webviewRoot, "Default/Cookies").takeIf { it.exists() }?.length() ?: 0L)

        val installedMap = queryInstalledVersionMap(appCtx)
        val installedSet = installedMap.keys
        val conf = appCtx.prefs.data.first()
        val ghostRulePkgs =
            (conf[noWifi].orEmpty() + conf[noData].orEmpty() + conf[exclusions].orEmpty())
                .filter { it != appCtx.packageName && it !in installedSet }
                .toSet()
        val ghostDbPkgs =
            if (appCtx.getDatabasePath("history").exists()) {
                runCatching {
                        History.get(appCtx)
                            .trackedApps()
                            .filter {
                                it != "Unattributed" &&
                                    it != appCtx.packageName &&
                                    it !in installedSet
                            }
                            .toSet()
                    }
                    .getOrDefault(emptySet())
            } else emptySet()
        val totalGhostApps = (ghostRulePkgs + ghostDbPkgs).size

        SandboxStore.ensureLoaded(appCtx)
        val activeQuarantine =
            SandboxStore.entries.value
                .filter { it.state != SandboxState.Released && it.state != SandboxState.Failed }
                .map { "${it.id}.quarantine" }
                .toSet()
        val orphanSandboxBytes =
            File(appCtx.filesDir, "sandbox")
                .listFiles()
                .orEmpty()
                .filter {
                    it.isFile &&
                        !Files.isSymbolicLink(it.toPath()) &&
                        it.name.endsWith(".quarantine") &&
                        it.name !in activeQuarantine
                }
                .sumOf { it.length() }

        listOf(
            CacheCategory(
                key = "update_remains",
                title = "System & app update remains",
                description = "Already-installed update APKs, interrupted update downloads, stale blocklist staging, and compiled shader/code caches.",
                bytes = totalUpdateRemainsBytes,
                defaultSelected = true,
            ),
            CacheCategory(
                key = "uninstall_remains",
                title = "Uninstalled app remains & DB optimization",
                description = "Removes ghost firewall/DNS rules and per-app history left by uninstalled apps, compacts SQLite WAL, and trims idle RAM.",
                bytes = 0L,
                defaultSelected = true,
                badge =
                    if (totalGhostApps > 0) "$totalGhostApps uninstalled app(s)"
                    else "Optimized",
                itemCount = totalGhostApps,
            ),
            CacheCategory(
                key = "app_cache",
                title = "App temporary & network cache",
                description = "Inactive temporary files in app cache. Preserves active scans, pending newer updates, rules, and blocklists.",
                bytes = appCacheBytes,
                defaultSelected = true,
            ),
            CacheCategory(
                key = "web_cache",
                title = "Browse HTTP & media cache",
                description = "Cached images, stylesheets, and web assets from AdShield Browse. Preserves site logins.",
                bytes = webCacheBytes,
                defaultSelected = true,
            ),
            CacheCategory(
                key = "temp_orphans",
                title = "Orphaned sandbox & expired logs",
                description = "Released sandbox leftovers and >24h blocked-domain log pruning.",
                bytes = orphanSandboxBytes,
                defaultSelected = true,
            ),
            CacheCategory(
                key = "web_sessions",
                title = "Browse cookies & local site data (optional)",
                description = "Clears cookies and site storage inside AdShield Browse. Unchecked by default so logins stay intact.",
                bytes = webCookieStorageBytes,
                defaultSelected = false,
            ),
        )
    }

private fun deleteDirectoryContents(
    dir: File?,
    nowMs: Long,
    skipActive: Boolean = false,
    supersededVerifiedApk: Boolean = false,
): Long {
    if (dir == null || !dir.exists() || Files.isSymbolicLink(dir.toPath())) return 0L
    var freed = 0L
    dir.listFiles()?.forEach { child ->
        if (Files.isSymbolicLink(child.toPath())) return@forEach
        if (child.isDirectory) {
            freed += deleteDirectoryContents(child, nowMs, skipActive, supersededVerifiedApk)
            child.delete()
        } else if (!skipActive || !isProtectedActiveCacheFile(child, nowMs, supersededVerifiedApk)) {
            val len = child.length()
            if (child.delete()) freed += len
        }
    }
    return freed
}

suspend fun cleanAppCaches(context: Context, selectedKeys: Set<String>): CleanupRunSummary {
    val appCtx = context.applicationContext
    var freed = 0L
    var prunedGhostCount = 0
    if ("web_cache" in selectedKeys || "web_sessions" in selectedKeys) {
        withContext(Dispatchers.Main) {
            if ("web_cache" in selectedKeys) {
                runCatching { WebView(appCtx).apply { clearCache(true); destroy() } }
            }
            if ("web_sessions" in selectedKeys) {
                runCatching { CookieManager.getInstance().removeAllCookies(null) }
                runCatching { WebStorage.getInstance().deleteAllData() }
            }
        }
    }
    withContext(Dispatchers.IO) {
        val now = System.currentTimeMillis()
        val webviewRoot = File(appCtx.applicationInfo.dataDir, "app_webview")
        val verifiedApk = File(appCtx.cacheDir, "verified.apk")
        val supersededSelfApk = isSupersededSelfUpdateApk(appCtx, verifiedApk)

        if ("update_remains" in selectedKeys) {
            if (supersededSelfApk && verifiedApk.exists() && !Files.isSymbolicLink(verifiedApk.toPath())) {
                val len = verifiedApk.length()
                if (verifiedApk.delete()) {
                    freed += len
                    appCtx.prefs.edit {
                        it.remove(updatePath)
                        it.remove(updateSha256)
                    }
                }
            }
            appCtx.cacheDir
                .listFiles()
                .orEmpty()
                .filter {
                    it.isFile &&
                        !Files.isSymbolicLink(it.toPath()) &&
                        it.name.startsWith("update-") &&
                        it.name.endsWith(".apk") &&
                        now - it.lastModified() >= ACTIVE_TEMP_GRACE_MS
                }
                .forEach { f ->
                    val len = f.length()
                    if (f.delete()) freed += len
                }
            appCtx.filesDir
                .listFiles()
                .orEmpty()
                .filter {
                    it.isFile &&
                        !Files.isSymbolicLink(it.toPath()) &&
                        (it.name.endsWith(".tmp") || it.name.endsWith(".temp")) &&
                        !isProtectedActiveCacheFile(it, now)
                }
                .forEach { f ->
                    val len = f.length()
                    if (f.delete()) freed += len
                }
            for (sub in listOf("Default/Code Cache", "Default/GPUCache", "Crashpad/completed", "Crashpad/new")) {
                freed += deleteDirectoryContents(File(webviewRoot, sub), now)
            }
        }

        if ("uninstall_remains" in selectedKeys) {
            val installedSet = queryInstalledVersionMap(appCtx).keys
            if (installedSet.isNotEmpty()) {
                var removedPrefPkgs = setOf<String>()
                appCtx.prefs.edit { prefs ->
                    for (key in listOf(noWifi, noData, exclusions)) {
                        val cur = prefs[key].orEmpty()
                        val dead = cur.filter { it != appCtx.packageName && it !in installedSet }.toSet()
                        if (dead.isNotEmpty()) {
                            removedPrefPkgs = removedPrefPkgs + dead
                            prefs[key] = cur - dead
                        }
                    }
                }
                val removedDb =
                    runCatching { History.pruneUninstalledApps(appCtx, installedSet) }
                        .getOrDefault(0)
                prunedGhostCount = maxOf(removedPrefPkgs.size, removedDb)
            }
            History.compactAndOptimize(appCtx)
            if (!status.value.running()) {
                trimFeedCache()
            } else {
                val activeFeeds = appCtx.prefs.data.first().lists()
                trimFeedCache(activeFeeds)
            }
        }

        if ("app_cache" in selectedKeys) {
            freed +=
                deleteDirectoryContents(
                    appCtx.cacheDir,
                    now,
                    skipActive = true,
                    supersededVerifiedApk = "update_remains" in selectedKeys && supersededSelfApk,
                )
            freed += deleteDirectoryContents(appCtx.externalCacheDir, now, skipActive = true)
        }
        if ("web_cache" in selectedKeys) {
            for (sub in listOf("Default/Cache", "Cache")) {
                freed += deleteDirectoryContents(File(webviewRoot, sub), now)
            }
        }
        if ("temp_orphans" in selectedKeys) {
            freed += SandboxStore.clearFinishedEntries(appCtx)
            runCatching { History.get(appCtx).prune() }
            History.compactAndOptimize(appCtx)
        }
    }
    return CleanupRunSummary(freedBytes = freed, prunedGhostApps = prunedGhostCount)
}

data class FolderJunkScanResult(
    val items: List<FolderJunkItem>,
    val scannedCount: Int,
    val capReached: Boolean,
)

private fun inspectFolderSummary(
    resolver: android.content.ContentResolver,
    treeUri: Uri,
    dirDocId: String,
): Triple<Int, Long, Boolean> {
    val projection =
        arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE,
        )
    var totalFiles = 0
    var totalBytes = 0L
    var allDisposable = true
    val stack = ArrayDeque<Pair<String, Int>>()
    stack.add(dirDocId to 0)
    var visited = 0
    while (stack.isNotEmpty() && visited < 80) {
        val (curId, depth) = stack.removeFirst()
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, curId)
        runCatching {
            resolver.query(childrenUri, projection, null, null, null)?.use { c ->
                while (c.moveToNext() && visited < 80) {
                    visited++
                    val id = c.getString(0) ?: continue
                    val childName = c.getString(1) ?: continue
                    val mime = c.getString(2).orEmpty()
                    val size = if (c.isNull(3)) 0L else c.getLong(3)
                    if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                        if (depth < 2) stack.add(id to (depth + 1))
                        else allDisposable = false
                    } else {
                        totalFiles++
                        totalBytes += size
                        if (!isDisposableCacheEntryName(childName)) {
                            allDisposable = false
                        }
                    }
                }
            }
        }
    }
    if (visited >= 80) allDisposable = false
    return Triple(totalFiles, totalBytes, allDisposable)
}

suspend fun scanFolderForSafeJunk(context: Context, treeUri: Uri): FolderJunkScanResult =
    withContext(Dispatchers.IO) {
        val appCtx = context.applicationContext
        val resolver = appCtx.contentResolver
        val installedVersions = queryInstalledVersionMap(appCtx)
        val installedLower = installedVersions.keys.map { it.lowercase() }.toSet()

        val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val found = mutableListOf<FolderJunkItem>()
        val queue = ArrayDeque<Pair<String, Int>>()
        queue.add(rootDocId to 0)
        var scannedCount = 0
        var apkInspectedCount = 0
        var hitCap = false
        val now = System.currentTimeMillis()

        val projection =
            arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
                DocumentsContract.Document.COLUMN_SIZE,
                DocumentsContract.Document.COLUMN_LAST_MODIFIED,
            )

        while (queue.isNotEmpty() && scannedCount < 1500 && found.size < 200) {
            val (docId, depth) = queue.removeFirst()
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, docId)
            runCatching {
                resolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                    while (cursor.moveToNext()) {
                        if (scannedCount >= 1500 || found.size >= 200) {
                            hitCap = true
                            break
                        }
                        scannedCount++
                        val childId = cursor.getString(0) ?: continue
                        val name = cursor.getString(1) ?: continue
                        val mime = cursor.getString(2).orEmpty()
                        val size = if (cursor.isNull(3)) 0L else cursor.getLong(3)
                        val modified = if (cursor.isNull(4)) 0L else cursor.getLong(4)
                        val ageMinutes = if (modified > 0L) (now - modified) / 60_000L else 1440L
                        val isDir = mime == DocumentsContract.Document.MIME_TYPE_DIR
                        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, childId)

                        if (isDir) {
                            if (
                                looksLikeAndroidPackageDir(name) ||
                                    name.lowercase() in
                                        setOf("cache", "temp", "tmp", ".thumbnails", "crash", "logs", "oat")
                            ) {
                                val (fileCount, dirBytes, allCache) =
                                    inspectFolderSummary(resolver, treeUri, childId)
                                val dirMatch =
                                    classifyUninstalledPackageFolder(
                                        folderName = name,
                                        installedLowerPackages = installedLower,
                                        ageMinutes = ageMinutes,
                                        fileCount = fileCount,
                                        allFilesDisposableCache = allCache,
                                    )
                                if (dirMatch != null) {
                                    found.add(
                                        FolderJunkItem(
                                            uri = docUri,
                                            name = "$name/",
                                            sizeBytes = dirBytes,
                                            reason = dirMatch.first,
                                            defaultSelected = dirMatch.second,
                                            kind = dirMatch.third,
                                            isDirectory = true,
                                        )
                                    )
                                    continue
                                }
                            }
                            if (depth < 2 && !name.equals("data", ignoreCase = true) && !name.equals("obb", ignoreCase = true)) {
                                queue.add(childId to (depth + 1))
                            }
                        } else {
                            val lower = name.trim().lowercase()
                            if (
                                lower.endsWith(".apk") &&
                                    ageMinutes >= 60L &&
                                    apkInspectedCount < 40 &&
                                    installedVersions.isNotEmpty()
                            ) {
                                apkInspectedCount++
                                val manifest =
                                    runCatching {
                                            openExternalContentStream(appCtx, docUri).use { stream ->
                                                extractApkManifestFromStream(stream)
                                            }
                                        }
                                        .getOrNull()
                                if (manifest != null) {
                                    val apkMatch =
                                        classifyApkRemain(manifest, installedVersions, ageMinutes)
                                    if (apkMatch != null) {
                                        found.add(
                                            FolderJunkItem(
                                                uri = docUri,
                                                name = name,
                                                sizeBytes = size,
                                                reason = apkMatch.first,
                                                defaultSelected = apkMatch.second,
                                                kind = apkMatch.third,
                                            )
                                        )
                                    }
                                    continue
                                }
                            }

                            val match = classifyRemainOrSafeJunk(name, size, modified, now)
                            if (match != null) {
                                found.add(
                                    FolderJunkItem(
                                        uri = docUri,
                                        name = name,
                                        sizeBytes = size,
                                        reason = match.first,
                                        defaultSelected = match.second,
                                        kind = match.third,
                                    )
                                )
                            }
                        }
                    }
                }
            }
        }
        if (queue.isNotEmpty() && (scannedCount >= 1500 || found.size >= 200)) hitCap = true
        FolderJunkScanResult(
            items =
                found.sortedWith(
                    compareBy<FolderJunkItem> { it.kind.ordinal }
                        .thenByDescending { it.defaultSelected }
                        .thenByDescending { it.sizeBytes }
                ),
            scannedCount = scannedCount,
            capReached = hitCap,
        )
    }

suspend fun deleteSelectedFolderJunk(context: Context, items: List<FolderJunkItem>): Pair<Int, Long> =
    withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        var count = 0
        var bytes = 0L
        for (item in items) {
            val deleted =
                runCatching { DocumentsContract.deleteDocument(resolver, item.uri) }
                    .getOrDefault(false)
            if (deleted) {
                count++
                bytes += item.sizeBytes
            }
        }
        count to bytes
    }
