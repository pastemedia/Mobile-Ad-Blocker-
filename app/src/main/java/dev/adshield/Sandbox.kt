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
                    val threatFile = File(context.filesDir, "threat.txt")
                    val set =
                        if (threatFile.exists())
                            runCatching { Filter.parse(threatFile.inputStream()) }.getOrNull()
                        else null
                    val entries = set ?: Filter.parse(context.assets.open("threat.txt"))
                    Filter(entries, p[allowed].orEmpty(), p[denied].orEmpty())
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

// --- Non-Destructive Junk & Cache Cleanup Engine ---

data class CacheCategory(
    val key: String,
    val title: String,
    val description: String,
    val bytes: Long,
    val defaultSelected: Boolean,
)

data class FolderJunkItem(
    val uri: Uri,
    val name: String,
    val sizeBytes: Long,
    val reason: String,
    val defaultSelected: Boolean,
)

fun classifySafeJunk(
    name: String,
    sizeBytes: Long,
    lastModifiedMs: Long,
    nowMs: Long = System.currentTimeMillis(),
): Pair<String, Boolean>? {
    val trimmed = name.trim()
    val lower = trimmed.lowercase()
    if (lower in setOf("thumbs.db", ".ds_store", "desktop.ini")) {
        return "OS folder thumbnail/metadata cache" to true
    }
    val ageMinutes = if (lastModifiedMs > 0L) (nowMs - lastModifiedMs) / 60_000L else 120L
    val partialExts = listOf(".crdownload", ".part", ".partial", ".download", ".tmp", ".temp")
    if (partialExts.any { lower.endsWith(it) } && ageMinutes >= 60L) {
        return "Abandoned partial download or temp stub (>1h old)" to true
    }
    val ext = lower.substringAfterLast('.', "")
    if (sizeBytes == 0L && ext in setOf("tmp", "temp", "log", "bak", "old", "cache")) {
        return "Empty 0-byte temporary file" to true
    }
    if (ext in setOf("log", "bak", "old") && ageMinutes >= 1440L) {
        return "Old diagnostic log or .bak backup (>24h old — review before deleting)" to false
    }
    return null
}

private const val ACTIVE_TEMP_GRACE_MS = 10 * 60_000L

private fun isProtectedActiveCacheFile(f: File, nowMs: Long): Boolean {
    val name = f.name
    if (name == "verified.apk" || name == "index.tmp") return true
    if (
        (name.startsWith("scan-") || name.startsWith("update-") || name.endsWith(".tmp") || name.endsWith(".temp")) &&
            nowMs - f.lastModified() < ACTIVE_TEMP_GRACE_MS
    ) {
        return true
    }
    return false
}

private fun folderBytes(dir: File?, nowMs: Long = System.currentTimeMillis(), skipActive: Boolean = false): Long {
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
        val cacheBytes =
            folderBytes(appCtx.cacheDir, now, skipActive = true) +
                folderBytes(appCtx.externalCacheDir, now, skipActive = true)

        val webviewRoot = File(appCtx.applicationInfo.dataDir, "app_webview")
        val webHttpCacheDirs =
            listOf(
                File(webviewRoot, "Default/Cache"),
                File(webviewRoot, "Default/Code Cache"),
                File(webviewRoot, "Default/GPUCache"),
                File(webviewRoot, "Cache"),
            )
        val webCacheBytes = webHttpCacheDirs.sumOf { folderBytes(it, now) }

        val webCookieStorageBytes =
            folderBytes(File(webviewRoot, "Default/Local Storage"), now) +
                folderBytes(File(webviewRoot, "Default/IndexedDB"), now) +
                (File(webviewRoot, "Default/Cookies").takeIf { it.exists() }?.length() ?: 0L)

        val staleTmpBytes =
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
                key = "app_cache",
                title = "App temporary & network cache",
                description = "Inactive temporary files in app cache. Preserves active scans, verified updates, rules, and blocklists.",
                bytes = cacheBytes,
                defaultSelected = true,
            ),
            CacheCategory(
                key = "web_cache",
                title = "Browse HTTP & script cache",
                description = "Cached images, stylesheets, and compiled scripts from AdShield Browse. Preserves logins.",
                bytes = webCacheBytes,
                defaultSelected = true,
            ),
            CacheCategory(
                key = "temp_orphans",
                title = "Orphaned staging & expired log entries",
                description = "Stale (>10m) blocklist .tmp files, released sandbox leftovers, and >24h history pruning.",
                bytes = staleTmpBytes + orphanSandboxBytes,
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

private fun deleteDirectoryContents(dir: File?, nowMs: Long, skipActive: Boolean = false): Long {
    if (dir == null || !dir.exists() || Files.isSymbolicLink(dir.toPath())) return 0L
    var freed = 0L
    dir.listFiles()?.forEach { child ->
        if (Files.isSymbolicLink(child.toPath())) return@forEach
        if (child.isDirectory) {
            freed += deleteDirectoryContents(child, nowMs, skipActive)
            child.delete()
        } else if (!skipActive || !isProtectedActiveCacheFile(child, nowMs)) {
            val len = child.length()
            if (child.delete()) freed += len
        }
    }
    return freed
}

suspend fun cleanAppCaches(context: Context, selectedKeys: Set<String>): Long {
    val appCtx = context.applicationContext
    var freed = 0L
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
        if ("app_cache" in selectedKeys) {
            freed += deleteDirectoryContents(appCtx.cacheDir, now, skipActive = true)
            freed += deleteDirectoryContents(appCtx.externalCacheDir, now, skipActive = true)
        }
        if ("web_cache" in selectedKeys) {
            val webviewRoot = File(appCtx.applicationInfo.dataDir, "app_webview")
            for (sub in listOf("Default/Cache", "Default/Code Cache", "Default/GPUCache", "Cache")) {
                freed += deleteDirectoryContents(File(webviewRoot, sub), now)
            }
        }
        if ("temp_orphans" in selectedKeys) {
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
            freed += SandboxStore.clearFinishedEntries(appCtx)
            runCatching { History.get(appCtx).prune() }
        }
    }
    return freed
}

data class FolderJunkScanResult(
    val items: List<FolderJunkItem>,
    val scannedCount: Int,
    val capReached: Boolean,
)

suspend fun scanFolderForSafeJunk(context: Context, treeUri: Uri): FolderJunkScanResult =
    withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val found = mutableListOf<FolderJunkItem>()
        val queue = ArrayDeque<Pair<String, Int>>()
        queue.add(rootDocId to 0)
        var scannedCount = 0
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
                        val isDir = mime == DocumentsContract.Document.MIME_TYPE_DIR
                        if (isDir) {
                            if (depth < 2 && !name.equals("Android", ignoreCase = true)) {
                                queue.add(childId to (depth + 1))
                            }
                        } else {
                            val match = classifySafeJunk(name, size, modified, now)
                            if (match != null) {
                                val docUri =
                                    DocumentsContract.buildDocumentUriUsingTree(treeUri, childId)
                                found.add(
                                    FolderJunkItem(
                                        uri = docUri,
                                        name = name,
                                        sizeBytes = size,
                                        reason = match.first,
                                        defaultSelected = match.second,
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
            items = found.sortedByDescending { it.sizeBytes },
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
