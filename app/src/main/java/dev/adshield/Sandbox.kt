package dev.adshield

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Environment
import android.provider.DocumentsContract
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.webkit.CookieManager
import android.webkit.WebStorage
import android.webkit.WebView
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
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

fun formatBytes(bytes: Long): String =
    when {
        bytes <= 0L -> "0 B"
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> "%.1f KB".format(Locale.US, bytes / 1024.0)
        bytes < 1024L * 1024L * 1024L -> "%.1f MB".format(Locale.US, bytes / (1024.0 * 1024.0))
        else -> "%.2f GB".format(Locale.US, bytes / (1024.0 * 1024.0 * 1024.0))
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
                        findings = listOf("Only encrypted HTTPS downloads are permitted into the sandbox."),
                    )
                upsert(appCtx, rejected)
                return@withContext rejected
            }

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
            val urlCheck = assessPhishing(url, threatFilter)
            val qFile = quarantineFile(appCtx, id)

            try {
                val conn = URL(url).openConnection() as HttpsURLConnection
                try {
                    conn.connectTimeout = 12000
                    conn.readTimeout = 25000
                    conn.instanceFollowRedirects = true
                    conn.setRequestProperty("User-Agent", "AdShield-Sandbox")
                    val code = conn.responseCode
                    require(code in 200..299) { "HTTP $code" }
                    val finalHost = conn.url.host.orEmpty()
                    if (
                        !conn.url.protocol.equals("https", ignoreCase = true) ||
                            (threatFilter != null &&
                                !threatFilter.allowedHost(finalHost) &&
                                threatFilter.blocked(finalHost))
                    ) {
                        qFile.delete()
                        val blockedRedirect =
                            initial.copy(
                                state = SandboxState.Blocked,
                                level = RiskLevel.High,
                                findings =
                                    listOf(
                                        "Download redirected to an insecure or Threat-Intelligence blocked host ($finalHost)."
                                    ),
                            )
                        upsert(appCtx, blockedRedirect)
                        return@withContext blockedRedirect
                    }
                    conn.inputStream.use { input ->
                        qFile.outputStream().use { out ->
                            input.copyBounded(out, 150_000_000)
                        }
                    }
                } finally {
                    conn.disconnect()
                }

                upsert(appCtx, initial.copy(sizeBytes = qFile.length(), state = SandboxState.Scanning))
                val report = scanFile(qFile, fallbackName, threatFilter)
                val mergedFindings = (urlCheck.reasons + report.findings).distinct()
                val finalLevel = maxOf(urlCheck.level, report.level)
                val finalState =
                    when (finalLevel) {
                        RiskLevel.High -> SandboxState.Blocked
                        RiskLevel.Medium -> SandboxState.Review
                        RiskLevel.Clean -> SandboxState.Verified
                    }
                val completed =
                    initial.copy(
                        sizeBytes = report.sizeBytes,
                        state = finalState,
                        level = finalLevel,
                        sha256 = report.sha256,
                        detectedFormat = report.detectedFormat,
                        findings = mergedFindings,
                    )
                upsert(appCtx, completed)
                completed
            } catch (e: Exception) {
                qFile.delete()
                val failed =
                    initial.copy(
                        state = SandboxState.Failed,
                        findings = listOf("Download failed or exceeded 150 MB sandbox limit."),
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
            val now = System.currentTimeMillis()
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
                checkNotNull(cr.openInputStream(uri)).use { input ->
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
                        findings = listOf("Could not read file or file exceeded 150 MB sandbox cap."),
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
            upsert(appCtx, entry.copy(state = SandboxState.Released, releasedPath = location))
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
                if (f.name.endsWith(".quarantine") && f.name !in activeIds) {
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

private fun folderBytes(dir: File?): Long {
    if (dir == null || !dir.exists()) return 0L
    var sum = 0L
    dir.walkTopDown().maxDepth(6).forEach { f -> if (f.isFile) sum += f.length() }
    return sum
}

suspend fun inspectAppCaches(context: Context): List<CacheCategory> =
    withContext(Dispatchers.IO) {
        val appCtx = context.applicationContext
        val cacheBytes = folderBytes(appCtx.cacheDir) + folderBytes(appCtx.externalCacheDir)

        val webviewRoot = File(appCtx.applicationInfo.dataDir, "app_webview")
        val webHttpCacheDirs =
            listOf(
                File(webviewRoot, "Default/Cache"),
                File(webviewRoot, "Default/Code Cache"),
                File(webviewRoot, "Default/GPUCache"),
                File(webviewRoot, "Cache"),
            )
        val webCacheBytes = webHttpCacheDirs.sumOf { folderBytes(it) }

        val webCookieStorageBytes =
            folderBytes(File(webviewRoot, "Default/Local Storage")) +
                folderBytes(File(webviewRoot, "Default/IndexedDB")) +
                (File(webviewRoot, "Default/Cookies").takeIf { it.exists() }?.length() ?: 0L)

        val staleTmpBytes =
            appCtx.filesDir
                .listFiles()
                .orEmpty()
                .filter { it.isFile && (it.name.endsWith(".tmp") || it.name.endsWith(".temp")) }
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
                .filter { it.isFile && it.name.endsWith(".quarantine") && it.name !in activeQuarantine }
                .sumOf { it.length() }

        listOf(
            CacheCategory(
                key = "app_cache",
                title = "App temporary & update cache",
                description = "Staged APK downloads and temporary WorkManager/network files. Keeps all rules and blocklists intact.",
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
                description = "Leftover blocklist .tmp files, released sandbox leftovers, and >24h history pruning.",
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

private fun deleteDirectoryContents(dir: File?): Long {
    if (dir == null || !dir.exists()) return 0L
    var freed = 0L
    dir.listFiles()?.forEach { child ->
        if (child.isDirectory) {
            freed += deleteDirectoryContents(child)
            child.delete()
        } else {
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
        if ("app_cache" in selectedKeys) {
            freed += deleteDirectoryContents(appCtx.cacheDir)
            freed += deleteDirectoryContents(appCtx.externalCacheDir)
        }
        if ("web_cache" in selectedKeys) {
            val webviewRoot = File(appCtx.applicationInfo.dataDir, "app_webview")
            for (sub in listOf("Default/Cache", "Default/Code Cache", "Default/GPUCache", "Cache")) {
                freed += deleteDirectoryContents(File(webviewRoot, sub))
            }
        }
        if ("temp_orphans" in selectedKeys) {
            appCtx.filesDir
                .listFiles()
                .orEmpty()
                .filter { it.isFile && (it.name.endsWith(".tmp") || it.name.endsWith(".temp")) }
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

suspend fun scanFolderForSafeJunk(context: Context, treeUri: Uri): List<FolderJunkItem> =
    withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val found = mutableListOf<FolderJunkItem>()
        val queue = ArrayDeque<Pair<String, Int>>()
        queue.add(rootDocId to 0)
        var scannedCount = 0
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
                    while (cursor.moveToNext() && scannedCount < 1500) {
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
        found.sortedByDescending { it.sizeBytes }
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
