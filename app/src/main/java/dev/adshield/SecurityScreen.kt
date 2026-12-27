package dev.adshield

import android.app.DownloadManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import android.provider.Settings
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.datastore.preferences.core.Preferences
import java.io.File
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
private fun riskColor(level: RiskLevel): Color {
    val dark = isSystemInDarkTheme()
    return when (level) {
        RiskLevel.High -> MaterialTheme.colorScheme.error
        RiskLevel.Medium -> if (dark) Color(0xFFFFBF59) else Color(0xFF995500)
        RiskLevel.Clean -> MaterialTheme.colorScheme.primary
    }
}

private suspend fun loadLocalThreatFilter(context: Context, p: Preferences): Filter? =
    withContext(Dispatchers.IO) {
        runCatching {
                Filter(context.cachedFeed("threat"), p[allowed].orEmpty(), p[denied].orEmpty())
            }
            .getOrNull()
    }

/**
 * Keeps active and completed scan results alive across Security sub-tab and bottom-tab switches.
 */
internal object SecuritySessionStore {
    private val _scanningApps = MutableStateFlow(false)
    val scanningApps: StateFlow<Boolean> = _scanningApps

    private val _appProgress = MutableStateFlow(0 to 0)
    val appProgress: StateFlow<Pair<Int, Int>> = _appProgress

    private val _appReports = MutableStateFlow<List<AppScanReport>?>(null)
    val appReports: StateFlow<List<AppScanReport>?> = _appReports

    private val _scanningFile = MutableStateFlow(false)
    val scanningFile: StateFlow<Boolean> = _scanningFile

    private val _lastFileReport = MutableStateFlow<FileScanReport?>(null)
    val lastFileReport: StateFlow<FileScanReport?> = _lastFileReport

    private val _fileScanErr = MutableStateFlow<String?>(null)
    val fileScanError: StateFlow<String?> = _fileScanErr

    private val _phishingInput = MutableStateFlow("")
    val phishingInput: StateFlow<String> = _phishingInput

    private val _phishingChecking = MutableStateFlow(false)
    val phishingChecking: StateFlow<Boolean> = _phishingChecking

    private val _phishingAssessments = MutableStateFlow<List<PhishingAssessment>>(emptyList())
    val phishingAssessments: StateFlow<List<PhishingAssessment>> = _phishingAssessments

    private val _phishingNoLinks = MutableStateFlow(false)
    val phishingNoLinks: StateFlow<Boolean> = _phishingNoLinks

    private val _scanningFolder = MutableStateFlow(false)
    val scanningFolder: StateFlow<Boolean> = _scanningFolder

    private val _folderScanResult = MutableStateFlow<FolderJunkScanResult?>(null)
    val folderScanResult: StateFlow<FolderJunkScanResult?> = _folderScanResult

    private val _selectedFolderUris = MutableStateFlow<Set<String>>(emptySet())
    val selectedFolderUris: StateFlow<Set<String>> = _selectedFolderUris

    fun trimMemory() {
        if (!_scanningApps.value) _appReports.value = null
        if (!_scanningFile.value) {
            _lastFileReport.value = null
            _fileScanErr.value = null
        }
        if (!_scanningFolder.value) {
            _folderScanResult.value = null
            _selectedFolderUris.value = emptySet()
        }
        if (!_phishingChecking.value && _phishingInput.value.isBlank()) {
            _phishingAssessments.value = emptyList()
            _phishingNoLinks.value = false
        }
    }

    fun startAppScan(context: Context) {
        if (_scanningApps.value) return
        val appCtx = context.applicationContext
        _scanningApps.value = true
        _appProgress.value = 0 to 0
        appScope.launch {
            try {
                val res =
                    scanInstalledApps(appCtx) { done, total ->
                        _appProgress.value = done to total
                    }
                _appReports.value = res
            } finally {
                _scanningApps.value = false
            }
        }
    }

    fun startFileScan(context: Context, uri: Uri) {
        if (_scanningFile.value) return
        val appCtx = context.applicationContext
        _scanningFile.value = true
        _fileScanErr.value = null
        appScope.launch {
            try {
                val cr = appCtx.contentResolver
                var name = "selected_file"
                runCatching {
                    cr.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cur ->
                        if (cur.moveToFirst()) {
                            val idx = cur.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                            if (idx >= 0 && !cur.isNull(idx)) {
                                name = cur.getString(idx)
                            }
                        }
                    }
                }
                val tmp = File.createTempFile("scan-", ".bin", appCtx.cacheDir)
                try {
                    openExternalContentStream(appCtx, uri).use { input ->
                        tmp.outputStream().use { out -> input.copyBounded(out, 150_000_000) }
                    }
                    val p = appCtx.prefs.data.first()
                    val tf = loadLocalThreatFilter(appCtx, p)
                    _lastFileReport.value = scanFile(tmp, name, tf)
                } finally {
                    tmp.delete()
                }
            } catch (e: Exception) {
                _lastFileReport.value = null
                _fileScanErr.value = describeTransferFailure(e)
            } finally {
                _scanningFile.value = false
            }
        }
    }

    fun dismissFileReport() {
        _lastFileReport.value = null
        _fileScanErr.value = null
    }

    fun setPhishingInput(value: String) {
        _phishingInput.value = value
        if (value.isBlank()) {
            _phishingAssessments.value = emptyList()
            _phishingNoLinks.value = false
        }
    }

    fun analyzePhishing(context: Context, raw: String) {
        val trimmed = raw.trim()
        _phishingInput.value = raw
        if (trimmed.isEmpty()) {
            _phishingAssessments.value = emptyList()
            _phishingNoLinks.value = false
            return
        }
        val appCtx = context.applicationContext
        _phishingChecking.value = true
        appScope.launch {
            try {
                val p = appCtx.prefs.data.first()
                val tf = loadLocalThreatFilter(appCtx, p)
                val results = analyzeTextForPhishing(trimmed, tf)
                _phishingAssessments.value = results
                _phishingNoLinks.value = results.isEmpty()
            } finally {
                _phishingChecking.value = false
            }
        }
    }

    fun startFolderJunkScan(context: Context, treeUri: Uri) {
        if (_scanningFolder.value) return
        val appCtx = context.applicationContext
        _scanningFolder.value = true
        appScope.launch {
            try {
                val res = scanFolderForSafeJunk(appCtx, treeUri)
                _folderScanResult.value = res
                _selectedFolderUris.value =
                    res.items.filter { it.defaultSelected }.map { it.uri.toString() }.toSet()
            } finally {
                _scanningFolder.value = false
            }
        }
    }

    fun updateSelectedFolderUris(next: Set<String>) {
        _selectedFolderUris.value = next
    }

    fun removeFolderJunkItems(removedUris: Set<String>) {
        val current = _folderScanResult.value ?: return
        _folderScanResult.value =
            current.copy(items = current.items.filterNot { it.uri.toString() in removedUris })
        _selectedFolderUris.value = _selectedFolderUris.value - removedUris
    }
}

@Composable
fun SecurityScreen(
    p: Preferences,
    startVpn: () -> Unit = {},
    requestedSection: Int = -1,
    sharedQuery: String? = null,
    onConsumeRequest: () -> Unit = {},
) {
    val c = LocalContext.current
    var section by rememberSaveable { mutableIntStateOf(0) }

    LaunchedEffect(requestedSection, sharedQuery) {
        if (requestedSection in 0..3) {
            section = requestedSection
            if (!sharedQuery.isNullOrBlank()) {
                SecuritySessionStore.analyzePhishing(c, sharedQuery)
            }
            onConsumeRequest()
        }
    }

    val sections = listOf("Sandbox", "Malware scan", "Phishing", "Cleanup")

    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(bottom = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            sections.forEachIndexed { idx, title ->
                FilterChip(
                    selected = section == idx,
                    onClick = { section = idx },
                    label = { Text(title) },
                )
            }
        }
        when (section) {
            0 -> SandboxSection()
            1 -> MalwareScannerSection(p, startVpn)
            2 -> PhishingSection(p)
            3 -> CleanupSection()
        }
    }
}

private fun openReleasedFileOrDownloads(context: Context, entry: SandboxEntry) {
    val uriStr = entry.releasedUri
    if (!uriStr.isNullOrBlank()) {
        val parsed = runCatching { Uri.parse(uriStr) }.getOrNull()
        if (parsed != null) {
            val viewIntent =
                Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(
                        parsed,
                        entry.mimeType.takeIf { it.isNotBlank() && it != "application/octet-stream" }
                            ?: "*/*",
                    )
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
            if (runCatching { context.startActivity(viewIntent) }.isSuccess) return
        }
    }
    if (runCatching { context.startActivity(Intent(DownloadManager.ACTION_VIEW_DOWNLOADS)) }.isSuccess) {
        return
    }
    Toast.makeText(
            context,
            "Saved at ${entry.releasedPath ?: "Downloads/AdShield"}",
            Toast.LENGTH_LONG,
        )
        .show()
}

@Composable
private fun SandboxSection() {
    val c = LocalContext.current
    val scope = rememberCoroutineScope()
    LaunchedEffect(Unit) { SandboxStore.ensureLoaded(c) }
    val items by SandboxStore.entries.collectAsState()

    var pendingOverride by remember { mutableStateOf<SandboxEntry?>(null) }
    var savingCustomEntry by remember { mutableStateOf<SandboxEntry?>(null) }

    val importPicker =
        rememberLauncherForActivityResult(OpenDocument()) { uri ->
            if (uri != null) {
                scope.launch {
                    Toast.makeText(c, "Importing into sandbox & scanning…", Toast.LENGTH_SHORT)
                        .show()
                    val result = SandboxStore.importUriToSandbox(c, uri)
                    val msg =
                        when (result.state) {
                            SandboxState.Verified -> "Scan clean • Ready to release"
                            SandboxState.Review -> "Review warnings before releasing"
                            SandboxState.Blocked -> "Threat detected • Quarantined!"
                            else ->
                                result.findings.firstOrNull() ?: "Sandbox scan could not complete"
                        }
                    Toast.makeText(c, msg, Toast.LENGTH_LONG).show()
                }
            }
        }

    val saveCustomLauncher =
        rememberLauncherForActivityResult(CreateDocument("*/*")) { uri ->
            val target = savingCustomEntry
            savingCustomEntry = null
            if (uri != null && target != null) {
                scope.launch {
                    val ok =
                        runCatching {
                                SandboxStore.releaseToCustomUri(
                                    c,
                                    target.id,
                                    uri,
                                    allowMediumOverride = true,
                                )
                            }
                            .isSuccess
                    Toast.makeText(
                            c,
                            if (ok) "File released from sandbox"
                            else "Could not release file",
                            Toast.LENGTH_LONG,
                        )
                        .show()
                }
            }
        }

    pendingOverride?.let { entry ->
        AlertDialog(
            onDismissRequest = { pendingOverride = null },
            title = { Text("Release file with warnings?") },
            text = {
                Text(
                    "AdShield flagged '${entry.originalName}' for review:\n\n" +
                        entry.findings.joinToString("\n") { "• $it" } +
                        "\n\nOnly release this file if you trust its source."
                )
            },
            confirmButton = {
                TextButton({
                    pendingOverride = null
                    scope.launch {
                        runCatching {
                                SandboxStore.releaseToDownloads(
                                    c,
                                    entry.id,
                                    allowMediumOverride = true,
                                )
                            }
                            .onSuccess { path ->
                                Toast.makeText(c, "Released to $path", Toast.LENGTH_LONG).show()
                            }
                            .onFailure {
                                Toast.makeText(c, "Release failed", Toast.LENGTH_LONG).show()
                            }
                    }
                }) {
                    Text("Release anyway")
                }
            },
            dismissButton = { TextButton({ pendingOverride = null }) { Text("Keep quarantined") } },
        )
    }

    val finishedCount =
        items.count { it.state == SandboxState.Released || it.state == SandboxState.Failed }

    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Panel {
                Title("Download quarantine sandbox")
                Hint(
                    "Downloads from AdShield Browse and files shared or imported here (including Google Drive) stay isolated in private app storage. Each file is scanned for disguised executables, archive exploits, active scripts, and Threat-Intelligence domains before you release it to Downloads."
                )
                Row(
                    Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    FilledTonalButton({ importPicker.launch(arrayOf("*/*")) }) {
                        Text("Import & scan file")
                    }
                    OutlinedButton({
                        scope.launch {
                            SandboxStore.stageEicarSelfTest(c)
                            Toast.makeText(
                                    c,
                                    "EICAR test payload quarantined",
                                    Toast.LENGTH_SHORT,
                                )
                                .show()
                        }
                    }) {
                        Text("Test EICAR")
                    }
                    if (finishedCount > 0) {
                        TextButton({ SandboxStore.clearFinishedEntries(c) }) {
                            Text("Clear history ($finishedCount)")
                        }
                    }
                }
            }
        }

        if (items.isEmpty()) {
            item {
                Panel {
                    Title("Sandbox is empty")
                    Hint(
                        "Download any HTTPS file in AdShield Browse, share an attachment to AdShield from any app, or tap 'Import & scan file' or 'Test EICAR' above."
                    )
                }
            }
        } else {
            items(items, key = { it.id }) { entry ->
                Panel {
                    val badgeColor =
                        when (entry.state) {
                            SandboxState.Blocked,
                            SandboxState.Failed -> MaterialTheme.colorScheme.error
                            SandboxState.Review -> riskColor(RiskLevel.Medium)
                            SandboxState.Verified,
                            SandboxState.Released -> MaterialTheme.colorScheme.primary
                            else -> LocalContentColor.current
                        }
                    val statusLabel =
                        when (entry.state) {
                            SandboxState.Downloading -> "Downloading into isolated sandbox…"
                            SandboxState.Scanning -> "Scanning quarantined payload…"
                            SandboxState.Verified -> "Verified clean • Safe to release"
                            SandboxState.Review -> "Caution • Review findings before release"
                            SandboxState.Blocked -> "Threat blocked • Release locked"
                            SandboxState.Released ->
                                "Released to ${entry.releasedPath ?: "Downloads"}"
                            SandboxState.Failed -> "Transfer failed"
                        }
                    Text(entry.originalName, fontWeight = FontWeight.SemiBold, fontSize = 16.sp)
                    Text(
                        statusLabel,
                        color = badgeColor,
                        fontWeight = FontWeight.Medium,
                        modifier =
                            Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    )
                    Hint(
                        "${formatBytes(entry.sizeBytes)} • ${entry.detectedFormat} • ${entry.source} • " +
                            DateFormat.getTimeInstance(DateFormat.SHORT)
                                .format(Date(entry.createdAt))
                    )
                    if (entry.sha256.isNotEmpty()) {
                        Hint("SHA-256: ${entry.sha256.take(20)}…")
                    }
                    if (
                        entry.state == SandboxState.Downloading ||
                            entry.state == SandboxState.Scanning
                    ) {
                        LinearProgressIndicator(Modifier.fillMaxWidth())
                    }
                    for (finding in entry.findings) {
                        Text("• $finding", fontSize = 13.sp, color = badgeColor)
                    }
                    Row(
                        Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        if (entry.canReleaseSafely) {
                            Button({
                                scope.launch {
                                    runCatching { SandboxStore.releaseToDownloads(c, entry.id) }
                                        .onSuccess { path ->
                                            Toast.makeText(
                                                    c,
                                                    "Released to $path",
                                                    Toast.LENGTH_LONG,
                                                )
                                                .show()
                                        }
                                        .onFailure {
                                            Toast.makeText(
                                                    c,
                                                    "Could not write to Downloads",
                                                    Toast.LENGTH_LONG,
                                                )
                                                .show()
                                        }
                                }
                            }) {
                                Text("Release to Downloads")
                            }
                            OutlinedButton({
                                savingCustomEntry = entry
                                saveCustomLauncher.launch(sanitizeReleaseName(entry.originalName))
                            }) {
                                Text("Save as…")
                            }
                        } else if (entry.canReleaseWithOverride) {
                            OutlinedButton({ pendingOverride = entry }) {
                                Text("Review & release")
                            }
                            OutlinedButton({
                                savingCustomEntry = entry
                                saveCustomLauncher.launch(sanitizeReleaseName(entry.originalName))
                            }) {
                                Text("Save as…")
                            }
                        } else if (entry.state == SandboxState.Released) {
                            FilledTonalButton({ openReleasedFileOrDownloads(c, entry) }) {
                                Text("Open file")
                            }
                            OutlinedButton({
                                runCatching {
                                    c.startActivity(Intent(DownloadManager.ACTION_VIEW_DOWNLOADS))
                                }
                            }) {
                                Text("Open Downloads")
                            }
                        }
                        if (
                            entry.state != SandboxState.Downloading &&
                                entry.state != SandboxState.Scanning
                        ) {
                            TextButton({ SandboxStore.deleteEntry(c, entry.id) }) {
                                Text(
                                    if (entry.state == SandboxState.Blocked) "Delete threat"
                                    else if (entry.state == SandboxState.Released) "Dismiss"
                                    else "Delete"
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MalwareScannerSection(p: Preferences, startVpn: () -> Unit) {
    val c = LocalContext.current
    val vpnState by status.collectAsState()
    val scanningApps by SecuritySessionStore.scanningApps.collectAsState()
    val progress by SecuritySessionStore.appProgress.collectAsState()
    val appReports by SecuritySessionStore.appReports.collectAsState()
    var showAllApps by rememberSaveable { mutableStateOf(false) }

    val scanningFile by SecuritySessionStore.scanningFile.collectAsState()
    val lastFileReport by SecuritySessionStore.lastFileReport.collectAsState()
    val fileScanError by SecuritySessionStore.fileScanError.collectAsState()

    val filePicker =
        rememberLauncherForActivityResult(OpenDocument()) { uri ->
            if (uri != null) {
                SecuritySessionStore.startFileScan(c, uri)
            }
        }

    val wifiSet = p[noWifi].orEmpty()
    val dataSet = p[noData].orEmpty()

    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Panel {
                Title("On-device malware & risk scanner")
                Hint(
                    "Audits installed apps for banking-overlay trojan permissions, stalkerware hidden-boot agents, namespace spoofing, and debug certificates, or inspects individual APK/PDF/archive files (including Google Drive files) completely offline."
                )
                Row(
                    Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        { SecuritySessionStore.startAppScan(c) },
                        enabled = !scanningApps,
                    ) {
                        Text(if (scanningApps) "Scanning apps…" else "Scan installed apps")
                    }
                    OutlinedButton(
                        { filePicker.launch(arrayOf("*/*")) },
                        enabled = !scanningFile,
                    ) {
                        Text(if (scanningFile) "Scanning file…" else "Scan file / APK")
                    }
                }
                if (scanningApps) {
                    val (done, total) = progress
                    if (total > 0) {
                        LinearProgressIndicator(
                            progress = { done.toFloat() / total.toFloat() },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Hint("Inspecting package $done of $total…")
                    } else {
                        LinearProgressIndicator(Modifier.fillMaxWidth())
                    }
                }
                if (scanningFile) {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                }
            }
        }

        fileScanError?.let { errMsg ->
            item {
                Panel {
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Title("File scan could not complete")
                        TextButton({ SecuritySessionStore.dismissFileReport() }) { Text("Dismiss") }
                    }
                    Text(
                        errMsg,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    )
                }
            }
        }

        lastFileReport?.let { rep ->
            item {
                Panel {
                    val col = riskColor(rep.level)
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Title("File scan: ${rep.fileName}")
                        TextButton({ SecuritySessionStore.dismissFileReport() }) { Text("Dismiss") }
                    }
                    Text(
                        when (rep.level) {
                            RiskLevel.High -> "High risk / threat signature detected"
                            RiskLevel.Medium -> "Caution • Review findings"
                            RiskLevel.Clean -> "No malware or exploit indicators found"
                        },
                        color = col,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    )
                    Hint("${formatBytes(rep.sizeBytes)} • Format: ${rep.detectedFormat}")
                    Hint("SHA-256: ${rep.sha256}")
                    for (f in rep.findings) {
                        Text("• $f", fontSize = 13.sp, color = col)
                    }
                }
            }
        }

        appReports?.let { list ->
            val highCount = list.count { it.level == RiskLevel.High }
            val medCount = list.count { it.level == RiskLevel.Medium }
            val cleanCount = list.count { it.level == RiskLevel.Clean }
            val flagged = list.filter { it.level != RiskLevel.Clean }
            val shown = if (showAllApps) list else flagged

            item {
                Panel {
                    Text(
                        "App scan summary (${list.size} packages)",
                        fontSize = 17.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    )
                    Row(Modifier.fillMaxWidth()) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                "$highCount",
                                fontSize = 22.sp,
                                fontWeight = FontWeight.Bold,
                                color =
                                    if (highCount > 0) MaterialTheme.colorScheme.error
                                    else MaterialTheme.colorScheme.primary,
                            )
                            Hint("High risk")
                        }
                        Column(Modifier.weight(1f)) {
                            Text("$medCount", fontSize = 22.sp, fontWeight = FontWeight.Bold)
                            Hint("Review")
                        }
                        Column(Modifier.weight(1f)) {
                            Text("$cleanCount", fontSize = 22.sp, fontWeight = FontWeight.Bold)
                            Hint("Clean")
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            !showAllApps,
                            { showAllApps = false },
                            { Text("Flagged (${flagged.size})") },
                        )
                        FilterChip(
                            showAllApps,
                            { showAllApps = true },
                            { Text("All apps (${list.size})") },
                        )
                    }
                    if (flagged.isEmpty()) {
                        Hint("No trojan, stalkerware, or high-risk sideload indicators detected.")
                    }
                }
            }

            items(shown, key = { it.packageName }) { app ->
                val col = riskColor(app.level)
                val blocked = app.packageName in wifiSet && app.packageName in dataSet
                val vpnActive = vpnState.running()
                Panel {
                    Text(
                        "${app.label} (${app.versionName})",
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 16.sp,
                    )
                    Hint(
                        app.packageName +
                            (if (app.isSystem) " • System" else " • User app") +
                            (app.installer?.let { " • Source: $it" } ?: " • Sideloaded / unknown source")
                    )
                    Text(
                        when (app.level) {
                            RiskLevel.High -> "High risk"
                            RiskLevel.Medium -> "Review capabilities"
                            RiskLevel.Clean -> "Clean"
                        },
                        color = col,
                        fontWeight = FontWeight.Medium,
                    )
                    for (f in app.findings) {
                        Text("• $f", fontSize = 13.sp, color = col)
                    }
                    if (app.level != RiskLevel.Clean) {
                        Row(
                            Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            FilledTonalButton({
                                val willBlock = !blocked
                                c.save {
                                    if (blocked) {
                                        it[noWifi] = it[noWifi].orEmpty() - app.packageName
                                        it[noData] = it[noData].orEmpty() - app.packageName
                                    } else {
                                        it[noWifi] = it[noWifi].orEmpty() + app.packageName
                                        it[noData] = it[noData].orEmpty() + app.packageName
                                    }
                                }
                                if (willBlock && !vpnActive) {
                                    Toast.makeText(
                                            c,
                                            "Firewall rule saved — tap 'Start VPN to enforce' to block traffic now.",
                                            Toast.LENGTH_LONG,
                                        )
                                        .show()
                                }
                            }) {
                                Text(
                                    when {
                                        blocked && vpnActive -> "Firewall blocked • Undo"
                                        blocked -> "Rule saved (VPN off) • Undo"
                                        else -> "Cut off network"
                                    }
                                )
                            }
                            if (blocked && !vpnActive) {
                                Button(startVpn) { Text("Start VPN to enforce") }
                            }
                            OutlinedButton({
                                runCatching {
                                    c.startActivity(
                                        Intent(
                                            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                            Uri.fromParts("package", app.packageName, null),
                                        )
                                    )
                                }
                            }) {
                                Text("App info / Uninstall")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PhishingSection(p: Preferences) {
    val c = LocalContext.current
    val input by SecuritySessionStore.phishingInput.collectAsState()
    val checking by SecuritySessionStore.phishingChecking.collectAsState()
    val assessments by SecuritySessionStore.phishingAssessments.collectAsState()
    val noLinksFound by SecuritySessionStore.phishingNoLinks.collectAsState()

    val deniedSet = p[denied].orEmpty()

    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Panel {
                Title("Real-time phishing protection")
                SwitchLine("Threat Intelligence DNS blocklist", p[threats] != false) { on ->
                    c.save { it[threats] = on }
                }
                Hint(
                    "Blocks 125,000+ active phishing, scam, and malware domains across system-wide VPN DNS lookups (HaGeZi Threat Intelligence). Browse and Sandbox always check Threat Intelligence when anti-phishing guard is active."
                )
                SwitchLine("Heuristic anti-phishing guard in Browse", p[phishingGuard] != false) {
                    on ->
                    c.save { it[phishingGuard] = on }
                }
                Hint(
                    "Intercepts Punycode homograph lookalikes (xn--), brand-impersonating login domains, '@' credential tricks, raw-IP login traps, and delayed SPA password forms before credentials can be entered."
                )
            }
        }

        item {
            Panel {
                Title("Inspect suspicious link or message")
                Hint(
                    "Paste any link or SMS/chat message (or share text to AdShield from another app) to check for phishing without opening the page. Multi-link messages show the riskiest links first."
                )
                OutlinedTextField(
                    value = input,
                    onValueChange = { SecuritySessionStore.setPhishingInput(it) },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("https://… or suspicious message text") },
                    trailingIcon =
                        if (input.isNotEmpty()) {
                            {
                                IconButton({ SecuritySessionStore.setPhishingInput("") }) {
                                    Icon(Icons.Default.Clear, "Clear input")
                                }
                            }
                        } else null,
                    maxLines = 4,
                )
                Button(
                    onClick = { SecuritySessionStore.analyzePhishing(c, input) },
                    enabled = input.isNotBlank() && !checking,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (checking) "Analyzing…" else "Check for phishing")
                }
                if (checking) LinearProgressIndicator(Modifier.fillMaxWidth())
            }
        }

        if (noLinksFound && !checking) {
            item {
                Panel {
                    Title("No links or domains found")
                    Hint(
                        "No website address or URL was detected in that text. Still be cautious of urgent messages asking for OTP codes, callbacks, or remote-support apps."
                    )
                }
            }
        }

        items(assessments, key = { it.input }) { res ->
            val col = riskColor(res.level)
            val hostDom = domain(res.host)
            val alreadyBlocked = hostDom != null && hostDom in deniedSet
            Panel {
                Text(
                    res.host.ifEmpty { res.input.take(64) },
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 16.sp,
                )
                Text(
                    when (res.level) {
                        RiskLevel.High -> "High phishing / threat risk — Do not open"
                        RiskLevel.Medium -> "Suspicious signals — Verify sender carefully"
                        RiskLevel.Clean -> "No known phishing or lookalike indicators found"
                    },
                    color = col,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                )
                if (res.reasons.isEmpty()) {
                    Hint("Checked against HaGeZi Threat Intelligence, IDN homograph detection, and brand-spoofing rules.")
                } else {
                    for (reason in res.reasons) {
                        Text("• $reason", fontSize = 13.sp, color = col)
                    }
                }
                if (hostDom != null && res.level != RiskLevel.Clean) {
                    FilledTonalButton(
                        onClick = {
                            if (alreadyBlocked)
                                c.save { it[denied] = it[denied].orEmpty() - hostDom }
                            else c.rule(hostDom, false)
                        }
                    ) {
                        Text(
                            if (alreadyBlocked) "Blocked in DNS • Undo"
                            else "Block '$hostDom' across device"
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun CleanupSection() {
    val c = LocalContext.current
    val scope = rememberCoroutineScope()
    var categories by remember { mutableStateOf<List<CacheCategory>>(emptyList()) }
    var selectedKeys by rememberSaveable {
        mutableStateOf(
            setOf(
                "update_remains",
                "uninstall_remains",
                "app_cache",
                "web_cache",
                "temp_orphans",
            )
        )
    }
    var busyInternal by remember { mutableStateOf(false) }

    val folderResult by SecuritySessionStore.folderScanResult.collectAsState()
    val selectedFolderUris by SecuritySessionStore.selectedFolderUris.collectAsState()
    val scanningFolder by SecuritySessionStore.scanningFolder.collectAsState()

    suspend fun refreshInternal() {
        categories = inspectAppCaches(c)
    }

    LaunchedEffect(Unit) { refreshInternal() }

    val folderPicker =
        rememberLauncherForActivityResult(OpenDocumentTree()) { treeUri ->
            if (treeUri != null) {
                SecuritySessionStore.startFolderJunkScan(c, treeUri)
            }
        }

    val selectedCats = categories.filter { it.key in selectedKeys }
    val selectedInternalBytes = selectedCats.sumOf { it.bytes }
    val selectedGhostApps = selectedCats.sumOf { it.itemCount }
    val runsDbOrRamOptimize =
        "uninstall_remains" in selectedKeys || "temp_orphans" in selectedKeys
    val canCleanInternal =
        selectedKeys.isNotEmpty() &&
            !busyInternal &&
            (selectedInternalBytes > 0L || selectedGhostApps > 0 || runsDbOrRamOptimize)

    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Panel {
                Title("System update, uninstall & cache optimization")
                Hint(
                    "Non-destructively removes superseded update packages, ghost rules & stats left by uninstalled apps, compiled shader/script leftovers, and temporary caches while compacting SQLite and idle RAM."
                )
                for (cat in categories) {
                    val checked = cat.key in selectedKeys
                    val metric = cat.badge ?: formatBytes(cat.bytes)
                    Row(
                        Modifier.fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .toggleable(
                                value = checked,
                                role = Role.Checkbox,
                                onValueChange = { on ->
                                    selectedKeys =
                                        if (on) selectedKeys + cat.key
                                        else selectedKeys - cat.key
                                },
                            )
                            .padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(checked = checked, onCheckedChange = null)
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                "${cat.title} • $metric",
                                fontWeight = FontWeight.Medium,
                            )
                            Hint(cat.description)
                        }
                    }
                }
                Row(
                    Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = {
                            busyInternal = true
                            scope.launch {
                                val summary = cleanAppCaches(c, selectedKeys)
                                refreshInternal()
                                busyInternal = false
                                val parts = buildList {
                                    if (summary.freedBytes > 0L) {
                                        add("freed ${formatBytes(summary.freedBytes)}")
                                    }
                                    if (summary.prunedGhostApps > 0) {
                                        add("removed ${summary.prunedGhostApps} uninstalled app remain(s)")
                                    }
                                }
                                val msg =
                                    if (parts.isNotEmpty())
                                        "Optimized: " + parts.joinToString(" & ")
                                    else "Storage, database & memory optimized"
                                Toast.makeText(c, msg, Toast.LENGTH_LONG).show()
                            }
                        },
                        enabled = canCleanInternal,
                    ) {
                        Text(
                            when {
                                busyInternal -> "Optimizing…"
                                selectedInternalBytes > 0L && selectedGhostApps > 0 ->
                                    "Clean & optimize (${formatBytes(selectedInternalBytes)} + $selectedGhostApps ghost)"
                                selectedInternalBytes > 0L ->
                                    "Clean & optimize (${formatBytes(selectedInternalBytes)})"
                                selectedGhostApps > 0 ->
                                    "Clean $selectedGhostApps uninstalled app remain(s)"
                                runsDbOrRamOptimize -> "Optimize DB & RAM"
                                else -> "All clean (0 B)"
                            }
                        )
                    }
                    OutlinedButton({
                        runCatching {
                            c.startActivity(Intent(Settings.ACTION_INTERNAL_STORAGE_SETTINGS))
                        }
                    }) {
                        Text("System storage")
                    }
                }
            }
        }

        item {
            Panel {
                Title("Storage update, APK & uninstall remains scan")
                Hint(
                    "Pick Downloads or a shared folder to find already-installed / superseded update APKs, Android OTA update leftovers, orphaned folders from uninstalled apps, crash dumps, and abandoned .crdownload/.part/.tmp files. Items needing review stay unchecked by default."
                )
                FilledTonalButton(
                    onClick = { folderPicker.launch(null) },
                    enabled = !scanningFolder,
                ) {
                    Text(if (scanningFolder) "Scanning storage…" else "Scan folder for remains")
                }
                if (scanningFolder) LinearProgressIndicator(Modifier.fillMaxWidth())

                folderResult?.let { scan ->
                    val items = scan.items
                    if (scan.capReached) {
                        Hint(
                            "Scanned first ${scan.scannedCount} entries (safety cap reached so large folders stay responsive)."
                        )
                    }
                    if (items.isEmpty()) {
                        Hint(
                            "No update remains, uninstalled-app folders, or disposable temporary junk found in that folder."
                        )
                    } else {
                        val allKeys = remember(items) { items.map { it.uri.toString() }.toSet() }
                        val safeKeys =
                            remember(items) {
                                items
                                    .filter { it.defaultSelected }
                                    .map { it.uri.toString() }
                                    .toSet()
                            }
                        val allSelected = selectedFolderUris.size == allKeys.size
                        val picked = items.filter { it.uri.toString() in selectedFolderUris }
                        val pickedBytes = picked.sumOf { it.sizeBytes }
                        val updateCount = items.count { it.kind == RemainsKind.Update }
                        val uninstallCount = items.count { it.kind == RemainsKind.Uninstall }
                        val junkCount = items.count { it.kind == RemainsKind.Junk }

                        HorizontalDivider()
                        Text(
                            "Found ${items.size} remain(s): $updateCount update • $uninstallCount uninstall • $junkCount cache/temp",
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                        )
                        Row(
                            Modifier.horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton({
                                SecuritySessionStore.updateSelectedFolderUris(safeKeys)
                            }) {
                                Text("Safe only (${safeKeys.size})")
                            }
                            TextButton({
                                SecuritySessionStore.updateSelectedFolderUris(
                                    if (allSelected) emptySet() else allKeys
                                )
                            }) {
                                Text(if (allSelected) "Clear all" else "Select all (${allKeys.size})")
                            }
                        }
                        for (item in items) {
                            val key = item.uri.toString()
                            val checked = key in selectedFolderUris
                            val tagColor =
                                when (item.kind) {
                                    RemainsKind.Update -> MaterialTheme.colorScheme.primary
                                    RemainsKind.Uninstall ->
                                        riskColor(
                                            if (item.defaultSelected) RiskLevel.Clean
                                            else RiskLevel.Medium
                                        )
                                    RemainsKind.Junk -> LocalContentColor.current.copy(alpha = 0.8f)
                                }
                            Row(
                                Modifier.fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .toggleable(
                                        value = checked,
                                        role = Role.Checkbox,
                                        onValueChange = { on ->
                                            val next =
                                                if (on) selectedFolderUris + key
                                                else selectedFolderUris - key
                                            SecuritySessionStore.updateSelectedFolderUris(next)
                                        },
                                    )
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(checked = checked, onCheckedChange = null)
                                Spacer(Modifier.width(10.dp))
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        "${item.name} (${formatBytes(item.sizeBytes)})",
                                        fontWeight = FontWeight.Medium,
                                    )
                                    Text(
                                        "${item.kind.label} • ${item.reason}",
                                        fontSize = 13.sp,
                                        color = tagColor,
                                    )
                                }
                            }
                        }
                        Button(
                            onClick = {
                                val removedUris = picked.map { it.uri.toString() }.toSet()
                                scope.launch {
                                    val (deletedCount, freed) = deleteSelectedFolderJunk(c, picked)
                                    SecuritySessionStore.removeFolderJunkItems(removedUris)
                                    Toast.makeText(
                                            c,
                                            "Removed $deletedCount remain(s) (${formatBytes(freed)})",
                                            Toast.LENGTH_LONG,
                                        )
                                        .show()
                                }
                            },
                            enabled = picked.isNotEmpty(),
                        ) {
                            Text(
                                "Clean ${picked.size} item(s) (${formatBytes(pickedBytes)})"
                            )
                        }
                    }
                }
            }
        }
    }
}
