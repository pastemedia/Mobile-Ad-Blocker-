package dev.adshield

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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.datastore.preferences.core.Preferences
import java.io.File
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.Dispatchers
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
                val f = File(context.filesDir, "threat.txt")
                val custom =
                    if (f.exists()) runCatching { Filter.parse(f.inputStream()) }.getOrNull()
                    else null
                val entries = custom ?: Filter.parse(context.assets.open("threat.txt"))
                Filter(entries, p[allowed].orEmpty(), p[denied].orEmpty())
            }
            .getOrNull()
    }

@Composable
fun SecurityScreen(
    p: Preferences,
    requestedSection: Int = -1,
    sharedQuery: String? = null,
    onConsumeRequest: () -> Unit = {},
) {
    var section by rememberSaveable { mutableIntStateOf(0) }
    var prefilledLink by rememberSaveable { mutableStateOf("") }

    LaunchedEffect(requestedSection, sharedQuery) {
        if (requestedSection in 0..3) {
            section = requestedSection
            if (!sharedQuery.isNullOrBlank()) {
                prefilledLink = sharedQuery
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
            1 -> MalwareScannerSection(p)
            2 ->
                PhishingSection(
                    p = p,
                    externalQuery = prefilledLink,
                    onClearExternal = { prefilledLink = "" },
                )
            3 -> CleanupSection()
        }
    }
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
                            else -> "Sandbox scan could not complete"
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
                    "Downloads from AdShield Browse and files shared or imported here stay isolated in private app storage. Each file is scanned for disguised executables, archive exploits, active scripts, and Threat-Intelligence domains before you release it to Downloads."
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
                            Text("Clear released ($finishedCount)")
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
                        "Download any HTTPS file in AdShield Browse, share an attachment to AdShield, or tap 'Import & scan file' or 'Test EICAR' above."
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
                            SandboxState.Failed -> "Rejected / download failed"
                        }
                    Text(entry.originalName, fontWeight = FontWeight.SemiBold, fontSize = 16.sp)
                    Text(statusLabel, color = badgeColor, fontWeight = FontWeight.Medium)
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
private fun MalwareScannerSection(p: Preferences) {
    val c = LocalContext.current
    val scope = rememberCoroutineScope()
    var scanningApps by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf(0 to 0) }
    var appReports by remember { mutableStateOf<List<AppScanReport>?>(null) }
    var showAllApps by rememberSaveable { mutableStateOf(false) }

    var scanningFile by remember { mutableStateOf(false) }
    var lastFileReport by remember { mutableStateOf<FileScanReport?>(null) }

    val filePicker =
        rememberLauncherForActivityResult(OpenDocument()) { uri ->
            if (uri != null) {
                scanningFile = true
                scope.launch {
                    val report =
                        withContext(Dispatchers.IO) {
                            val cr = c.contentResolver
                            var name = "selected_file"
                            runCatching {
                                cr.query(
                                        uri,
                                        arrayOf(OpenableColumns.DISPLAY_NAME),
                                        null,
                                        null,
                                        null,
                                    )
                                    ?.use { cur ->
                                        if (cur.moveToFirst()) {
                                            val idx =
                                                cur.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                                            if (idx >= 0 && !cur.isNull(idx)) {
                                                name = cur.getString(idx)
                                            }
                                        }
                                    }
                            }
                            val tmp = File.createTempFile("scan-", ".bin", c.cacheDir)
                            try {
                                checkNotNull(cr.openInputStream(uri)).use { input ->
                                    tmp.outputStream().use { out ->
                                        input.copyBounded(out, 150_000_000)
                                    }
                                }
                                val tf = loadLocalThreatFilter(c, p)
                                scanFile(tmp, name, tf)
                            } finally {
                                tmp.delete()
                            }
                        }
                    lastFileReport = report
                    scanningFile = false
                }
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
                    "Audits installed apps for banking-overlay trojan permissions, stalkerware hidden-boot agents, namespace spoofing, and debug certificates, or inspects individual APK/PDF/archive files completely offline."
                )
                Row(
                    Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        {
                            scanningApps = true
                            progress = 0 to 0
                            scope.launch {
                                val res =
                                    withContext(Dispatchers.IO) {
                                        scanInstalledApps(c) { done, total ->
                                            progress = done to total
                                        }
                                    }
                                appReports = res
                                scanningApps = false
                            }
                        },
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
                        TextButton({ lastFileReport = null }) { Text("Dismiss") }
                    }
                    Text(
                        when (rep.level) {
                            RiskLevel.High -> "High risk / threat signature detected"
                            RiskLevel.Medium -> "Caution • Review findings"
                            RiskLevel.Clean -> "No malware or exploit indicators found"
                        },
                        color = col,
                        fontWeight = FontWeight.SemiBold,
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
                    Title("App scan summary (${list.size} packages)")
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
                                c.save {
                                    if (blocked) {
                                        it[noWifi] = it[noWifi].orEmpty() - app.packageName
                                        it[noData] = it[noData].orEmpty() - app.packageName
                                    } else {
                                        it[noWifi] = it[noWifi].orEmpty() + app.packageName
                                        it[noData] = it[noData].orEmpty() + app.packageName
                                    }
                                }
                            }) {
                                Text(
                                    if (blocked) "Firewall blocked • Undo"
                                    else "Cut off network"
                                )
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
private fun PhishingSection(
    p: Preferences,
    externalQuery: String,
    onClearExternal: () -> Unit,
) {
    val c = LocalContext.current
    val scope = rememberCoroutineScope()
    var input by rememberSaveable { mutableStateOf("") }
    var checking by remember { mutableStateOf(false) }
    var assessments by remember { mutableStateOf<List<PhishingAssessment>>(emptyList()) }

    suspend fun runAnalysis(raw: String) {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            assessments = emptyList()
            return
        }
        checking = true
        val tf = loadLocalThreatFilter(c, p)
        val targets = extractUrls(trimmed).ifEmpty { listOf(trimmed) }
        assessments = targets.map { assessPhishing(it, tf) }
        checking = false
    }

    LaunchedEffect(externalQuery) {
        if (externalQuery.isNotBlank()) {
            input = externalQuery
            onClearExternal()
            runAnalysis(externalQuery)
        }
    }

    val deniedSet = p[denied].orEmpty()

    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Panel {
                Title("Real-time phishing protection")
                SwitchLine("Threat Intelligence DNS & web shield", p[threats] == true) { on ->
                    c.save { it[threats] = on }
                }
                Hint(
                    "Blocks 125,000+ active phishing, scam, and malware domains across VPN DNS lookups, Browse, and file scans using HaGeZi Threat Intelligence."
                )
                SwitchLine("Heuristic anti-phishing guard in Browse", p[phishingGuard] != false) {
                    on ->
                    c.save { it[phishingGuard] = on }
                }
                Hint(
                    "Intercepts Punycode homograph lookalikes (xn--), brand-impersonating login domains, '@' credential tricks, raw-IP login traps, and suspicious password forms before credentials can be entered."
                )
            }
        }

        item {
            Panel {
                Title("Inspect suspicious link or message")
                Hint(
                    "Paste any link or SMS/chat message (or share text to AdShield from another app) to check for phishing without opening the page."
                )
                OutlinedTextField(
                    value = input,
                    onValueChange = { input = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("https://… or suspicious message text") },
                    trailingIcon =
                        if (input.isNotEmpty()) {
                            {
                                IconButton({
                                    input = ""
                                    assessments = emptyList()
                                }) {
                                    Icon(Icons.Default.Clear, "Clear input")
                                }
                            }
                        } else null,
                    maxLines = 4,
                )
                Button(
                    onClick = { scope.launch { runAnalysis(input) } },
                    enabled = input.isNotBlank() && !checking,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (checking) "Analyzing…" else "Check for phishing")
                }
                if (checking) LinearProgressIndicator(Modifier.fillMaxWidth())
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
        mutableStateOf(setOf("app_cache", "web_cache", "temp_orphans"))
    }
    var busyInternal by remember { mutableStateOf(false) }

    var folderItems by remember { mutableStateOf<List<FolderJunkItem>?>(null) }
    var selectedFolderUris by remember { mutableStateOf<Set<String>>(emptySet()) }
    var scanningFolder by remember { mutableStateOf(false) }

    suspend fun refreshInternal() {
        categories = inspectAppCaches(c)
    }

    LaunchedEffect(Unit) { refreshInternal() }

    val folderPicker =
        rememberLauncherForActivityResult(OpenDocumentTree()) { treeUri ->
            if (treeUri != null) {
                scanningFolder = true
                scope.launch {
                    val items = scanFolderForSafeJunk(c, treeUri)
                    folderItems = items
                    selectedFolderUris =
                        items
                            .filter { it.defaultSelected }
                            .map { it.uri.toString() }
                            .toSet()
                    scanningFolder = false
                }
            }
        }

    val selectedInternalBytes =
        categories.filter { it.key in selectedKeys }.sumOf { it.bytes }

    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Panel {
                Title("Non-destructive cache & junk cleanup")
                Hint(
                    "Safely reclaims temporary cache and abandoned staging files without touching your custom domain rules, firewall rules, active blocklists, photos, or documents."
                )
                for (cat in categories) {
                    val checked = cat.key in selectedKeys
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
                                "${cat.title} • ${formatBytes(cat.bytes)}",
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
                                val freed = cleanAppCaches(c, selectedKeys)
                                refreshInternal()
                                busyInternal = false
                                Toast.makeText(
                                        c,
                                        "Cleaned ${formatBytes(freed)} safely",
                                        Toast.LENGTH_LONG,
                                    )
                                    .show()
                            }
                        },
                        enabled = selectedKeys.isNotEmpty() && !busyInternal,
                    ) {
                        Text(
                            if (busyInternal) "Cleaning…"
                            else "Clean selected (${formatBytes(selectedInternalBytes)})"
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
                Title("Shared folder safe junk scan")
                Hint(
                    "Pick a folder (such as Downloads) to check only for incomplete .crdownload/.part stubs, 0-byte .tmp files, and OS thumbnail clutter (Thumbs.db, .DS_Store). Every item is previewed before removal."
                )
                FilledTonalButton(
                    onClick = { folderPicker.launch(null) },
                    enabled = !scanningFolder,
                ) {
                    Text(if (scanningFolder) "Scanning folder…" else "Choose folder to scan")
                }
                if (scanningFolder) LinearProgressIndicator(Modifier.fillMaxWidth())

                folderItems?.let { items ->
                    if (items.isEmpty()) {
                        Hint("No disposable temporary junk or partial stubs found in that folder.")
                    } else {
                        val picked =
                            items.filter { it.uri.toString() in selectedFolderUris }
                        val pickedBytes = picked.sumOf { it.sizeBytes }
                        HorizontalDivider()
                        Text(
                            "Found ${items.size} disposable item(s)",
                            fontWeight = FontWeight.SemiBold,
                        )
                        for (item in items) {
                            val key = item.uri.toString()
                            val checked = key in selectedFolderUris
                            Row(
                                Modifier.fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .toggleable(
                                        value = checked,
                                        role = Role.Checkbox,
                                        onValueChange = { on ->
                                            selectedFolderUris =
                                                if (on) selectedFolderUris + key
                                                else selectedFolderUris - key
                                        },
                                    )
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(checked = checked, onCheckedChange = null)
                                Spacer(Modifier.width(10.dp))
                                Column(Modifier.weight(1f)) {
                                    Text("${item.name} (${formatBytes(item.sizeBytes)})")
                                    Hint(item.reason)
                                }
                            }
                        }
                        Button(
                            onClick = {
                                scope.launch {
                                    val (deletedCount, freed) =
                                        deleteSelectedFolderJunk(c, picked)
                                    folderItems =
                                        items.filterNot {
                                            it.uri.toString() in selectedFolderUris
                                        }
                                    selectedFolderUris = emptySet()
                                    Toast.makeText(
                                            c,
                                            "Removed $deletedCount item(s) (${formatBytes(freed)})",
                                            Toast.LENGTH_LONG,
                                        )
                                        .show()
                                }
                            },
                            enabled = picked.isNotEmpty(),
                        ) {
                            Text(
                                "Remove ${picked.size} item(s) (${formatBytes(pickedBytes)})"
                            )
                        }
                    }
                }
            }
        }
    }
}
