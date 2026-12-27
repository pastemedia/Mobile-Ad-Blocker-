package dev.adshield

import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.*
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.datastore.preferences.core.*
import androidx.work.*
import java.io.File
import kotlinx.coroutines.*

@Composable
fun Choices(options: List<String>, selected: String, change: (String) -> Unit) {
    Row(
        Modifier.horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        options.forEach { item -> FilterChip(selected == item, { change(item) }, { Text(item) }) }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProtectionControls(p: Preferences) {
    val c = LocalContext.current
    var editingTime by remember { mutableStateOf<Preferences.Key<Int>?>(null) }
    editingTime?.let { key ->
        val currentMinutes = p[key] ?: if (key == startAt) 480 else 1320
        val pickerState =
            rememberTimePickerState(
                initialHour = currentMinutes / 60,
                initialMinute = currentMinutes % 60,
                is24Hour = true,
            )
        AlertDialog(
            onDismissRequest = { editingTime = null },
            title = { Text(if (key == startAt) "Schedule start" else "Schedule end") },
            text = { TimePicker(state = pickerState) },
            confirmButton = {
                TextButton({
                    c.save { it[key] = pickerState.hour * 60 + pickerState.minute }
                    editingTime = null
                }) {
                    Text("Save")
                }
            },
            dismissButton = { TextButton({ editingTime = null }) { Text("Cancel") } },
        )
    }
    Panel {
        Title("Filtering")
        SwitchLine("Extra web ad domains", p[webAds] != false) { v -> c.save { it[webAds] = v } }
        Hint(
            "Applies across filtered apps and Browse. In other browsers, custom Secure DNS may skip VPN filtering. Check that Filter is on under Apps."
        )
        val gamingOn = p[game] == true
        Choices(modes, if (gamingOn) "" else (p[profile] ?: "Balanced")) { mode ->
            c.save {
                it[profile] = mode
                it[game] = false
            }
        }
        if (gamingOn) {
            FilterChip(
                selected = true,
                onClick = { c.save { it[game] = false } },
                label = { Text("Gaming mode (Pro) • Tap to exit") },
            )
            Hint("Gaming mode overrides your profile with Pro until turned off.")
        } else {
            Hint(
                "Light uses HaGeZi Light, Balanced uses Normal and Aggressive uses Pro. Stricter lists may interrupt apps."
            )
        }
        SwitchLine("Malware & phishing DNS feed", p[threats] != false) { v ->
            c.save { it[threats] = v }
        }
        Hint("Includes HaGeZi Threat Intelligence Mini in VPN DNS filtering.")
    }
    Panel {
        Title("DNS resolver")
        Choices(dnsModes, p[resolver] ?: "System") { v -> c.save { it[resolver] = v } }
        Hint(
            "System uses your network resolver. DoH and DoT send allowed lookups to Cloudflare over IPv4 or IPv6 HTTPS/TLS. If encryption fails, lookups fail."
        )
    }
    Panel {
        Title("Daily schedule")
        SwitchLine("Limit DNS filtering to hours", p[scheduleOn] == true) { v ->
            c.save { it[scheduleOn] = v }
        }
        if (p[scheduleOn] == true) {
            Row {
                for ((key, label) in listOf(startAt to "Start", stopAt to "End")) {
                    val m = p[key] ?: if (key == startAt) 480 else 1320
                    TextButton({ editingTime = key }) {
                        Text("$label %02d:%02d".format(m / 60, m % 60))
                    }
                }
            }
            Hint(
                "Local time. Equal times mean all day. Start the VPN once to arm the schedule. The firewall stays on outside these hours."
            )
        }
    }
}

@Composable
fun Transfers(p: Preferences) {
    val c = LocalContext.current
    val scope = rememberCoroutineScope()
    var pendingJson by remember { mutableStateOf<String?>(null) }
    var pendingSummary by remember { mutableStateOf<List<String>>(emptyList()) }
    val releaseWork by
        remember { WorkManager.getInstance(c).getWorkInfosForUniqueWorkFlow("manualRelease") }
            .collectAsState(emptyList())
    val checking =
        releaseWork.any {
            it.state == WorkInfo.State.RUNNING || it.state == WorkInfo.State.ENQUEUED
        }
    val cachedName = p[updatePath]
    val apkExists =
        remember(cachedName, releaseWork) {
            cachedName != null && File(c.cacheDir, cachedName).exists()
        }
    LaunchedEffect(cachedName, apkExists) {
        if (cachedName != null && !apkExists) {
            c.save {
                it.remove(updatePath)
                it.remove(updateSha256)
            }
        }
    }
    fun task(message: String, body: suspend () -> Unit) {
        scope.launch {
            val ok = withContext(Dispatchers.IO) { runCatching { body() }.isSuccess }
            Toast.makeText(
                    c,
                    if (ok) message else "Could not complete. Check the file or retry.",
                    Toast.LENGTH_LONG,
                )
                .show()
        }
    }
    val export =
        rememberLauncherForActivityResult(CreateDocument("application/json")) { uri ->
            if (uri != null)
                task("Settings saved") {
                    checkNotNull(c.contentResolver.openOutputStream(uri, "wt")).use {
                        it.write(backup(p).encodeToByteArray())
                    }
                }
        }
    val importDoc =
        rememberLauncherForActivityResult(OpenDocument()) { uri ->
            if (uri != null) {
                scope.launch {
                    val loaded =
                        withContext(Dispatchers.IO) {
                            runCatching {
                                val raw =
                                    openExternalContentStream(c, uri)
                                        .bytes(4_000_000)
                                        .decodeToString()
                                raw to summarizeBackupChanges(raw, p)
                            }.getOrNull()
                        }
                    if (loaded == null) {
                        Toast.makeText(
                                c,
                                "Invalid or untrusted backup file.",
                                Toast.LENGTH_LONG,
                            )
                            .show()
                    } else {
                        pendingJson = loaded.first
                        pendingSummary = loaded.second
                    }
                }
            }
        }
    if (pendingJson != null)
        AlertDialog(
            onDismissRequest = {
                pendingJson = null
                pendingSummary = emptyList()
            },
            title = { Text("Replace current settings?") },
            text = {
                Text(
                    "Only restore trusted backups. Summary of changes:\n\n" +
                        pendingSummary.joinToString("\n") { "• $it" } +
                        "\n\nCounters and logging preferences stay as they are."
                )
            },
            confirmButton = {
                TextButton({
                    val json = checkNotNull(pendingJson)
                    pendingJson = null
                    pendingSummary = emptyList()
                    task("Settings restored") { c.prefs.edit { restore(json, it) } }
                }) {
                    Text("Restore")
                }
            },
            dismissButton = {
                TextButton({
                    pendingJson = null
                    pendingSummary = emptyList()
                }) {
                    Text("Cancel")
                }
            },
        )
    val saveApk =
        rememberLauncherForActivityResult(
            CreateDocument("application/vnd.android.package-archive")
        ) { uri ->
            if (uri != null)
                task("Verified APK saved. Open it to install.") {
                    val file = File(c.cacheDir, "verified.apk")
                    val expectedSha = checkNotNull(p[updateSha256]) { "Missing verified digest" }
                    c.verifyApk(file)
                    val digest = java.security.MessageDigest.getInstance("SHA-256")
                    checkNotNull(c.contentResolver.openOutputStream(uri, "wt")).use { out ->
                        java.security.DigestInputStream(file.inputStream(), digest).use { stream ->
                            stream.copyTo(out)
                        }
                    }
                    val exportedSha = digest.digest().joinToString("") { "%02x".format(it) }
                    if (exportedSha != expectedSha) {
                        runCatching { android.provider.DocumentsContract.deleteDocument(c.contentResolver, uri) }
                        error("APK digest changed during export")
                    }
                }
        }
    Panel {
        Title("AdShield 2.2.1")
        SwitchLine("Daily app update check", p[checkApk] != false) { v ->
            c.save { it[checkApk] = v }
        }
        Hint(
            "On unmetered networks, check GitHub and download newer releases for signature verification. Installation is manual."
        )
        if (checking) LinearProgressIndicator(Modifier.fillMaxWidth())
        p[updateMessage]?.let { Hint(it) }
        TextButton(
            {
                val req =
                    OneTimeWorkRequestBuilder<ReleaseCheck>()
                        .setInputData(workDataOf("manual" to true))
                        .build()
                WorkManager.getInstance(c)
                    .enqueueUniqueWork("manualRelease", ExistingWorkPolicy.KEEP, req)
                Toast.makeText(c, "Checking GitHub…", Toast.LENGTH_SHORT).show()
            },
            enabled = !checking,
        ) {
            Text(if (checking) "Checking…" else "Check now")
        }
        if (apkExists) Button({ saveApk.launch("AdShield.apk") }) { Text("Save verified APK") }
    }
    Panel {
        Title("Backup & restore")
        Hint(
            "JSON includes package names and custom rules. Keep it private. History and counters are excluded."
        )
        Row {
            TextButton({ export.launch("AdShield-settings.json") }) { Text("Back up") }
            TextButton({
                importDoc.launch(
                    arrayOf("application/json", "text/plain", "application/octet-stream")
                )
            }) {
                Text("Restore")
            }
        }
    }
}

@Composable
fun NetworkStatus(p: Preferences, active: Boolean) {
    val c = LocalContext.current
    val privateDns by privateDnsWarning.collectAsState()
    val captive by captivePortalWarning.collectAsState()
    val bypass by bypassWarning.collectAsState()
    val blocked by dropped.collectAsState()
    val running by status.collectAsState()
    Panel {
        SwitchLine("Gaming mode", p[game] == true) { v -> c.save { it[game] = v } }
        if (p[game] == true) {
            Hint(
                "Uses Pro for all apps. Reward pause suspends DNS filtering for one minute. Firewall rules stay active."
            )
            if (active) OutlinedButton({ c.command(WAIT, 1) }) { Text("Reward pause • 1 min") }
        } else Hint("${p[profile] ?: "Balanced"}  •  ${p[resolver] ?: "System"} DNS")
        if (running.running()) {
            if (captive && (p[resolver] ?: "System") != "System") {
                Text("Captive portal Wi-Fi", color = MaterialTheme.colorScheme.error)
                Hint(
                    "Public Wi-Fi sign-in pages may fail while DoH or DoT is enabled. Pause protection or switch to System DNS to sign in."
                )
            }
            if (privateDns || bypass)
                Text("Possible DNS bypass", color = MaterialTheme.colorScheme.error)
            if (privateDns)
                Hint("Android reports Private DNS on this network. Some lookups may skip AdShield.")
            if (bypass)
                Hint(
                    "A connection used an external DNS port or a known encrypted resolver address. This is a signal, not proof."
                )
            if (p[noWifi].orEmpty().isNotEmpty() || p[noData].orEmpty().isNotEmpty())
                Hint("Firewall dropped $blocked packets this session")
        }
    }
}
