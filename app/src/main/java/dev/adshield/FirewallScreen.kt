package dev.adshield

import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import android.widget.Toast
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.datastore.preferences.core.Preferences
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal data class FirewallAppEntry(val pkg: String, val label: String, val launcher: Boolean)

@SuppressLint("QueryPermissionsNeeded")
@Composable
fun FirewallScreen(p: Preferences, startVpn: () -> Unit) {
    val c = LocalContext.current
    val vpnState by status.collectAsState()
    val relayOn by relayRunning.collectAsState()
    val transport by activeTransport.collectAsState()
    val droppedCount by dropped.collectAsState()

    var search by rememberSaveable { mutableStateOf("") }
    var filterMode by rememberSaveable { mutableStateOf("all") }
    var sortByHits by rememberSaveable { mutableStateOf(false) }
    var showSystem by rememberSaveable { mutableStateOf(false) }
    var confirmClear by remember { mutableStateOf(false) }

    fun remindIfVpnOff() {
        if (!vpnState.running()) {
            Toast.makeText(
                    c,
                    "Rule saved — tap 'Start VPN firewall' to enforce now.",
                    Toast.LENGTH_SHORT,
                )
                .show()
        }
    }

    val apps by
        produceState<List<FirewallAppEntry>?>(null) {
            value =
                withContext(Dispatchers.IO) {
                    val pm = c.packageManager
                    val launchers =
                        pm.queryIntentActivities(
                                Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),
                                0,
                            )
                            .associate {
                                it.activityInfo.packageName to it.loadLabel(pm).toString()
                            }
                    pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
                        .filter { info ->
                            info.packageName != c.packageName &&
                                (info.packageName in launchers ||
                                    info.requestedPermissions?.contains(
                                        android.Manifest.permission.INTERNET
                                    ) == true)
                        }
                        .map { info ->
                            val pkg = info.packageName
                            val label =
                                launchers[pkg]
                                    ?: info.applicationInfo
                                        ?.loadLabel(pm)
                                        ?.toString()
                                        ?.takeIf { it.isNotBlank() }
                                    ?: pkg
                            FirewallAppEntry(pkg, label, pkg in launchers)
                        }
                        .distinctBy { it.pkg }
                        .sortedBy { it.label.lowercase() }
                }
        }

    val totals by remember { History.get(c).totals() }.collectAsState(emptyList())
    val counts = remember(totals) { totals.associate { it.app to it.count } }

    val wifiBlocked = p[noWifi].orEmpty()
    val dataBlocked = p[noData].orEmpty()
    val excludedSet = p[exclusions].orEmpty()
    val firewallPkgs = wifiBlocked + dataBlocked
    val modifiedPkgs = firewallPkgs + excludedSet

    val blockedChipColors =
        FilterChipDefaults.filterChipColors(
            selectedContainerColor = MaterialTheme.colorScheme.errorContainer,
            selectedLabelColor = MaterialTheme.colorScheme.onErrorContainer,
        )

    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text("Reset all app firewall blocks?") },
            text = {
                Text(
                    "This restores Wi-Fi and Mobile access for ${firewallPkgs.size} restricted app(s). DNS filter exclusions and custom domain rules stay untouched."
                )
            },
            confirmButton = {
                TextButton({
                    confirmClear = false
                    c.save {
                        it[noWifi] = emptySet()
                        it[noData] = emptySet()
                    }
                }) {
                    Text("Reset blocks")
                }
            },
            dismissButton = { TextButton({ confirmClear = false }) { Text("Cancel") } },
        )
    }

    val results =
        apps
            .orEmpty()
            .filter { entry ->
                val matchesFilter =
                    when (filterMode) {
                        "firewall" -> entry.pkg in firewallPkgs
                        "dns" -> entry.pkg in excludedSet
                        else -> true
                    }
                matchesFilter &&
                    (showSystem || entry.launcher || entry.pkg in modifiedPkgs) &&
                    (entry.label.contains(search, true) || entry.pkg.contains(search, true))
            }
            .let { list ->
                if (sortByHits)
                    list.sortedWith(
                        compareByDescending<FirewallAppEntry> { counts[it.pkg] ?: 0L }
                            .thenBy { it.label.lowercase() }
                    )
                else list
            }

    val transportLabel =
        when (transport) {
            1 -> "Wi-Fi"
            2 -> "Mobile data"
            else -> "Standby"
        }

    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Panel {
                Title("Local firewall status")
                val statusText =
                    when {
                        !vpnState.running() -> "VPN off • Start protection to enforce firewall rules"
                        relayOn ->
                            "Relay active on $transportLabel • ${wifiBlocked.size} Wi-Fi / ${dataBlocked.size} Mobile app rule(s)"
                        else -> "DNS-only tunnel on $transportLabel • No active packet rules"
                    }
                Hint(statusText)
                if (!vpnState.running()) {
                    FilledTonalButton(startVpn) { Text("Start VPN firewall") }
                }
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("Dropped packets: %,d".format(droppedCount))
                    Row {
                        if (droppedCount > 0L) {
                            TextButton({ dropped.value = 0L }) { Text("Reset count") }
                        }
                        if (firewallPkgs.isNotEmpty()) {
                            TextButton({ confirmClear = true }) { Text("Reset rules") }
                        }
                    }
                }
                HorizontalDivider()
                SwitchLine("Block exploit & lateral ports", p[blockRiskyPorts] == true) { on ->
                    c.save { it[blockRiskyPorts] = on }
                    if (on) remindIfVpnOff()
                }
                Hint("Drops Telnet (23), RPC/NetBIOS (135–139), SMB (445), and wireless ADB (5555).")
                SwitchLine("Strict DNS (block port 53/853 & DoH IPs)", p[strictDns] == true) { on ->
                    c.save { it[strictDns] = on }
                    if (on) remindIfVpnOff()
                }
                Hint(
                    "Drops external port 53, DoT port 853, and known public DoH/DoQ resolver IPs on port 443 so apps fall back to AdShield’s DNS."
                )
            }
        }

        item {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Hint(
                    "Blocked DNS queries since v2 • Unattributed ${counts["Unattributed"] ?: 0}. Note: Untrusted apps can delegate transfers to Android’s Download Manager unless restricted under System apps."
                )
                OutlinedTextField(
                    search,
                    { search = it },
                    Modifier.fillMaxWidth(),
                    label = { Text("Search apps or packages") },
                    trailingIcon =
                        if (search.isNotEmpty()) {
                            {
                                IconButton({ search = "" }) {
                                    Icon(Icons.Default.Clear, "Clear search")
                                }
                            }
                        } else null,
                    singleLine = true,
                )
                Row(
                    Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    FilterChip(
                        filterMode == "firewall",
                        { filterMode = if (filterMode == "firewall") "all" else "firewall" },
                        { Text("Firewall (${firewallPkgs.size})") },
                    )
                    FilterChip(
                        filterMode == "dns",
                        { filterMode = if (filterMode == "dns") "all" else "dns" },
                        { Text("DNS excluded (${excludedSet.size})") },
                    )
                    FilterChip(
                        sortByHits,
                        { sortByHits = !sortByHits },
                        { Text("Most blocked") },
                    )
                    FilterChip(
                        showSystem,
                        { showSystem = !showSystem },
                        { Text("System apps") },
                    )
                }
            }
        }

        if (apps == null) {
            item {
                Row(
                    Modifier.fillMaxWidth().padding(vertical = 24.dp),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.5.dp)
                    Spacer(Modifier.width(12.dp))
                    Hint("Loading installed apps…")
                }
            }
        } else if (results.isEmpty()) {
            item { Hint("No matching apps") }
        } else {
            items(results, key = { it.pkg }) { entry ->
                val pkg = entry.pkg
                val wifiAllowed = pkg !in wifiBlocked
                val mobileAllowed = pkg !in dataBlocked
                val dnsFiltered = pkg !in excludedSet
                val completelyBlocked = !wifiAllowed && !mobileAllowed
                Column(Modifier.padding(vertical = 4.dp)) {
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Title(entry.label)
                            Hint(
                                "${counts[pkg] ?: 0} blocked DNS requests" +
                                    if (!entry.launcher) " • System" else ""
                            )
                        }
                        TextButton({
                            runCatching {
                                c.startActivity(
                                    Intent(
                                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                        Uri.fromParts("package", pkg, null),
                                    )
                                )
                            }
                        }) {
                            Text("Info")
                        }
                    }
                    Row(
                        Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        FilterChip(
                            selected = true,
                            onClick = {
                                val addingBlock = wifiAllowed
                                c.save {
                                    val set = it[noWifi].orEmpty()
                                    it[noWifi] = if (pkg in set) set - pkg else set + pkg
                                }
                                if (addingBlock) remindIfVpnOff()
                            },
                            label = { Text(if (wifiAllowed) "Wi-Fi on" else "Wi-Fi blocked") },
                            colors =
                                if (wifiAllowed) FilterChipDefaults.filterChipColors()
                                else blockedChipColors,
                        )
                        FilterChip(
                            selected = true,
                            onClick = {
                                val addingBlock = mobileAllowed
                                c.save {
                                    val set = it[noData].orEmpty()
                                    it[noData] = if (pkg in set) set - pkg else set + pkg
                                }
                                if (addingBlock) remindIfVpnOff()
                            },
                            label = { Text(if (mobileAllowed) "Mobile on" else "Mobile blocked") },
                            colors =
                                if (mobileAllowed) FilterChipDefaults.filterChipColors()
                                else blockedChipColors,
                        )
                        FilterChip(
                            selected = completelyBlocked,
                            onClick = {
                                val addingBlock = !completelyBlocked
                                c.save {
                                    if (completelyBlocked) {
                                        it[noWifi] = it[noWifi].orEmpty() - pkg
                                        it[noData] = it[noData].orEmpty() - pkg
                                    } else {
                                        it[noWifi] = it[noWifi].orEmpty() + pkg
                                        it[noData] = it[noData].orEmpty() + pkg
                                    }
                                }
                                if (addingBlock) remindIfVpnOff()
                            },
                            label = { Text(if (completelyBlocked) "All blocked" else "Block all") },
                            colors = blockedChipColors,
                        )
                        FilterChip(
                            selected = dnsFiltered,
                            onClick = {
                                c.save {
                                    val set = it[exclusions].orEmpty()
                                    it[exclusions] = if (pkg in set) set - pkg else set + pkg
                                }
                            },
                            label = { Text(if (dnsFiltered) "DNS filter on" else "DNS excluded") },
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    HorizontalDivider()
                }
            }
        }
    }
}
