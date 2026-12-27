package dev.adshield

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.*
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.*
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.*
import androidx.datastore.preferences.core.*
import androidx.work.*
import java.text.DateFormat
import java.time.LocalDate
import java.time.format.TextStyle
import java.util.Locale
import kotlinx.coroutines.*

val green = Color(0xFF007B59)
val mint = Color(0xFF54E4B0)

@Composable
fun AdShieldTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    MaterialTheme(
        colorScheme =
            if (dark)
                darkColorScheme(
                    primary = mint,
                    onPrimary = Color(0xff003829),
                    background = Color(0xff0C1716),
                    surface = Color(0xff142320),
                    secondaryContainer = Color(0xff234C40),
                )
            else
                lightColorScheme(
                    primary = green,
                    background = Color(0xffF3F7F6),
                    surface = Color.White,
                    secondaryContainer = Color(0xffC5F4E2),
                    onSecondaryContainer = Color(0xff004632),
                ),
        content = content,
    )
}

class MainActivity : ComponentActivity() {
    private val approval =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            if (it.resultCode == RESULT_OK) command(START)
            else
                Toast.makeText(this, "VPN permission is needed to filter ads", Toast.LENGTH_LONG)
                    .show()
        }
    private val notifications =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { startVpn() }

    private fun startVpn() {
        val prompt = VpnService.prepare(this)
        if (prompt != null) approval.launch(prompt) else command(START)
    }

    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        enableEdgeToEdge()
        schedule(this)
        setContent {
            AdShieldTheme {
                val conf by prefs.data.collectAsState(initial = emptyPreferences())
                var page by rememberSaveable { mutableIntStateOf(0) }
                val tabs = listOf("Home", "Apps", "Activity", "Settings")
                val icons =
                    listOf(
                        Icons.Default.Home,
                        Icons.AutoMirrored.Filled.List,
                        Icons.Default.DateRange,
                        Icons.Default.Settings,
                    )
                Scaffold(
                    bottomBar = {
                        NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                            tabs.forEachIndexed { index, label ->
                                NavigationBarItem(
                                    page == index,
                                    { page = index },
                                    { Icon(icons[index], null) },
                                    label = { Text(label) },
                                )
                            }
                        }
                    }
                ) { insets ->
                    Column(Modifier.padding(insets).fillMaxSize().padding(horizontal = 20.dp)) {
                        Row(
                            Modifier.fillMaxWidth().padding(vertical = 16.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                painterResource(R.drawable.shield),
                                null,
                                Modifier.size(28.dp),
                                MaterialTheme.colorScheme.primary,
                            )
                            Spacer(Modifier.width(9.dp))
                            Text(
                                if (page == 0) "AdShield" else tabs[page],
                                fontWeight = FontWeight.Bold,
                                fontSize = 24.sp,
                            )
                        }
                        when (page) {
                            0 ->
                                Home(conf) {
                                    if (
                                        Build.VERSION.SDK_INT >= 33 &&
                                            checkSelfPermission(
                                                android.Manifest.permission.POST_NOTIFICATIONS
                                            ) != PackageManager.PERMISSION_GRANTED
                                    )
                                        notifications.launch(
                                            android.Manifest.permission.POST_NOTIFICATIONS
                                        )
                                    else startVpn()
                                }
                            1 -> Apps(conf)
                            2 -> ActivityLog(conf)
                            3 -> Settings(conf)
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun Panel(body: @Composable ColumnScope.() -> Unit) {
    Surface(Modifier.fillMaxWidth(), shape = RoundedCornerShape(22.dp)) {
        Column(
            Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            content = body,
        )
    }
}

@Composable fun Title(s: String) = Text(s, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)

@Composable
fun Hint(s: String) =
    Text(
        s,
        color = LocalContentColor.current.copy(alpha = .72f),
        fontSize = 14.sp,
        lineHeight = 20.sp,
    )

@Composable
fun SwitchLine(s: String, value: Boolean, change: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth()
            .defaultMinSize(minHeight = 48.dp)
            .clip(RoundedCornerShape(10.dp))
            .toggleable(value = value, role = Role.Switch, onValueChange = change),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(s, Modifier.weight(1f).padding(end = 12.dp))
        Switch(value, null)
    }
}

fun Context.save(edit: (MutablePreferences) -> Unit) {
    val c = applicationContext
    appScope.launch { c.prefs.edit { edit(it) } }
}

internal fun compactCount(n: Long): String =
    when {
        n <= 0L -> ""
        n < 1000L -> n.toString()
        n < 1_000_000L -> "%.1fk".format(Locale.US, n / 1000.0).replace(".0k", "k")
        else -> "%.1fM".format(Locale.US, n / 1_000_000.0).replace(".0M", "M")
    }

@Composable
fun Home(p: Preferences, start: () -> Unit) {
    val c = LocalContext.current
    val state by status.collectAsState()
    val active = state == Status.Active
    val paused = state == Status.Paused
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(paused) {
        nowMs = System.currentTimeMillis()
        while (paused) {
            delay(1000)
            nowMs = System.currentTimeMillis()
        }
    }
    val tone =
        when {
            active -> MaterialTheme.colorScheme.primary
            paused -> if (isSystemInDarkTheme()) Color(0xffffbf59) else Color(0xff995500)
            else -> if (isSystemInDarkTheme()) Color(0xff9CAFAE) else Color(0xff546663)
        }
    val db = remember { History.get(c).days() }
    val days by db.collectAsState(emptyList())
    val today = LocalDate.now()
    val counts = days.associate { it.day to it.count }
    val week = (6 downTo 0).map { today.minusDays(it.toLong()) }
    Column(
        Modifier.verticalScroll(rememberScrollState()).padding(bottom = 20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Spacer(Modifier.height(2.dp))
        val untilMs = p[pause] ?: 0L
        val leftSec = ((untilMs - nowMs + 999L) / 1000L).coerceAtLeast(0L)
        val label =
            when (state) {
                Status.Active -> "Protection on"
                Status.Starting -> "Starting…"
                Status.Paused ->
                    if (leftSec in 1..119) "Paused • ${leftSec}s left"
                    else
                        "Paused until " +
                            DateFormat.getTimeInstance(DateFormat.SHORT)
                                .format(java.util.Date(untilMs))
                Status.Scheduled -> "Outside schedule"
                Status.Failed -> "Couldn’t start VPN"
                else -> "Protection off"
            }
        val actionLabel =
            when {
                active || state == Status.Scheduled -> "Stop"
                paused -> "Resume"
                else -> "Enable"
            }
        Box(
            Modifier.size(174.dp)
                .clip(CircleShape)
                .background(tone.copy(.09f))
                .clickable(
                    enabled = state != Status.Starting,
                    role = Role.Button,
                    onClickLabel = actionLabel,
                ) {
                    if (active || state == Status.Scheduled) c.command(STOP) else start()
                },
            contentAlignment = Alignment.Center,
        ) {
            Box(
                Modifier.size(140.dp).background(tone.copy(.14f), CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(painterResource(R.drawable.shield), label, Modifier.size(94.dp), tone)
            }
        }
        Text(label, fontWeight = FontWeight.Bold, fontSize = 24.sp, color = tone)
        Hint(
            if (active || state == Status.Scheduled) "Tap the shield to stop"
            else if (paused) "Tap the shield to resume"
            else "Tap the shield to start local DNS filtering"
        )
        if (active)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("Pause")
                listOf(5, 15, 30).forEach { m ->
                    OutlinedButton(
                        { c.command(WAIT, m) },
                        contentPadding = PaddingValues(horizontal = 12.dp),
                    ) {
                        Text("$m min")
                    }
                }
            }
        if (paused) TextButton({ c.command(STOP) }) { Text("Stop VPN") }
        FilledTonalButton(
            { c.startActivity(Intent(c, BrowseActivity::class.java)) },
            Modifier.fillMaxWidth(),
        ) {
            Text("Browse with ad blocking")
        }
        Hint("Browse blocks ad requests and hides common ad spaces, even when the VPN is off.")
        NetworkStatus(p, active)
        Panel {
            Title("Blocked DNS requests")
            Row(Modifier.fillMaxWidth()) {
                listOf(
                        "Today" to (counts[today.toString()] ?: 0L),
                        "All time" to counts.values.sum(),
                    )
                    .forEach { (title, num) ->
                        Column(Modifier.weight(1f)) {
                            Text("%,d".format(num), fontSize = 26.sp, fontWeight = FontWeight.Bold)
                            Hint(title)
                        }
                    }
            }
            HorizontalDivider()
            val peak = week.maxOf { counts[it.toString()] ?: 0L }.coerceAtLeast(1)
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Bottom) {
                week.forEach { day ->
                    val n = counts[day.toString()] ?: 0L
                    val fullDay =
                        day.dayOfWeek.getDisplayName(TextStyle.FULL, Locale.getDefault())
                    Column(
                        Modifier.weight(1f).semantics(mergeDescendants = true) {
                            contentDescription = "$fullDay: $n blocked DNS requests"
                        },
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text(
                            compactCount(n),
                            fontSize = 10.sp,
                            maxLines = 1,
                            color = LocalContentColor.current.copy(alpha = .72f),
                        )
                        Box(Modifier.height(74.dp), contentAlignment = Alignment.BottomCenter) {
                            Box(
                                Modifier.width(20.dp)
                                    .height((3 + 71f * n / peak).dp)
                                    .background(
                                        MaterialTheme.colorScheme.primary.copy(
                                            if (n == 0L) .13f else if (day == today) 1f else .55f
                                        ),
                                        CircleShape,
                                    )
                            )
                        }
                        Text(
                            day.dayOfWeek.getDisplayName(TextStyle.SHORT, Locale.getDefault()),
                            fontSize = 12.sp,
                        )
                    }
                }
            }
        }
        Hint(
            "AdShield uses Android’s VPN slot. Other VPNs may disconnect. Firewall rules route traffic through a local relay on the selected network."
        )
    }
}

private data class AppEntry(val pkg: String, val label: String, val launcher: Boolean)

@SuppressLint("QueryPermissionsNeeded")
@Composable
fun Apps(p: Preferences) {
    val c = LocalContext.current
    var search by rememberSaveable { mutableStateOf("") }
    var onlyModified by rememberSaveable { mutableStateOf(false) }
    var sortByHits by rememberSaveable { mutableStateOf(false) }
    var showSystem by rememberSaveable { mutableStateOf(false) }
    val apps by
        produceState<List<AppEntry>?>(null) {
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
                            AppEntry(pkg, label, pkg in launchers)
                        }
                        .distinctBy { it.pkg }
                        .sortedBy { it.label.lowercase() }
                }
        }
    val totals by remember { History.get(c).totals() }.collectAsState(emptyList())
    val counts = remember(totals) { totals.associate { it.app to it.count } }
    val excludedSet = p[exclusions].orEmpty()
    val wifiBlocked = p[noWifi].orEmpty()
    val dataBlocked = p[noData].orEmpty()
    val modifiedPkgs = excludedSet + wifiBlocked + dataBlocked
    Hint(
        "Switch off a network to block access while the VPN runs. This activates local traffic forwarding and may disrupt connections. Firewall rules override DNS exclusions."
    )
    Hint(
        "Blocked queries since v2 • Unattributed ${counts["Unattributed"] ?: 0}. Android often hides DNS ownership."
    )
    OutlinedTextField(
        search,
        { search = it },
        Modifier.fillMaxWidth().padding(top = 10.dp, bottom = 6.dp),
        label = { Text("Search apps") },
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
        Modifier.horizontalScroll(rememberScrollState()).padding(bottom = 6.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        FilterChip(
            onlyModified,
            { onlyModified = !onlyModified },
            { Text("Modified (${modifiedPkgs.size})") },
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
    val results =
        apps
            .orEmpty()
            .filter { entry ->
                (showSystem || entry.launcher || entry.pkg in modifiedPkgs) &&
                    (!onlyModified || entry.pkg in modifiedPkgs) &&
                    (entry.label.contains(search, true) || entry.pkg.contains(search, true))
            }
            .let { list ->
                if (sortByHits)
                    list.sortedWith(
                        compareByDescending<AppEntry> { counts[it.pkg] ?: 0L }
                            .thenBy { it.label.lowercase() }
                    )
                else list
            }
    if (apps == null) CircularProgressIndicator()
    else if (results.isEmpty()) Hint("No matching apps")
    LazyColumn {
        items(results, key = { it.pkg }) { entry ->
            val pkg = entry.pkg
            Column(Modifier.padding(vertical = 8.dp)) {
                Title(entry.label)
                Hint(
                    "${counts[pkg] ?: 0} blocked DNS requests" +
                        if (!entry.launcher) " • System" else ""
                )
                Row(
                    Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    for ((key, label) in
                        listOf(exclusions to "Filter", noWifi to "Wi-Fi", noData to "Mobile")) {
                        val on = pkg !in p[key].orEmpty()
                        FilterChip(
                            on,
                            {
                                c.save {
                                    val items = it[key].orEmpty()
                                    it[key] = if (pkg in items) items - pkg else items + pkg
                                }
                            },
                            { Text(label + if (on) " on" else " off") },
                        )
                    }
                }
                HorizontalDivider()
            }
        }
    }
}

fun Context.rule(name: String, permit: Boolean) = save {
    val first = if (permit) allowed else denied
    val second = if (permit) denied else allowed
    it[first] = it[first].orEmpty() + name
    it[second] = it[second].orEmpty() - name
}

@Composable
fun ActivityLog(p: Preferences) {
    val c = LocalContext.current
    val enabledLog = p[logging] == true
    var query by rememberSaveable { mutableStateOf("") }
    val hits by remember { History.get(c).recent() }.collectAsState(emptyList())
    val now by
        produceState(System.currentTimeMillis()) {
            while (true) {
                value = System.currentTimeMillis()
                delay(30000)
            }
        }
    val visible = hits.filter { it.time > now - 86400000 }
    var appNames by remember { mutableStateOf(emptyMap<String, String>()) }
    LaunchedEffect(visible) {
        val pkgs = visible.mapNotNull { it.app }.filter { it != "Unattributed" }.toSet()
        appNames =
            if (pkgs.isEmpty()) emptyMap()
            else
                withContext(Dispatchers.IO) {
                    val pm = c.packageManager
                    pkgs.associateWith { pkg ->
                        runCatching {
                                pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
                            }
                            .getOrDefault(pkg)
                    }
                }
    }
    SwitchLine("Record blocked domains", enabledLog) { on ->
        c.save { it[logging] = on }
        if (!on) appScope.launch { History.get(c).prune(Long.MAX_VALUE) }
    }
    Hint(
        "Optional local history for the last 24 hours. Turning it off clears the history. Daily totals stay on your device."
    )
    Spacer(Modifier.height(12.dp))
    if (enabledLog && visible.isEmpty()) Title("No blocked domains yet")
    if (enabledLog && visible.isNotEmpty()) {
        OutlinedTextField(
            query,
            { query = it },
            Modifier.fillMaxWidth().padding(bottom = 8.dp),
            label = { Text("Search domains or apps") },
            trailingIcon =
                if (query.isNotEmpty()) {
                    {
                        IconButton({ query = "" }) {
                            Icon(Icons.Default.Clear, "Clear search")
                        }
                    }
                } else null,
            singleLine = true,
        )
        val allowedSet = p[allowed].orEmpty()
        val allowMatcher = remember(allowedSet) { Filter(emptySet(), allowedSet) }
        val filtered =
            visible.filter { h ->
                val appLabel = h.app?.let { appNames[it] ?: it }.orEmpty()
                h.host.contains(query, true) ||
                    appLabel.contains(query, true) ||
                    h.app.orEmpty().contains(query, true)
            }
        if (filtered.isEmpty()) Hint("No matching entries")
        LazyColumn {
            items(filtered, key = { it.id }) { h ->
                val appLabel =
                    h.app?.let { if (it == "Unattributed") it else (appNames[it] ?: it) }
                        ?: "Unattributed"
                val timeText = DateFormat.getTimeInstance().format(java.util.Date(h.time))
                val exactPermit = h.host in allowedSet
                val parentPermit = !exactPermit && allowMatcher.allowedHost(h.host)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
                        Text(h.host)
                        Hint("$appLabel • $timeText")
                    }
                    TextButton(
                        {
                            if (exactPermit)
                                c.save { it[allowed] = it[allowed].orEmpty() - h.host }
                            else c.rule(h.host, true)
                        },
                        enabled = !parentPermit,
                    ) {
                        Text(
                            when {
                                exactPermit -> "Allowed • Undo"
                                parentPermit -> "Allowed"
                                else -> "Allow"
                            }
                        )
                    }
                }
                HorizontalDivider()
            }
        }
    }
}

@Composable
fun Settings(p: Preferences) {
    val c = LocalContext.current
    var input by rememberSaveable { mutableStateOf("") }
    var invalid by rememberSaveable { mutableStateOf(false) }
    val manualRefresh by
        remember { WorkManager.getInstance(c).getWorkInfosForUniqueWorkFlow("manual") }
            .collectAsState(emptyList())
    val refreshing =
        manualRefresh.any {
            it.state == WorkInfo.State.RUNNING || it.state == WorkInfo.State.ENQUEUED
        }
    Column(
        Modifier.verticalScroll(rememberScrollState()).padding(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        ProtectionControls(p)
        Panel {
            Title("Protection")
            SwitchLine("Resume after reboot", p[boot] == true) { on -> c.save { it[boot] = on } }
            Hint("Restarts only if protection was running and VPN permission is still granted.")
            SwitchLine("Daily updates", p[updates] != false) { on -> c.save { it[updates] = on } }
            Hint(
                "HaGeZi • ${p.lists().joinToString()} • GPL v3\n" +
                    (p[refreshed]?.let {
                        "Updated " + DateFormat.getDateTimeInstance().format(java.util.Date(it))
                    } ?: "Bundled list")
            )
            if (refreshing) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (p[updateError] == true && !refreshing)
                Hint("Update failed. Previous list retained.")
            Row {
                TextButton(
                    {
                        val request =
                            OneTimeWorkRequestBuilder<Refresh>()
                                .setInputData(workDataOf("manual" to true))
                                .build()
                        WorkManager.getInstance(c)
                            .enqueueUniqueWork("manual", ExistingWorkPolicy.KEEP, request)
                        Toast.makeText(c, "Updating blocklists…", Toast.LENGTH_SHORT).show()
                    },
                    enabled = !refreshing,
                ) {
                    Text(if (refreshing) "Updating…" else "Update now")
                }
                TextButton({
                    runCatching {
                        c.startActivity(
                            Intent(
                                Intent.ACTION_VIEW,
                                android.net.Uri.parse("https://github.com/hagezi/dns-blocklists"),
                            )
                        )
                    }
                }) {
                    Text("Source & license")
                }
            }
        }
        Panel {
            Title("Custom domains")
            Hint("Rules cover subdomains. Allow rules take priority.")
            OutlinedTextField(
                input,
                {
                    input = it
                    invalid = false
                },
                Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("example.com") },
                trailingIcon =
                    if (input.isNotEmpty()) {
                        {
                            IconButton({
                                input = ""
                                invalid = false
                            }) {
                                Icon(Icons.Default.Clear, "Clear domain")
                            }
                        }
                    } else null,
                isError = invalid,
            )
            if (invalid)
                Text(
                    "Enter a domain without https:// or a path.",
                    color = MaterialTheme.colorScheme.error,
                )
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                listOf(false, true).forEach { permit ->
                    FilledTonalButton({
                        val name = domain(input)
                        if (name == null) invalid = true
                        else {
                            c.rule(name, permit)
                            input = ""
                        }
                    }) {
                        Text(if (permit) "Allow" else "Block")
                    }
                }
            }
            for (key in listOf(allowed, denied)) {
                for (name in p[key].orEmpty().sorted()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            (if (key == allowed) "Allow • " else "Block • ") + name,
                            Modifier.weight(1f),
                        )
                        TextButton({ c.save { it[key] = it[key].orEmpty() - name } }) {
                            Text("Remove")
                        }
                    }
                }
            }
        }
        Transfers(p)
        Panel {
            Title("Privacy")
            Hint(
                "Matching runs locally. Allowed lookups use the selected resolver. Updates contact GitHub. No analytics or remote VPN. Manage optional history in Activity."
            )
            Hint(
                "Apps with built-in DNS and Android Private DNS can bypass filtering. Ads hosted with content may still appear."
            )
        }
    }
}
