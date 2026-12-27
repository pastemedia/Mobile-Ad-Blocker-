package dev.adshield

import android.app.*
import android.content.*
import android.net.*
import android.os.*
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.system.Os
import android.system.OsConstants.*
import android.system.StructPollfd
import androidx.datastore.preferences.core.edit
import java.io.FileOutputStream
import java.util.concurrent.Executor
import kotlin.coroutines.resume
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*

enum class Status {
    Off,
    Starting,
    Active,
    Paused,
    Scheduled,
    Failed,
}

val privateDnsWarning = MutableStateFlow(false)
val captivePortalWarning = MutableStateFlow(false)
val bypassWarning = MutableStateFlow(false)
val dropped = MutableStateFlow(0L)
val activeTransport = MutableStateFlow(0)
val relayRunning = MutableStateFlow(false)
val status = MutableStateFlow(Status.Off)
const val STOP = "stop"
const val START = "start"
const val WAIT = "pause"

fun Status.running() = this == Status.Active || this == Status.Paused || this == Status.Scheduled

fun Context.command(action: String, minutes: Int = 0) {
    startForegroundService(
        Intent(this, Shield::class.java).setAction(action).putExtra("minutes", minutes)
    )
}

class Restart : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        if (i.action != Intent.ACTION_BOOT_COMPLETED) return
        val pending = goAsync()
        appScope.launch {
            try {
                val p = c.prefs.data.first()
                if (p[boot] == true && p[enabled] == true && VpnService.prepare(c) == null)
                    c.command("restore")
            } finally {
                pending.finish()
            }
        }
    }
}

class Toggle : TileService() {
    override fun onStartListening() {
        val s = status.value
        qsTile?.apply {
            state = if (s.running()) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            subtitle =
                when (s) {
                    Status.Active -> "Active"
                    Status.Paused -> "Paused"
                    Status.Scheduled -> "Scheduled"
                    Status.Starting -> "Starting"
                    else -> "Off"
                }
            updateTile()
        }
    }

    override fun onClick() {
        if (VpnService.prepare(this) != null) {
            val launch =
                Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (Build.VERSION.SDK_INT >= 34)
                startActivityAndCollapse(
                    PendingIntent.getActivity(this, 0, launch, PendingIntent.FLAG_IMMUTABLE)
                )
            else startActivity(launch)
        } else command(if (status.value.running()) STOP else START)
    }
}

class Shield : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val cm by lazy { getSystemService(ConnectivityManager::class.java) }
    private val netLock = Any()
    private val knownCaps = LinkedHashMap<Network, NetworkCapabilities>()
    private val knownLinks = HashMap<Network, LinkProperties>()
    private var defaultNetwork: Network? = null
    @Volatile private var upstream: Network? = null
    @Volatile private var preferIpv6 = false
    @Volatile private var filter = Filter(emptySet())
    @Volatile private var logEnabled = false
    @Volatile private var until = 0L
    private var monitor: Job? = null
    private var tunnel: Job? = null
    private var descriptor: ParcelFileDescriptor? = null
    private var timer: Job? = null
    private val transports = MutableStateFlow<Pair<Network?, Int>>(null to 0)
    @Volatile private var config = androidx.datastore.preferences.core.emptyPreferences()
    private val dnsCache = DnsCache(512)
    private val inFlightLock = Any()
    private val inFlightDns = HashMap<String, CompletableDeferred<ByteArray>>()

    private fun syncNetworks() {
        val chosen =
            synchronized(netLock) {
                val candidates =
                    knownCaps.entries
                        .filter { !it.value.hasTransport(NetworkCapabilities.TRANSPORT_VPN) }
                        .map { (net, caps) ->
                            val lp = knownLinks[net]
                            val hasV4 =
                                lp?.linkAddresses?.any {
                                    it.address is java.net.Inet4Address &&
                                        !it.address.isLoopbackAddress
                                } ?: true
                            val hasV6 =
                                lp?.linkAddresses?.any {
                                    it.address is java.net.Inet6Address &&
                                        !it.address.isLinkLocalAddress &&
                                        !it.address.isLoopbackAddress
                                } == true
                            NetState(
                                key = net,
                                transport =
                                    when {
                                        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 1
                                        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ->
                                            2
                                        else -> 0
                                    },
                                validated =
                                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                                captive =
                                    caps.hasCapability(
                                        NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL
                                    ),
                                privateDns = lp?.isPrivateDnsActive == true,
                                hasV4 = hasV4,
                                hasV6 = hasV6,
                            )
                        }
                chooseUpstream(defaultNetwork ?: cm.activeNetwork, candidates)
            }
        val prev = upstream
        upstream = chosen?.key
        preferIpv6 = chosen != null && !chosen.hasV4 && chosen.hasV6
        privateDnsWarning.value = chosen?.privateDns == true
        captivePortalWarning.value = chosen?.captive == true
        activeTransport.value = chosen?.transport ?: 0
        transports.value = chosen?.key to (chosen?.transport ?: 0)
        if (prev != chosen?.key) {
            dnsCache.clear()
            clearDotPool()
            runCatching { setUnderlyingNetworks(chosen?.key?.let { arrayOf(it) }) }
        }
    }

    private val callback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                synchronized(netLock) {
                    cm.getNetworkCapabilities(network)?.let { knownCaps[network] = it }
                    cm.getLinkProperties(network)?.let { knownLinks[network] = it }
                }
                syncNetworks()
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                synchronized(netLock) { knownCaps[network] = caps }
                syncNetworks()
            }

            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                synchronized(netLock) { knownLinks[network] = lp }
                syncNetworks()
            }

            override fun onLost(network: Network) {
                synchronized(netLock) {
                    knownCaps.remove(network)
                    knownLinks.remove(network)
                    if (defaultNetwork == network) defaultNetwork = null
                }
                syncNetworks()
            }
        }

    private val defaultCallback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val vpn =
                    cm.getNetworkCapabilities(network)
                        ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
                if (!vpn) {
                    synchronized(netLock) { defaultNetwork = network }
                    syncNetworks()
                }
            }

            override fun onLost(network: Network) {
                synchronized(netLock) { if (defaultNetwork == network) defaultNetwork = null }
                syncNetworks()
            }
        }

    override fun onCreate() {
        super.onCreate()
        getSystemService(NotificationManager::class.java)
            .createNotificationChannel(
                NotificationChannel("vpn", "Protection", NotificationManager.IMPORTANCE_LOW)
            )
        dropped.value = 0
        bypassWarning.value = false
        captivePortalWarning.value = false
        relayRunning.value = false
        show(Status.Starting)
        cm.registerNetworkCallback(
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(),
            callback,
        )
        runCatching { cm.registerDefaultNetworkCallback(defaultCallback) }
    }

    private fun show(s: Status) {
        status.value = s
        TileService.requestListeningState(this, ComponentName(this, Toggle::class.java))
        val open =
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE,
            )
        val stopIntent =
            PendingIntent.getService(
                this,
                2,
                Intent(this, Shield::class.java).setAction(STOP),
                PendingIntent.FLAG_IMMUTABLE,
            )
        val builder =
            Notification.Builder(this, "vpn")
                .setSmallIcon(R.drawable.shield)
                .setContentTitle("AdShield • " + s.name)
                .setContentText(
                    if (s == Status.Scheduled) "Outside DNS schedule"
                    else if (s == Status.Paused) "DNS paused" else "Local protection"
                )
                .setOngoing(true)
                .setContentIntent(open)
        if (s == Status.Paused) {
            val resumeIntent =
                PendingIntent.getService(
                    this,
                    1,
                    Intent(this, Shield::class.java).setAction(START),
                    PendingIntent.FLAG_IMMUTABLE,
                )
            builder.addAction(Notification.Action.Builder(null, "Resume", resumeIntent).build())
        }
        builder.addAction(Notification.Action.Builder(null, "Stop", stopIntent).build())
        startForeground(101, builder.build())
    }

    override fun onStartCommand(i: Intent?, flags: Int, id: Int): Int {
        if (i?.action == STOP || prepare(this) != null) {
            finishService(Status.Off)
            return START_NOT_STICKY
        }
        scope.launch {
            val p =
                prefs.edit {
                    if (i?.action == START || i?.action == WAIT) {
                        it[enabled] = true
                        it[pause] =
                            System.currentTimeMillis() + 60000L * i.getIntExtra("minutes", 0)
                    }
                }
            if (p[enabled] != true) {
                finishService(Status.Off)
                return@launch
            }
            until = p[pause] ?: 0L
            if (descriptor != null) resetTimer()
            if (monitor == null) {
                monitor =
                    scope.launch {
                        var version: Pair<Long, List<String>>? = null
                        var currentFeeds: List<Set<String>> = emptyList()
                        var prevResolver: String? = null
                        var route: List<Any?>? = null
                        try {
                            prefs.data
                                .combine(transports) { conf, net -> conf to net }
                                .collect { (conf, net) ->
                                    config = conf
                                    val resMode = conf[resolver] ?: "System"
                                    if (prevResolver != null && prevResolver != resMode) {
                                        dnsCache.clear()
                                        clearDotPool()
                                    }
                                    prevResolver = resMode
                                    val wifi = conf[noWifi].orEmpty()
                                    val mobile = conf[noData].orEmpty()
                                    val restricted =
                                        when (net.second) {
                                            1 -> wifi
                                            2 -> mobile
                                            else -> wifi + mobile
                                        }
                                    val portRules =
                                        conf[blockRiskyPorts] == true || conf[strictDns] == true
                                    val uids =
                                        restricted
                                            .mapNotNull {
                                                runCatching {
                                                        packageManager.getPackageUid(it, 0)
                                                    }
                                                    .getOrNull()
                                            }
                                            .toSet()
                                    val needRelay = uids.isNotEmpty() || portRules
                                    val apps =
                                        if (portRules) emptySet()
                                        else conf[exclusions].orEmpty() - restricted
                                    val excludedDnsOnly =
                                        if (portRules) conf[exclusions].orEmpty() - restricted
                                        else emptySet()
                                    val next =
                                        listOf(
                                            apps,
                                            uids,
                                            excludedDnsOnly,
                                            needRelay,
                                            if (needRelay) net else null,
                                        )
                                    val v = (conf[refreshed] ?: 0L) to conf.lists()
                                    if (version != v) {
                                        currentFeeds =
                                            withContext(Dispatchers.IO) { cachedLists(v) }
                                        version = v
                                        dnsCache.clear()
                                    }
                                    filter =
                                        Filter(
                                            currentFeeds,
                                            conf[allowed].orEmpty(),
                                            conf.blockRules(),
                                        )
                                    logEnabled = conf[logging] == true
                                    if (route != next) {
                                        val dnsBypassUids =
                                            excludedDnsOnly
                                                .mapNotNull {
                                                    runCatching {
                                                            packageManager.getPackageUid(it, 0)
                                                        }
                                                        .getOrNull()
                                                }
                                                .toSet()
                                        connect(apps, uids, dnsBypassUids, needRelay)
                                        route = next
                                    }
                                    resetTimer()
                                }
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            finishService(Status.Failed)
                        }
                    }
            }
        }
        return START_STICKY
    }

    private fun resetTimer() {
        timer?.cancel()
        val nowState = current()
        if (descriptor != null || status.value != nowState) show(nowState)
        val initialDelay =
            nextStateTransitionDelayMs(
                scheduleEnabled = config[scheduleOn] == true,
                startMinute = config[startAt] ?: 480,
                endMinute = config[stopAt] ?: 1320,
                pauseUntilMs = until,
                nowMs = System.currentTimeMillis(),
            ) ?: return
        timer =
            scope.launch {
                var waitMs: Long? = initialDelay
                while (isActive && waitMs != null) {
                    delay(waitMs)
                    val s = current()
                    if (descriptor != null && status.value != s) show(s)
                    waitMs =
                        nextStateTransitionDelayMs(
                            scheduleEnabled = config[scheduleOn] == true,
                            startMinute = config[startAt] ?: 480,
                            endMinute = config[stopAt] ?: 1320,
                            pauseUntilMs = until,
                            nowMs = System.currentTimeMillis(),
                        )
                }
            }
    }

    private fun current() =
        when {
            until > System.currentTimeMillis() -> Status.Paused
            !config.inHours() -> Status.Scheduled
            else -> Status.Active
        }

    private fun connect(
        apps: Set<String>,
        restricted: Set<Int>,
        dnsExcludedUids: Set<Int>,
        needRelay: Boolean,
    ) {
        val b =
            Builder()
                .setSession("AdShield")
                .setMtu(if (!needRelay) 8192 else 1500)
                .addAddress("10.111.222.1", 32)
                .addDnsServer("10.111.222.2")
                .addRoute("10.111.222.2", 32)
                .addAddress("fd77:ad::1", 128)
                .addDnsServer("fd77:ad::2")
                .addRoute("fd77:ad::2", 128)
        if (needRelay) b.addRoute("0.0.0.0", 0).addRoute("::", 0)
        for (pkg in apps + packageName) try {
            b.addDisallowedApplication(pkg)
        } catch (_: android.content.pm.PackageManager.NameNotFoundException) {}
        val fd = checkNotNull(b.establish())
        tunnel?.cancel()
        descriptor?.close()
        descriptor = fd
        tunnel =
            scope.launch(Dispatchers.IO) {
                try {
                    pump(fd, restricted, dnsExcludedUids, needRelay)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    withContext(Dispatchers.Main) {
                        if (descriptor === fd) finishService(Status.Failed)
                    }
                }
            }
    }

    private suspend fun pump(
        pfd: ParcelFileDescriptor,
        restricted: Set<Int>,
        dnsExcludedUids: Set<Int>,
        needRelay: Boolean,
    ) {
        val fd = pfd.fileDescriptor
        val output = FileOutputStream(fd)
        val poll =
            arrayOf(
                StructPollfd().apply {
                    this.fd = fd
                    events = POLLIN.toShort()
                }
            )
        val buffer = ByteArray(8192)
        val slots = kotlinx.coroutines.sync.Semaphore(64)
        val owners = android.util.LruCache<FlowKey, Pair<Int, Long>>(2048)
        val labels = android.util.LruCache<Int, String>(256)
        val handle = if (!needRelay) 0L else Relay.begin().also { check(it != 0L) }
        relayRunning.value = handle != 0L
        val cancelHook =
            if (handle != 0L)
                currentCoroutineContext().job.invokeOnCompletion { Relay.stop(handle) }
            else null
        try {
            coroutineScope {
                if (handle != 0L)
                    launch {
                        val data = ByteArray(1500)
                        while (isActive) {
                            val size = Relay.receive(handle, data)
                            ensureActive()
                            if (size > 0) synchronized(output) { output.write(data, 0, size) }
                        }
                    }
                while (isActive) {
                    if (Os.poll(poll, 60000) == 0) continue
                    ensureActive()
                    val n = Os.read(fd, buffer, 0, buffer.size)
                    check(n > 0)
                    val flow = FlowKey.parse(buffer, n) ?: continue
                    if (flow.suspicious) bypassWarning.value = true
                    val now = SystemClock.elapsedRealtime()
                    val v4 = buffer.u(0) == 69
                    val syn =
                        flow.proto == 6 &&
                            n > (if (v4) 33 else 53) &&
                            buffer.u(if (v4) 33 else 53) and 2 != 0
                    val uid =
                        owners
                            .get(flow)
                            ?.takeIf { !syn && !flow.dns && now - it.second < 60000L }
                            ?.first
                            ?: runCatching {
                                    cm.getConnectionOwnerUid(flow.proto, flow.src, flow.dst)
                                }
                                .getOrDefault(-1)
                                .also { if (it >= 0 && !flow.dns) owners.put(flow, it to now) }
                    if (
                        denyPacket(
                            uid,
                            restricted,
                            flow,
                            config[blockRiskyPorts] == true,
                            config[strictDns] == true,
                        )
                    ) {
                        dropped.value++
                        continue
                    }
                    if (!flow.dns) {
                        if (
                            handle != 0L &&
                                !flow.virtual &&
                                !flow.tunSelf &&
                                !flow.dst.address.isLoopbackAddress &&
                                !flow.dst.address.isLinkLocalAddress &&
                                !flow.dst.address.isMulticastAddress &&
                                !flow.dst.address.isAnyLocalAddress
                        )
                            Relay.send(handle, buffer, n)
                        continue
                    }
                    val packet = runCatching { Datagram(buffer, n) }.getOrNull() ?: continue
                    slots.acquire()
                    launch {
                        try {
                            val q = packet.question
                            val block =
                                current() == Status.Active &&
                                    uid !in dnsExcludedUids &&
                                    filter.blocked(q.name)
                            val answer = if (block) q.error(3) else resolveCached(q)
                            ensureActive()
                            val reply =
                                packet.reply(
                                    if (handle != 0L && answer.size > 1452) q.error(2) else answer
                                )
                            synchronized(output) { output.write(reply) }
                            if (block) {
                                val name =
                                    labels.get(uid)
                                        ?: (if (uid < 10000) null
                                            else
                                                packageManager
                                                    .getPackagesForUid(uid)
                                                    ?.singleOrNull())
                                            .let { it ?: "Unattributed" }
                                            .also { labels.put(uid, it) }
                                StatsBatcher.recordBlocked(
                                    this@Shield,
                                    if (logEnabled) q.name else null,
                                    name,
                                )
                            }
                        } finally {
                            slots.release()
                        }
                    }
                }
            }
        } finally {
            cancelHook?.dispose()
            relayRunning.value = false
            if (handle != 0L) Relay.end(handle)
        }
    }

    private suspend fun resolveCached(q: Question): ByteArray {
        val now = SystemClock.elapsedRealtime()
        dnsCache.get(q, now)?.let {
            return it
        }
        val key = q.cacheKey
        val (deferred, owner) =
            synchronized(inFlightLock) {
                val existing = inFlightDns[key]
                if (existing != null) existing to false
                else {
                    val created = CompletableDeferred<ByteArray>()
                    inFlightDns[key] = created
                    created to true
                }
            }
        if (!owner) {
            val shared = runCatching { deferred.await() }.getOrElse { return q.error(2) }
            return shared.clone().apply { put(0, q.bytes.word(0)) }
        }
        return try {
            val fresh = resolveUpstream(q)
            dnsCache.put(q, fresh, SystemClock.elapsedRealtime())
            deferred.complete(fresh)
            fresh
        } catch (t: Throwable) {
            deferred.completeExceptionally(t)
            throw t
        } finally {
            synchronized(inFlightLock) { inFlightDns.remove(key) }
        }
    }

    private suspend fun resolveUpstream(q: Question): ByteArray {
        val network = upstream ?: return q.error(2)
        val mode = config[resolver] ?: "System"
        if (mode != "System")
            return try {
                encrypted(network, q, mode, preferIpv6)
            } catch (e: Exception) {
                q.error(2)
            }
        return withTimeoutOrNull(5000) {
            suspendCancellableCoroutine { cont ->
                val signal = CancellationSignal()
                cont.invokeOnCancellation { signal.cancel() }
                try {
                    DnsResolver.getInstance()
                        .rawQuery(
                            network,
                            q.bytes,
                            DnsResolver.FLAG_EMPTY,
                            Executor { it.run() },
                            signal,
                            object : DnsResolver.Callback<ByteArray> {
                                override fun onAnswer(answer: ByteArray, rcode: Int) {
                                    if (answer.size in 12..8144) {
                                        answer.put(0, q.bytes.word(0))
                                        cont.resume(answer)
                                    } else cont.resume(q.error(2))
                                }

                                override fun onError(error: DnsResolver.DnsException) {
                                    cont.resume(q.error(2))
                                }
                            },
                        )
                } catch (e: RuntimeException) {
                    cont.resume(q.error(2))
                }
            }
        } ?: q.error(2)
    }

    private fun finishService(s: Status) {
        status.value = s
        appScope.launch {
            StatsBatcher.flushNow(this@Shield)
            prefs.edit {
                it[enabled] = false
                it[pause] = 0
            }
        }
        stopSelf()
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= TRIM_MEMORY_BACKGROUND) {
            dnsCache.clear()
            clearDotPool()
            trimFeedCache(config.lists())
        }
    }

    override fun onRevoke() {
        scope.launch { finishService(Status.Off) }
    }

    override fun onDestroy() {
        privateDnsWarning.value = false
        captivePortalWarning.value = false
        activeTransport.value = 0
        relayRunning.value = false
        dnsCache.clear()
        clearDotPool()
        appScope.launch { StatsBatcher.flushNow(applicationContext) }
        scope.cancel()
        descriptor?.close()
        runCatching { cm.unregisterNetworkCallback(callback) }
        runCatching { cm.unregisterNetworkCallback(defaultCallback) }
        if (status.value != Status.Failed) status.value = Status.Off
        TileService.requestListeningState(this, ComponentName(this, Toggle::class.java))
        super.onDestroy()
    }
}
