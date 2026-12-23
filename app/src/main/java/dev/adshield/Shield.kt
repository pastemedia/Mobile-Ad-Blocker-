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
val bypassWarning = MutableStateFlow(false)
val dropped = MutableStateFlow(0L)
val status = MutableStateFlow(Status.Off)
const val STOP = "stop"
const val START = "start"
const val WAIT = "pause"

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
        val on = status.value == Status.Active || status.value == Status.Scheduled
        qsTile?.apply {
            state = if (on) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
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
        } else
            command(
                if (status.value == Status.Active || status.value == Status.Scheduled) STOP
                else START
            )
    }
}

class Shield : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val cm by lazy { getSystemService(ConnectivityManager::class.java) }
    @Volatile private var upstream: Network? = null
    @Volatile private var filter = Filter(emptySet())
    @Volatile private var logEnabled = false
    @Volatile private var until = 0L
    private var monitor: Job? = null
    private var tunnel: Job? = null
    private var descriptor: ParcelFileDescriptor? = null
    private var timer: Job? = null
    private val transports = MutableStateFlow<Pair<Network?, Int>>(null to 0)
    @Volatile private var config = androidx.datastore.preferences.core.emptyPreferences()
    private val callback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                upstream = network
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (network == upstream)
                    transports.value =
                        network to
                            when {
                                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 1
                                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 2
                                else -> 0
                            }
            }

            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                if (network == upstream) privateDnsWarning.value = lp.isPrivateDnsActive
            }

            override fun onLost(network: Network) {
                if (upstream == network) {
                    upstream = null
                    transports.value = null to 0
                    privateDnsWarning.value = false
                }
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
        show(Status.Starting)
        cm.requestNetwork(
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(),
            callback,
        )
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
        val action = if (s == Status.Paused) START else STOP
        val toggle =
            PendingIntent.getService(
                this,
                0,
                Intent(this, Shield::class.java).setAction(action),
                PendingIntent.FLAG_IMMUTABLE,
            )
        val note =
            Notification.Builder(this, "vpn")
                .setSmallIcon(R.drawable.shield)
                .setContentTitle("AdShield • " + s.name)
                .setContentText(
                    if (s == Status.Scheduled) "Outside DNS schedule"
                    else if (s == Status.Paused) "DNS paused" else "Local protection"
                )
                .setOngoing(true)
                .setContentIntent(open)
                .addAction(
                    Notification.Action.Builder(
                            null,
                            if (action == START) "Resume" else "Stop",
                            toggle,
                        )
                        .build()
                )
                .build()
        startForeground(101, note)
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
                        var route: List<Any?>? = null
                        try {
                            prefs.data
                                .combine(transports) { conf, net -> conf to net }
                                .collect { (conf, net) ->
                                    config = conf
                                    val wifi = conf[noWifi].orEmpty()
                                    val mobile = conf[noData].orEmpty()
                                    val restricted =
                                        when (net.second) {
                                            1 -> wifi
                                            2 -> mobile
                                            else -> wifi + mobile
                                        }
                                    val apps = conf[exclusions].orEmpty() - restricted
                                    val next =
                                        listOf(
                                            apps,
                                            restricted,
                                            if (restricted.isNotEmpty()) net else null,
                                        )
                                    val v = (conf[refreshed] ?: 0L) to conf.lists()
                                    val names =
                                        if (version == v) filter.entries
                                        else withContext(Dispatchers.IO) { loadLists(v.second) }
                                    version = v
                                    filter =
                                        Filter(
                                            names,
                                            conf[allowed].orEmpty(),
                                            conf[denied].orEmpty(),
                                        )
                                    logEnabled = conf[logging] == true
                                    if (route != next) {
                                        val uids =
                                            restricted
                                                .mapNotNull {
                                                    runCatching {
                                                            packageManager.getPackageUid(it, 0)
                                                        }
                                                        .getOrNull()
                                                }
                                                .toSet()
                                        connect(apps, uids)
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
        show(current())
        timer =
            scope.launch {
                while (isActive) {
                    if (descriptor != null && status.value != current()) show(current())
                    val now = System.currentTimeMillis()
                    val next = if (config[scheduleOn] == true) 60000 - now % 60000 else 3600000L
                    delay(if (until > now) minOf(until - now, next) else next)
                }
            }
    }

    private fun current() =
        when {
            until > System.currentTimeMillis() -> Status.Paused
            !config.inHours() -> Status.Scheduled
            else -> Status.Active
        }

    private fun connect(apps: Set<String>, restricted: Set<Int>) {
        val b =
            Builder()
                .setSession("AdShield")
                .setMtu(if (restricted.isEmpty()) 8192 else 1500)
                .addAddress("10.111.222.1", 32)
                .addDnsServer("10.111.222.2")
                .addRoute("10.111.222.2", 32)
                .addAddress("fd77:ad::1", 128)
                .addDnsServer("fd77:ad::2")
                .addRoute("fd77:ad::2", 128)
        if (restricted.isNotEmpty()) b.addRoute("0.0.0.0", 0).addRoute("::", 0)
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
                    pump(fd, restricted)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    withContext(Dispatchers.Main) {
                        if (descriptor === fd) finishService(Status.Failed)
                    }
                }
            }
    }

    private suspend fun pump(pfd: ParcelFileDescriptor, restricted: Set<Int>) {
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
        val handle = if (restricted.isEmpty()) 0L else Relay.begin().also { check(it != 0L) }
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
                    if (Os.poll(poll, if (handle == 0L) 30000 else 3000) == 0) continue
                    ensureActive()
                    val n = Os.read(fd, buffer, 0, buffer.size)
                    check(n > 0)
                    val raw = buffer.copyOf(n)
                    val flow = FlowKey.parse(raw) ?: continue
                    if (flow.suspicious) bypassWarning.value = true
                    val now = SystemClock.elapsedRealtime()
                    val syn =
                        flow.proto == 6 &&
                            n > (if (raw.u(0) == 69) 33 else 53) &&
                            raw.u(if (raw.u(0) == 69) 33 else 53) and 2 != 0
                    val uid =
                        owners
                            .get(flow)
                            ?.takeIf { !syn && !flow.dns && now - it.second < 10000 }
                            ?.first
                            ?: runCatching {
                                    cm.getConnectionOwnerUid(flow.proto, flow.src, flow.dst)
                                }
                                .getOrDefault(-1)
                                .also { if (it >= 0 && !flow.dns) owners.put(flow, it to now) }
                    if (denyFlow(uid, restricted, flow.dns)) {
                        dropped.value++
                        continue
                    }
                    if (!flow.dns) {
                        if (
                            handle != 0L &&
                                !flow.virtual &&
                                !flow.dst.address.isLoopbackAddress &&
                                !flow.dst.address.isMulticastAddress &&
                                !flow.dst.address.isAnyLocalAddress
                        )
                            Relay.send(handle, raw)
                        continue
                    }
                    val packet = runCatching { Datagram(raw) }.getOrNull() ?: continue
                    slots.acquire()
                    launch {
                        try {
                            val q = packet.question
                            val block = current() == Status.Active && filter.blocked(q.name)
                            val answer = if (block) q.error(3) else resolve(q)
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
                                History.get(this@Shield)
                                    .record(if (logEnabled) q.name else null, name)
                            }
                        } finally {
                            slots.release()
                        }
                    }
                }
            }
        } finally {
            if (handle != 0L) Relay.end(handle)
        }
    }

    private suspend fun resolve(q: Question): ByteArray {
        val network = upstream ?: return q.error(2)
        val mode = config[resolver] ?: "System"
        if (mode != "System")
            return try {
                encrypted(network, q, mode)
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
            prefs.edit {
                it[enabled] = false
                it[pause] = 0
            }
        }
        stopSelf()
    }

    override fun onRevoke() {
        scope.launch { finishService(Status.Off) }
    }

    override fun onDestroy() {
        privateDnsWarning.value = false
        scope.cancel()
        descriptor?.close()
        cm.unregisterNetworkCallback(callback)
        if (status.value != Status.Failed) status.value = Status.Off
        TileService.requestListeningState(this, ComponentName(this, Toggle::class.java))
        super.onDestroy()
    }
}
