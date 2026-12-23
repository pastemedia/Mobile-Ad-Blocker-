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
    Failed,
}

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
        val on = status.value == Status.Active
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
        } else command(if (status.value == Status.Active) STOP else START)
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
    private val callback =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                upstream = network
            }

            override fun onLost(network: Network) {
                if (upstream == network) upstream = null
            }
        }

    override fun onCreate() {
        super.onCreate()
        getSystemService(NotificationManager::class.java)
            .createNotificationChannel(
                NotificationChannel("vpn", "Protection", NotificationManager.IMPORTANCE_LOW)
            )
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
                    if (s == Status.Paused) "Filtering paused" else "Local DNS protection"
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
            timer?.cancel()
            timer =
                scope.launch {
                    if (descriptor != null) show(current())
                    delay((until - System.currentTimeMillis()).coerceAtLeast(0))
                    until = 0
                    if (descriptor != null) show(Status.Active)
                }
            if (monitor == null)
                monitor =
                    scope.launch {
                        var version: Long? = null
                        var excluded: Set<String>? = null
                        try {
                            prefs.data.collect { conf ->
                                val v = conf[refreshed] ?: 0L
                                val names =
                                    if (version == v) filter.entries
                                    else withContext(Dispatchers.IO) { loadList() }
                                version = v
                                filter =
                                    Filter(names, conf[allowed].orEmpty(), conf[denied].orEmpty())
                                logEnabled = conf[logging] == true
                                val apps = conf[exclusions].orEmpty()
                                if (excluded != apps) {
                                    connect(apps)
                                    excluded = apps
                                    show(current())
                                }
                            }
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            finishService(Status.Failed)
                        }
                    }
        }
        return START_STICKY
    }

    private fun current() = if (until > System.currentTimeMillis()) Status.Paused else Status.Active

    private fun connect(apps: Set<String>) {
        val b =
            Builder()
                .setSession("AdShield")
                .setMtu(8192)
                .setMetered(false)
                .addAddress("10.111.222.1", 32)
                .addDnsServer("10.111.222.2")
                .addRoute("10.111.222.2", 32)
                .addAddress("fd77:ad::1", 128)
                .addDnsServer("fd77:ad::2")
                .addRoute("fd77:ad::2", 128)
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
                    pump(fd)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    withContext(Dispatchers.Main) {
                        if (descriptor === fd) finishService(Status.Failed)
                    }
                }
            }
    }

    private suspend fun pump(pfd: ParcelFileDescriptor) = coroutineScope {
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
        while (isActive) {
            if (Os.poll(poll, 1000) == 0) continue
            ensureActive()
            val size = Os.read(fd, buffer, 0, buffer.size)
            check(size > 0)
            val packet = runCatching { Datagram(buffer.copyOf(size)) }.getOrNull() ?: continue
            slots.acquire()
            launch {
                try {
                    val q = packet.question
                    val block = System.currentTimeMillis() >= until && filter.blocked(q.name)
                    val answer = if (block) q.error(3) else resolve(q)
                    ensureActive()
                    synchronized(output) { output.write(packet.reply(answer)) }
                    if (block) History.get(this@Shield).record(if (logEnabled) q.name else null)
                } finally {
                    slots.release()
                }
            }
        }
    }

    private suspend fun resolve(q: Question): ByteArray {
        val network = upstream ?: return q.error(2)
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
        scope.cancel()
        descriptor?.close()
        cm.unregisterNetworkCallback(callback)
        if (status.value != Status.Failed) status.value = Status.Off
        TileService.requestListeningState(this, ComponentName(this, Toggle::class.java))
        super.onDestroy()
    }
}
