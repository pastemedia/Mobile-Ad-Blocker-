package dev.adshield

import android.content.Context
import androidx.datastore.preferences.core.*
import androidx.datastore.preferences.preferencesDataStore
import androidx.room.*
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.work.*
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.time.LocalDate
import java.util.concurrent.TimeUnit
import java.util.zip.GZIPInputStream
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*

val Context.prefs by preferencesDataStore("shield")
val exclusions = stringSetPreferencesKey("excluded")
val allowed = stringSetPreferencesKey("allow")
val denied = stringSetPreferencesKey("deny")
val logging = booleanPreferencesKey("logging")
val boot = booleanPreferencesKey("boot")
val updates = booleanPreferencesKey("updates")
val enabled = booleanPreferencesKey("enabled")
val pause = longPreferencesKey("until")
val refreshed = longPreferencesKey("updated")
val updateError = booleanPreferencesKey("failed")
val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

@Entity data class Daily(@PrimaryKey val day: String, val count: Long)

@Entity
data class Hit(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val time: Long,
    val host: String,
    val app: String? = null,
)

@Entity data class AppCount(@PrimaryKey val app: String, val count: Long)

@Dao
abstract class Stats {
    @Query("SELECT * FROM Daily ORDER BY day DESC") abstract fun days(): Flow<List<Daily>>

    @Query("SELECT * FROM Hit ORDER BY id DESC LIMIT 150") abstract fun recent(): Flow<List<Hit>>

    @Insert(onConflict = OnConflictStrategy.IGNORE) abstract suspend fun add(day: Daily)

    @Query("UPDATE Daily SET count=count+:delta WHERE day=:day")
    abstract suspend fun incrementBy(day: String, delta: Long)

    @Insert abstract suspend fun log(hit: Hit)

    @Insert abstract suspend fun logAll(hits: List<Hit>)

    @Query("DELETE FROM Hit WHERE time<=:cutoff OR id <= (SELECT MAX(id)-500 FROM Hit)")
    abstract suspend fun prune(cutoff: Long = System.currentTimeMillis() - 86400000L)

    @Query("SELECT * FROM AppCount ORDER BY count DESC") abstract fun totals(): Flow<List<AppCount>>

    @Query("SELECT app FROM AppCount") abstract suspend fun trackedApps(): List<String>

    @Query("DELETE FROM AppCount WHERE app IN (:apps)")
    abstract suspend fun deleteApps(apps: List<String>)

    @Query("DELETE FROM Hit WHERE app IN (:apps)")
    abstract suspend fun deleteHitsForApps(apps: List<String>)

    @Insert(onConflict = OnConflictStrategy.IGNORE) abstract suspend fun createApp(row: AppCount)

    @Query("UPDATE AppCount SET count=count+:delta WHERE app=:app")
    abstract suspend fun bumpBy(app: String, delta: Long)

    @Transaction
    open suspend fun record(host: String?, app: String) {
        createApp(AppCount(app, 0))
        bumpBy(app, 1L)
        val day = LocalDate.now().toString()
        add(Daily(day, 0))
        incrementBy(day, 1L)
        if (host != null) {
            log(Hit(time = System.currentTimeMillis(), host = host, app = app))
            prune()
        }
    }

    @Transaction
    open suspend fun flushBatch(
        dailyDeltas: Map<String, Long>,
        appDeltas: Map<String, Long>,
        hits: List<Hit>,
        shouldPrune: Boolean,
    ) {
        for ((day, delta) in dailyDeltas) {
            if (delta > 0L) {
                add(Daily(day, 0))
                incrementBy(day, delta)
            }
        }
        for ((app, delta) in appDeltas) {
            if (delta > 0L) {
                createApp(AppCount(app, 0))
                bumpBy(app, delta)
            }
        }
        if (hits.isNotEmpty()) {
            logAll(hits)
        }
        if (shouldPrune) {
            prune()
        }
    }
}

/**
 * Coalesces blocked-DNS statistics in memory and commits a single SQLite transaction every 5 seconds
 * (or immediately on burst/shutdown), eliminating per-packet flash-disk wakeups during ad retry storms.
 */
object StatsBatcher {
    private val lock = Any()
    private val pendingDaily = HashMap<String, Long>()
    private val pendingApps = HashMap<String, Long>()
    private val pendingHits = ArrayList<Hit>()
    private var flushJob: Job? = null
    private var lastPruneMs = 0L

    fun recordBlocked(context: Context, hostToLog: String?, app: String) {
        val appCtx = context.applicationContext
        val today = LocalDate.now().toString()
        val now = System.currentTimeMillis()
        var immediate = false
        synchronized(lock) {
            pendingDaily[today] = (pendingDaily[today] ?: 0L) + 1L
            pendingApps[app] = (pendingApps[app] ?: 0L) + 1L
            if (hostToLog != null) {
                if (pendingHits.size >= 256) pendingHits.removeAt(0)
                pendingHits.add(Hit(time = now, host = hostToLog, app = app))
                if (pendingHits.size >= 32) immediate = true
            }
            if (flushJob?.isActive != true || immediate) {
                flushJob?.cancel()
                flushJob =
                    appScope.launch {
                        if (!immediate) delay(5000L)
                        flushNow(appCtx)
                    }
            }
        }
    }

    fun clearPendingHits() {
        synchronized(lock) { pendingHits.clear() }
    }

    suspend fun flushNow(context: Context) {
        val dailySnap: Map<String, Long>
        val appSnap: Map<String, Long>
        val hitsSnap: List<Hit>
        val doPrune: Boolean
        val now = System.currentTimeMillis()
        synchronized(lock) {
            if (pendingDaily.isEmpty() && pendingApps.isEmpty() && pendingHits.isEmpty()) return
            dailySnap = HashMap(pendingDaily)
            appSnap = HashMap(pendingApps)
            hitsSnap = ArrayList(pendingHits)
            pendingDaily.clear()
            pendingApps.clear()
            pendingHits.clear()
            doPrune = hitsSnap.isNotEmpty() && (now - lastPruneMs >= 300_000L)
            if (doPrune) lastPruneMs = now
        }
        runCatching {
            History.get(context.applicationContext)
                .flushBatch(dailySnap, appSnap, hitsSnap, doPrune)
        }
    }
}

@Database(entities = [Daily::class, Hit::class, AppCount::class], version = 3, exportSchema = false)
abstract class History : RoomDatabase() {
    abstract fun stats(): Stats

    companion object {
        private var instance: History? = null

        @Synchronized
        private fun database(c: Context): History {
            val db =
                instance
                    ?: Room.databaseBuilder(c.applicationContext, History::class.java, "history")
                        .addMigrations(
                            object : Migration(1, 2) {
                                override fun migrate(db: SupportSQLiteDatabase) {
                                    db.execSQL(
                                        "CREATE TABLE AppCount (app TEXT NOT NULL PRIMARY KEY, count INTEGER NOT NULL)"
                                    )
                                }
                            },
                            object : Migration(2, 3) {
                                override fun migrate(db: SupportSQLiteDatabase) {
                                    db.execSQL("ALTER TABLE Hit ADD COLUMN app TEXT")
                                }
                            },
                        )
                        .addCallback(
                            object : Callback() {
                                override fun onOpen(db: SupportSQLiteDatabase) {
                                    super.onOpen(db)
                                    runCatching { db.query("PRAGMA secure_delete = ON").close() }
                                }
                            }
                        )
                        .build()
            instance = db
            return db
        }

        fun get(c: Context): Stats = database(c).stats()

        suspend fun wipeHits(c: Context) {
            StatsBatcher.clearPendingHits()
            StatsBatcher.flushNow(c)
            val db = database(c)
            db.stats().prune(Long.MAX_VALUE)
            compactAndOptimize(c)
        }

        suspend fun pruneUninstalledApps(c: Context, installedPackages: Set<String>): Int {
            val appCtx = c.applicationContext
            if (!appCtx.getDatabasePath("history").exists()) return 0
            StatsBatcher.flushNow(appCtx)
            val stats = get(appCtx)
            val stale =
                stats
                    .trackedApps()
                    .filter { it != "Unattributed" && it != appCtx.packageName && it !in installedPackages }
            if (stale.isNotEmpty()) {
                stale.chunked(200).forEach { chunk ->
                    stats.deleteApps(chunk)
                    stats.deleteHitsForApps(chunk)
                }
            }
            return stale.size
        }

        fun compactAndOptimize(c: Context) {
            val appCtx = c.applicationContext
            if (!appCtx.getDatabasePath("history").exists()) return
            runCatching {
                val sql = database(appCtx).openHelper.writableDatabase
                sql.query("PRAGMA wal_checkpoint(TRUNCATE)").close()
                sql.query("PRAGMA optimize").close()
                android.database.sqlite.SQLiteDatabase.releaseMemory()
            }
        }
    }
}

fun schedule(c: Context, wifiOnly: Boolean = true) {
    val wm = WorkManager.getInstance(c)
    wm.enqueueUniquePeriodicWork(
        "releases",
        ExistingPeriodicWorkPolicy.KEEP,
        PeriodicWorkRequestBuilder<ReleaseCheck>(24, TimeUnit.HOURS)
            .setConstraints(
                Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.UNMETERED)
                    .setRequiresBatteryNotLow(true)
                    .build()
            )
            .build(),
    )
    val updateWork =
        PeriodicWorkRequestBuilder<Refresh>(24, TimeUnit.HOURS)
            .setInitialDelay(24, TimeUnit.HOURS)
            .setConstraints(
                Constraints.Builder()
                    .setRequiredNetworkType(
                        if (wifiOnly) NetworkType.UNMETERED else NetworkType.CONNECTED
                    )
                    .setRequiresBatteryNotLow(true)
                    .build()
            )
            .build()
    wm.enqueueUniquePeriodicWork("normal", ExistingPeriodicWorkPolicy.UPDATE, updateWork)
    // Prune at most once per 24h while battery is healthy instead of waking the app every hour.
    wm.enqueueUniquePeriodicWork(
        "prune",
        ExistingPeriodicWorkPolicy.UPDATE,
        PeriodicWorkRequestBuilder<Cleanup>(24, TimeUnit.HOURS)
            .setInitialDelay(24, TimeUnit.HOURS)
            .setConstraints(Constraints.Builder().setRequiresBatteryNotLow(true).build())
            .build(),
    )
}

class Cleanup(c: Context, p: WorkerParameters) : CoroutineWorker(c, p) {
    override suspend fun doWork(): Result {
        val appCtx = applicationContext
        if (!appCtx.getDatabasePath("history").exists()) return Result.success()
        History.get(appCtx).prune()
        return Result.success()
    }
}

class Refresh(c: Context, p: WorkerParameters) : CoroutineWorker(c, p) {
    override suspend fun doWork(): Result =
        withContext(Dispatchers.IO) {
            val c = applicationContext
            val conf = c.prefs.data.first()
            val isManual = inputData.getBoolean("manual", false)
            if (!isManual && conf[updates] == false) return@withContext Result.success()
            val selected = conf.lists()
            val newEtags = HashMap<String, String>()
            val newLastMods = HashMap<String, String>()
            var changedAny = false
            try {
                for (name in selected) {
                    val targetFile = File(c.filesDir, "$name.txt")
                    val hasLocal = targetFile.exists()
                    val temp = File.createTempFile("list", ".tmp", c.filesDir)
                    try {
                        val conn =
                            URL(
                                    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/${lists.getValue(name)}-onlydomains.txt"
                                )
                                .openConnection(java.net.Proxy.NO_PROXY)
                                as javax.net.ssl.HttpsURLConnection
                        try {
                            conn.connectTimeout = 12000
                            conn.readTimeout = 20000
                            conn.instanceFollowRedirects = false
                            conn.setRequestProperty("Accept-Encoding", "gzip")
                            if (hasLocal) {
                                conf[feedEtagKey(name)]?.takeIf { it.isNotBlank() }?.let {
                                    conn.setRequestProperty("If-None-Match", it)
                                }
                                conf[feedLastModKey(name)]?.takeIf { it.isNotBlank() }?.let {
                                    conn.setRequestProperty("If-Modified-Since", it)
                                }
                            }
                            val code = conn.responseCode
                            if (code == HttpURLConnection.HTTP_NOT_MODIFIED && hasLocal) {
                                conn.inputStream?.close()
                                continue
                            }
                            require(code == HttpURLConnection.HTTP_OK)
                            val rawStream =
                                if (conn.contentEncoding.equals("gzip", ignoreCase = true))
                                    GZIPInputStream(conn.inputStream)
                                else conn.inputStream
                            rawStream.use { input ->
                                temp.outputStream().use { out ->
                                    val buf = ByteArray(16384)
                                    var total = 0
                                    while (true) {
                                        val n = input.read(buf)
                                        if (n < 0) break
                                        total += n
                                        require(total <= 16000000)
                                        out.write(buf, 0, n)
                                    }
                                }
                            }
                            conn.getHeaderField("ETag")?.takeIf { it.isNotBlank() }?.let {
                                newEtags[name] = it
                            }
                            conn.getHeaderField("Last-Modified")?.takeIf { it.isNotBlank() }?.let {
                                newLastMods[name] = it
                            }
                        } finally {
                            conn.disconnect()
                        }
                        Filter.parse(temp.inputStream())
                        check(temp.renameTo(targetFile))
                        changedAny = true
                    } finally {
                        temp.delete()
                    }
                }
                c.prefs.edit {
                    if (changedAny || it[refreshed] == null) {
                        it[refreshed] = System.currentTimeMillis()
                    }
                    it[updateError] = false
                    for ((feed, etag) in newEtags) it[feedEtagKey(feed)] = etag
                    for ((feed, lm) in newLastMods) it[feedLastModKey(feed)] = lm
                }
                Result.success()
            } catch (e: Exception) {
                c.prefs.edit { it[updateError] = true }
                Result.failure()
            }
        }
}
