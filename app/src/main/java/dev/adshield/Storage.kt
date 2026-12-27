package dev.adshield

import android.content.Context
import androidx.datastore.preferences.core.*
import androidx.datastore.preferences.preferencesDataStore
import androidx.room.*
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.work.*
import java.io.File
import java.net.URL
import java.time.LocalDate
import java.util.concurrent.TimeUnit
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

    @Query("UPDATE Daily SET count=count+1 WHERE day=:day")
    abstract suspend fun increment(day: String)

    @Insert abstract suspend fun log(hit: Hit)

    @Query("DELETE FROM Hit WHERE time<=:cutoff OR id <= (SELECT MAX(id)-500 FROM Hit)")
    abstract suspend fun prune(cutoff: Long = System.currentTimeMillis() - 86400000L)

    @Query("SELECT * FROM AppCount ORDER BY count DESC") abstract fun totals(): Flow<List<AppCount>>

    @Insert(onConflict = OnConflictStrategy.IGNORE) abstract suspend fun createApp(row: AppCount)

    @Query("UPDATE AppCount SET count=count+1 WHERE app=:app")
    abstract suspend fun bump(app: String)

    @Transaction
    open suspend fun record(host: String?, app: String) {
        createApp(AppCount(app, 0))
        bump(app)
        val day = LocalDate.now().toString()
        add(Daily(day, 0))
        increment(day)
        if (host != null) {
            log(Hit(time = System.currentTimeMillis(), host = host, app = app))
            prune()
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
            val db = database(c)
            db.stats().prune(Long.MAX_VALUE)
            runCatching {
                val sql = db.openHelper.writableDatabase
                sql.query("PRAGMA wal_checkpoint(TRUNCATE)").close()
                sql.execSQL("VACUUM")
            }
        }
    }
}

fun schedule(c: Context) {
    WorkManager.getInstance(c)
        .enqueueUniquePeriodicWork(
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
    val work =
        PeriodicWorkRequestBuilder<Refresh>(24, TimeUnit.HOURS)
            .setInitialDelay(24, TimeUnit.HOURS)
            .setConstraints(
                Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
            )
            .build()
    WorkManager.getInstance(c)
        .enqueueUniquePeriodicWork("normal", ExistingPeriodicWorkPolicy.KEEP, work)
    WorkManager.getInstance(c)
        .enqueueUniquePeriodicWork(
            "prune",
            ExistingPeriodicWorkPolicy.KEEP,
            PeriodicWorkRequestBuilder<Cleanup>(1, TimeUnit.HOURS).build(),
        )
}

class Cleanup(c: Context, p: WorkerParameters) : CoroutineWorker(c, p) {
    override suspend fun doWork(): Result {
        History.get(applicationContext).prune()
        return Result.success()
    }
}

class Refresh(c: Context, p: WorkerParameters) : CoroutineWorker(c, p) {
    override suspend fun doWork(): Result =
        withContext(Dispatchers.IO) {
            val c = applicationContext
            if (!inputData.getBoolean("manual", false) && c.prefs.data.first()[updates] == false)
                return@withContext Result.success()
            val selected = c.prefs.data.first().lists()
            try {
                for (name in selected) {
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
                            require(conn.responseCode == 200)
                            conn.inputStream.use { input ->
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
                        } finally {
                            conn.disconnect()
                        }
                        Filter.parse(temp.inputStream())
                        check(temp.renameTo(File(c.filesDir, "$name.txt")))
                    } finally {
                        temp.delete()
                    }
                }
                c.prefs.edit {
                    it[refreshed] = System.currentTimeMillis()
                    it[updateError] = false
                }
                Result.success()
            } catch (e: Exception) {
                c.prefs.edit { it[updateError] = true }
                Result.failure()
            }
        }
}
