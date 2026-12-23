package dev.adshield

import android.content.Context
import androidx.datastore.preferences.core.*
import androidx.datastore.preferences.preferencesDataStore
import androidx.room.*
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
data class Hit(@PrimaryKey(autoGenerate = true) val id: Long = 0, val time: Long, val host: String)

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

    @Transaction
    open suspend fun record(host: String?) {
        val day = LocalDate.now().toString()
        add(Daily(day, 0))
        increment(day)
        if (host != null) {
            log(Hit(time = System.currentTimeMillis(), host = host))
            prune()
        }
    }
}

@Database(entities = [Daily::class, Hit::class], version = 1, exportSchema = false)
abstract class History : RoomDatabase() {
    abstract fun stats(): Stats

    companion object {
        private var instance: History? = null

        @Synchronized
        fun get(c: Context): Stats {
            val db =
                instance
                    ?: Room.databaseBuilder(c.applicationContext, History::class.java, "history")
                        .build()
            instance = db
            return db.stats()
        }
    }
}

const val SOURCE =
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt"

fun Context.loadList(): Set<String> {
    val file = File(filesDir, "normal.txt")
    if (file.exists())
        runCatching {
            return Filter.parse(file.inputStream())
        }
    return Filter.parse(assets.open("normal.txt"))
}

fun schedule(c: Context) {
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
            val temp = File.createTempFile("list", ".tmp", c.filesDir)
            try {
                URL(SOURCE)
                    .openConnection()
                    .apply {
                        connectTimeout = 12000
                        readTimeout = 20000
                    }
                    .getInputStream()
                    .use { input ->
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
                Filter.parse(temp.inputStream())
                check(temp.renameTo(File(c.filesDir, "normal.txt")))
                c.prefs.edit {
                    it[refreshed] = System.currentTimeMillis()
                    it[updateError] = false
                }
                Result.success()
            } catch (e: Exception) {
                c.prefs.edit { it[updateError] = true }
                Result.failure()
            } finally {
                temp.delete()
            }
        }
}
