package dev.adshield

import android.content.Context
import androidx.datastore.preferences.core.*
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

val profile = stringPreferencesKey("profile")
val threats = booleanPreferencesKey("threats")
val game = booleanPreferencesKey("game")
val resolver = stringPreferencesKey("resolver")
val noWifi = stringSetPreferencesKey("noWifi")
val noData = stringSetPreferencesKey("noData")
val scheduleOn = booleanPreferencesKey("schedule")
val startAt = intPreferencesKey("from")
val stopAt = intPreferencesKey("to")
val checkApk = booleanPreferencesKey("checkApk")
val updateMessage = stringPreferencesKey("updateStatus")
val updatePath = stringPreferencesKey("verified")
val modes = listOf("Light", "Balanced", "Aggressive")
val dnsModes = listOf("System", "DoH", "DoT")

fun Preferences.lists() =
    activeLists(this[profile] ?: "Balanced", this[game] == true, this[threats] == true)

fun Preferences.inHours() =
    this[scheduleOn] != true || inWindow(this[startAt] ?: 480, this[stopAt] ?: 1320, minuteNow())

private val switches = listOf(threats, game, scheduleOn, checkApk, boot, updates)
private val collections = listOf(noWifi, noData, exclusions, allowed, denied)

fun backup(p: Preferences): String =
    JSONObject()
        .apply {
            put("adshield", 2)
            switches.forEach { put(it.name, p[it] ?: (it == updates || it == checkApk)) }
            collections.forEach { put(it.name, JSONArray(p[it].orEmpty().sorted())) }
            put(profile.name, p[profile] ?: "Balanced")
            put(resolver.name, p[resolver] ?: "System")
            put(startAt.name, p[startAt] ?: 480)
            put(stopAt.name, p[stopAt] ?: 1320)
        }
        .toString(2)

fun restore(json: String, p: MutablePreferences) {
    val o = JSONObject(json)
    require(o.get("adshield") == 2)
    switches.forEach { p[it] = o.get(it.name) as Boolean }
    for (key in collections) {
        val a = o.getJSONArray(key.name)
        require(a.length() <= 10000)
        p[key] =
            (0 until a.length())
                .map {
                    val v = a.get(it) as String
                    if (key == allowed || key == denied) require(domain(v) == v)
                    else
                        require(
                            v.length <= 255 &&
                                v.matches(Regex("[A-Za-z0-9_.]+")) &&
                                v != "dev.adshield"
                        )
                    v
                }
                .toSet()
    }
    require(p[allowed].orEmpty().intersect(p[denied].orEmpty()).isEmpty())
    p[profile] = o.getString(profile.name).also { require(it in modes) }
    p[resolver] = o.getString(resolver.name).also { require(it in dnsModes) }
    for (key in listOf(startAt, stopAt)) p[key] =
        (o.get(key.name) as Int).also { require(it in 0..1439) }
}

val lists = mapOf("light" to "light", "normal" to "multi", "pro" to "pro", "threat" to "tif.mini")

fun Context.loadLists(selected: List<String>): Set<String> {
    val merged = HashSet<String>()
    for (name in selected) {
        val f = File(filesDir, "$name.txt")
        val data =
            if (f.exists()) runCatching { Filter.parse(f.inputStream()) }.getOrNull() else null
        val entries = data ?: Filter.parse(assets.open("$name.txt"))
        if (selected.size == 1) return entries
        merged.addAll(entries)
    }
    return merged
}
