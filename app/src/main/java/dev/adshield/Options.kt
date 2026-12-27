package dev.adshield

import android.content.Context
import androidx.datastore.preferences.core.*
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

val webAds = booleanPreferencesKey("webAds")
val phishingGuard = booleanPreferencesKey("phishingGuard")
val blockRiskyPorts = booleanPreferencesKey("blockRiskyPorts")
val strictDns = booleanPreferencesKey("strictDns")
val wifiOnlyUpdates = booleanPreferencesKey("wifiOnlyUpdates")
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
val updateSha256 = stringPreferencesKey("verifiedSha256")
val releaseEtag = stringPreferencesKey("releaseEtag")
val modes = listOf("Light", "Balanced", "Aggressive")
val dnsModes = listOf("System", "DoH", "DoT")

fun feedEtagKey(name: String) = stringPreferencesKey("etag_$name")

fun feedLastModKey(name: String) = stringPreferencesKey("lastmod_$name")

fun Preferences.lists() =
    activeLists(this[profile] ?: "Balanced", this[game] == true, this[threats] != false)

fun Preferences.inHours() =
    this[scheduleOn] != true || inWindow(this[startAt] ?: 480, this[stopAt] ?: 1320, minuteNow())

private val switches = listOf(threats, game, scheduleOn, checkApk, boot, updates)
private val collections = listOf(noWifi, noData, exclusions, allowed, denied)

fun backup(p: Preferences): String =
    JSONObject()
        .apply {
            put("adshield", 2)
            put(webAds.name, p[webAds] ?: true)
            put(phishingGuard.name, p[phishingGuard] ?: true)
            put(blockRiskyPorts.name, p[blockRiskyPorts] ?: false)
            put(strictDns.name, p[strictDns] ?: false)
            put(wifiOnlyUpdates.name, p[wifiOnlyUpdates] ?: true)
            switches.forEach {
                put(it.name, p[it] ?: (it == threats || it == updates || it == checkApk))
            }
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
    p[webAds] = if (o.has(webAds.name)) o.get(webAds.name) as Boolean else true
    p[phishingGuard] =
        if (o.has(phishingGuard.name)) o.get(phishingGuard.name) as Boolean else true
    p[blockRiskyPorts] =
        if (o.has(blockRiskyPorts.name)) o.get(blockRiskyPorts.name) as Boolean else false
    p[strictDns] = if (o.has(strictDns.name)) o.get(strictDns.name) as Boolean else false
    p[wifiOnlyUpdates] =
        if (o.has(wifiOnlyUpdates.name)) o.get(wifiOnlyUpdates.name) as Boolean else true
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

fun summarizeBackupChanges(json: String, current: Preferences): List<String> {
    val preview = mutablePreferencesOf()
    restore(json, preview)
    return buildList {
        add("Profile: ${preview[profile]} • Resolver: ${preview[resolver]}")
        if (preview[phishingGuard] == false) {
            add("WARNING: Turns OFF heuristic anti-phishing protection in Browse.")
        }
        if (current[threats] != false && preview[threats] == false) {
            add("WARNING: Turns OFF HaGeZi Threat Intelligence DNS feed.")
        }
        val newAllowed = preview[allowed].orEmpty() - current[allowed].orEmpty()
        if (newAllowed.isNotEmpty()) {
            val sample = newAllowed.sorted().take(4).joinToString(", ")
            add(
                "Adds ${newAllowed.size} allowed domain(s): $sample" +
                    if (newAllowed.size > 4) "…" else ""
            )
        }
        val newExclusions = preview[exclusions].orEmpty() - current[exclusions].orEmpty()
        if (newExclusions.isNotEmpty()) {
            add("Excludes ${newExclusions.size} additional app(s) from DNS filtering.")
        }
        val prevFirewall = (current[noWifi].orEmpty() + current[noData].orEmpty()).size
        val nextFirewall = (preview[noWifi].orEmpty() + preview[noData].orEmpty()).size
        if (prevFirewall != nextFirewall) {
            add("App firewall restrictions change from $prevFirewall to $nextFirewall app(s).")
        }
    }
}

val lists = mapOf("light" to "light", "normal" to "multi", "pro" to "pro", "threat" to "tif.mini")

fun Preferences.blockRules() =
    this[denied].orEmpty() + if (this[webAds] != false) webHosts else emptySet()

private data class CachedFeed(val stamp: Long, val ref: java.lang.ref.SoftReference<Set<String>>)

private val feedCache = HashMap<String, CachedFeed>(4)

@Synchronized
fun Context.cachedFeed(name: String): Set<String> {
    val f = File(filesDir, "$name.txt")
    val stamp = if (f.exists()) f.lastModified() else 0L
    feedCache[name]?.let { hit ->
        if (hit.stamp == stamp) {
            hit.ref.get()?.let {
                return it
            }
        }
    }
    val data = if (f.exists()) runCatching { Filter.parse(f.inputStream()) }.getOrNull() else null
    val effectiveStamp = if (data != null) stamp else 0L
    val entries = data ?: Filter.parse(assets.open("$name.txt"))
    feedCache[name] = CachedFeed(effectiveStamp, java.lang.ref.SoftReference(entries))
    return entries
}

@Synchronized
fun Context.cachedLists(key: Pair<Long, List<String>>): List<Set<String>> {
    val selected = key.second
    val keep = selected.toSet() + "threat"
    feedCache.keys.retainAll { it in keep }
    return selected.map { cachedFeed(it) }
}

@Synchronized
fun trimFeedCache(keep: Collection<String> = emptyList()) {
    if (keep.isEmpty()) feedCache.clear()
    else {
        val allowedNames = keep.toSet()
        feedCache.keys.retainAll { it in allowedNames }
    }
}
