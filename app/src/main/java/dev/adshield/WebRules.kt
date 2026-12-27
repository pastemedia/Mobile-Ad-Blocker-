package dev.adshield

import java.net.URI
import java.net.URLEncoder

// Host checks are shared with the DNS service. Resource paths are only
// visible inside our own WebView, where no TLS interception is necessary.
val webHosts =
    setOf(
        "g.doubleclick.net",
        "ad.doubleclick.net",
        "googlesyndication.com",
        "googletagservices.com",
        "adservice.google.com",
        "pagead2.googleadservices.com",
        "amazon-adsystem.com",
        "ads.pubmatic.com",
        "adsrvr.org",
        "adnxs.com",
        "ads.yahoo.com",
        "ads.twitter.com",
        "static.ads-twitter.com",
        "ads.linkedin.com",
        "ads.pinterest.com",
        "adroll.com",
        "adsafeprotected.com",
        "adform.net",
        "criteo.net",
        "taboola.com",
        "outbrain.com",
        "rubiconproject.com",
        "openx.net",
        "casalemedia.com",
        "smartadserver.com",
        "contextual.media.net",
        "moatads.com",
        "teads.tv",
        "ad-delivery.net",
        "ads.reddit.com",
    )

private val adPath =
    Regex(
        """(?:^|/)(?:ads|adverts?|advertisements?|adserver|adservice|adslots?|ad-banners?|adunits?|pagead|prebid|banner-ads?)(?:/|$)|(?:^|/)(?:adsbygoogle|prebid|gpt_?pubads|pubads_impl|adserver|ads|adscript|adservice)(?:[.-]min)?\.js$""",
        RegexOption.IGNORE_CASE,
    )

private val blockedScheme =
    Regex(
        "^(?:javascript|data|file|content|intent|about|blob|vbscript|mailto|tel|sms|geo|market):",
        RegexOption.IGNORE_CASE,
    )

fun Filter.webBlocked(host: String, path: String, main: Boolean): Boolean {
    if (allowedHost(host)) return false
    return blocked(host) || (!main && adPath.containsMatchIn(path))
}

fun destination(text: String): String? {
    val raw = text.trim()
    if (raw.isBlank() || raw.length > 4096) return null
    if (blockedScheme.containsMatchIn(raw)) return null
    if (raw.startsWith("https://", true))
        return ("https://" + raw.substring(8)).takeIf { safeWebUrl(it) }
    if (raw.startsWith("http://", true))
        return ("https://" + raw.substring(7)).takeIf { safeWebUrl(it) }
    if (Regex("^[a-zA-Z][a-zA-Z0-9+.-]*://").containsMatchIn(raw)) return null
    if (raw.any { it.isWhitespace() })
        return "https://duckduckgo.com/?q=" + URLEncoder.encode(raw, "UTF-8")
    val authority = raw.substringBefore('/').substringBefore('?').substringBefore('#')
    val hostPart = authority.substringBefore(':')
    val portPart = authority.substringAfter(':', "")
    val looksLikeHost =
        '.' in hostPart &&
            !hostPart.startsWith('.') &&
            !hostPart.endsWith('.') &&
            (portPart.isEmpty() || portPart.all { it.isDigit() })
    if (!looksLikeHost)
        return "https://duckduckgo.com/?q=" + URLEncoder.encode(raw, "UTF-8")
    val url = "https://$raw"
    return url.takeIf { safeWebUrl(it) }
}

internal fun parseIpv4Literal(host: String): Long? {
    val clean = host.trim().lowercase()
    if (clean.isEmpty() || clean.any { it !in "0123456789abcdefx." }) return null
    val parts = clean.split('.')
    if (parts.size > 4 || parts.any { it.isEmpty() }) return null
    val nums =
        parts.map { part ->
            try {
                when {
                    part.startsWith("0x") -> part.substring(2).toLong(16)
                    part.length > 1 && part.startsWith("0") && part.all { it in '0'..'7' } ->
                        part.toLong(8)
                    part.all { it.isDigit() } -> part.toLong(10)
                    else -> return null
                }
            } catch (_: NumberFormatException) {
                return null
            }
        }
    return when (nums.size) {
        1 -> nums[0].takeIf { it in 0..0xFFFF_FFFFL }
        2 ->
            if (nums[0] in 0..255 && nums[1] in 0..0xFF_FFFFL) (nums[0] shl 24) or nums[1]
            else null
        3 ->
            if (nums[0] in 0..255 && nums[1] in 0..255 && nums[2] in 0..0xFFFFL)
                (nums[0] shl 24) or (nums[1] shl 16) or nums[2]
            else null
        4 ->
            if (nums.all { it in 0..255 })
                (nums[0] shl 24) or (nums[1] shl 16) or (nums[2] shl 8) or nums[3]
            else null
        else -> null
    }
}

fun isPrivateOrLocalHost(rawHost: String): Boolean {
    val h = rawHost.trim().lowercase().removePrefix("[").removeSuffix("]").trimEnd('.')
    if (h.isEmpty()) return true
    if (
        h == "localhost" ||
            h.endsWith(".localhost") ||
            h.endsWith(".local") ||
            h.endsWith(".internal") ||
            h.endsWith(".home.arpa")
    )
        return true
    parseIpv4Literal(h)?.let { ip ->
        val b0 = ((ip ushr 24) and 0xFF).toInt()
        val b1 = ((ip ushr 16) and 0xFF).toInt()
        if (
            b0 == 0 ||
                b0 == 10 ||
                b0 == 127 ||
                (b0 == 100 && b1 in 64..127) ||
                (b0 == 169 && b1 == 254) ||
                (b0 == 172 && b1 in 16..31) ||
                (b0 == 192 && b1 == 168) ||
                b0 >= 224
        )
            return true
        return false
    }
    if (':' in h) {
        if (h == "::1" || h == "::" || h == "0:0:0:0:0:0:0:1" || h == "0:0:0:0:0:0:0:0")
            return true
        if (
            h.startsWith("fe8") ||
                h.startsWith("fe9") ||
                h.startsWith("fea") ||
                h.startsWith("feb") ||
                h.startsWith("fc") ||
                h.startsWith("fd") ||
                h.startsWith("ff")
        )
            return true
        if (h.startsWith("::ffff:")) {
            val tail = h.substringAfter("::ffff:")
            if (isPrivateOrLocalHost(tail)) return true
        }
    }
    return false
}

fun safeWebUrl(url: String): Boolean =
    runCatching {
            val u = URI(url)
            u.scheme.equals("https", true) &&
                u.host != null &&
                !isPrivateOrLocalHost(u.host) &&
                u.rawUserInfo == null &&
                u.port <= 65535
        }
        .getOrDefault(false)

const val hideAds =
    """(function(){
 const id='adshield-local-style';
 if(document.getElementById(id)||!document.documentElement)return;
 const style=document.createElement('style');style.id=id;
 style.textContent='ins.adsbygoogle,iframe[src*="doubleclick.net/"],iframe[id^="google_ads_iframe"],[id^="div-gpt-ad"],[data-ad-slot],[data-ad-client],.ad-container,.ad-banner,.adsbox,.ad-slot,.advertisement,.advertising-banner,.ad-wrapper,#ad-banner,#ad-container,[aria-label="Advertisement" i]{display:none!important}';
 (document.head||document.documentElement).appendChild(style);
})();"""

enum class BrowseStage {
    Start,
    Preparing,
    Opening,
    Page,
    Error,
}

fun browseStage(request: String?, ready: Boolean, attached: Boolean, failed: Boolean): BrowseStage =
    when {
        request == null -> BrowseStage.Start
        failed -> BrowseStage.Error
        !ready -> BrowseStage.Preparing
        !attached -> BrowseStage.Opening
        else -> BrowseStage.Page
    }
