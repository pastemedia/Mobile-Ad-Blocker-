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

fun safeWebUrl(url: String): Boolean =
    runCatching {
            val u = URI(url)
            u.scheme.equals("https", true) &&
                u.host != null &&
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
