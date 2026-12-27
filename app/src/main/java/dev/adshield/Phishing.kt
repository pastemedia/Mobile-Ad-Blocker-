package dev.adshield

import java.net.IDN
import java.net.URI

enum class RiskLevel {
    Clean,
    Medium,
    High,
}

data class PhishingAssessment(
    val input: String,
    val normalizedUrl: String?,
    val host: String,
    val level: RiskLevel,
    val reasons: List<String>,
) {
    val blockedByDefault: Boolean
        get() = level == RiskLevel.High
}

// Strict first-party corporate domains only — never include multi-tenant user-content hosting suffixes here.
private val brandDomains =
    mapOf(
        "google" to setOf("google.com", "google.co.in", "accounts.google.com", "youtube.com"),
        "apple" to setOf("apple.com", "icloud.com"),
        "microsoft" to setOf("microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"),
        "paypal" to setOf("paypal.com", "paypal.me"),
        "amazon" to setOf("amazon.com", "amazon.in", "amazon.co.uk"),
        "facebook" to setOf("facebook.com", "fb.com", "meta.com"),
        "instagram" to setOf("instagram.com"),
        "whatsapp" to setOf("whatsapp.com", "whatsapp.net"),
        "netflix" to setOf("netflix.com"),
        "github" to setOf("github.com"),
        "sbi" to setOf("onlinesbi.sbi", "sbi.co.in", "sbicard.com"),
        "hdfc" to setOf("hdfcbank.com", "hdfc.com"),
        "icici" to setOf("icicibank.com"),
        "axisbank" to setOf("axisbank.com"),
        "paytm" to setOf("paytm.com"),
        "phonepe" to setOf("phonepe.com"),
        "binance" to setOf("binance.com"),
        "coinbase" to setOf("coinbase.com"),
    )

// Multi-tenant hosting & tunnel domains where arbitrary users control subdomains or buckets.
private val sharedHostingSuffixes =
    setOf(
        "github.io",
        "githubusercontent.com",
        "pages.dev",
        "workers.dev",
        "web.app",
        "firebaseapp.com",
        "vercel.app",
        "netlify.app",
        "amazonaws.com",
        "googleapis.com",
        "blogspot.com",
        "trycloudflare.com",
        "ngrok-free.app",
        "ngrok.io",
        "surge.sh",
        "glitch.me",
        "onrender.com",
    )

private val lureKeywords =
    setOf(
        "login",
        "signin",
        "sign-in",
        "verify",
        "verification",
        "secure",
        "security",
        "account",
        "update",
        "kyc",
        "wallet",
        "recover",
        "recovery",
        "password",
        "passcode",
        "otp",
        "unlock",
        "suspend",
        "suspended",
        "alert",
        "confirm",
        "auth",
        "netbanking",
        "upi",
        "claim",
        "reward",
    )

private val abusedTlds =
    setOf(
        "zip",
        "mov",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "top",
        "xyz",
        "click",
        "loan",
        "work",
        "buzz",
        "rest",
        "fit",
        "icu",
        "shop",
        "live",
    )

private val sensitivePathRegex =
    Regex(
        """(?:/|^|[?&=])(login|signin|sign-in|verify|kyc|password|otp|wallet|recover|netbanking|upi|auth|account-update)(?:/|$|[?&=.-])""",
        RegexOption.IGNORE_CASE,
    )

private val multiPartSuffixes =
    setOf("co.in", "org.in", "gov.in", "nic.in", "ac.in", "co.uk", "org.uk", "com.au", "co.jp") +
        sharedHostingSuffixes

internal fun registrableDomain(asciiHost: String): String {
    val clean = asciiHost.lowercase().trimEnd('.')
    val parts = clean.split('.')
    if (parts.size <= 2) return clean
    val lastThree = if (parts.size >= 3) parts.takeLast(3).joinToString(".") else ""
    if (lastThree in sharedHostingSuffixes && parts.size >= 4) {
        return parts.takeLast(4).joinToString(".")
    }
    val lastTwo = parts.takeLast(2).joinToString(".")
    return if (lastTwo in multiPartSuffixes && parts.size >= 3) {
        parts.takeLast(3).joinToString(".")
    } else lastTwo
}

private fun matchingSharedHostSuffix(asciiHost: String): String? =
    sharedHostingSuffixes.firstOrNull { suffix ->
        asciiHost == suffix || asciiHost.endsWith(".$suffix")
    }

private fun hasMixedConfusableScripts(unicodeHost: String): Boolean {
    var hasLatin = false
    var hasConfusableNonLatin = false
    for (ch in unicodeHost) {
        if (ch == '.' || ch == '-' || ch.isDigit()) continue
        val block = Character.UnicodeBlock.of(ch)
        when (block) {
            Character.UnicodeBlock.BASIC_LATIN,
            Character.UnicodeBlock.LATIN_1_SUPPLEMENT,
            Character.UnicodeBlock.LATIN_EXTENDED_A,
            Character.UnicodeBlock.LATIN_EXTENDED_B -> hasLatin = true
            Character.UnicodeBlock.CYRILLIC,
            Character.UnicodeBlock.CYRILLIC_SUPPLEMENTARY,
            Character.UnicodeBlock.GREEK,
            Character.UnicodeBlock.GREEK_EXTENDED -> hasConfusableNonLatin = true
        }
    }
    return hasLatin && hasConfusableNonLatin
}

private fun normalizeLookalikes(text: String): String =
    buildString(text.length) {
        for (ch in text.lowercase()) {
            append(
                when (ch) {
                    '0' -> 'o'
                    '1', 'l', '|', 'і', 'ӏ' -> 'i'
                    'а', 'α' -> 'a'
                    'е', 'є' -> 'e'
                    'о', 'ο' -> 'o'
                    'р', 'ρ' -> 'p'
                    'с', 'ϲ' -> 'c'
                    'у', 'ү' -> 'y'
                    'х', 'χ' -> 'x'
                    'к' -> 'k'
                    'м' -> 'm'
                    'т' -> 't'
                    else -> ch
                }
            )
        }
    }

fun extractUrls(text: String): List<String> {
    val regex =
        Regex(
            """(?:https?://[^\s<>()"']+)|(?:\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,15}(?:/[^\s<>()"']*)?)"""
        )
    return regex
        .findAll(text)
        .map { it.value.trimEnd('.', ',', ';', ')', ']', '!', '?') }
        .filter { it.isNotBlank() }
        .distinct()
        .take(25)
        .toList()
}

fun assessPhishing(rawInput: String, threatFilter: Filter? = null): PhishingAssessment {
    val trimmed = rawInput.trim()
    if (trimmed.isEmpty()) {
        return PhishingAssessment(rawInput, null, "", RiskLevel.Clean, emptyList())
    }
    val highReasons = mutableListOf<String>()
    val mediumReasons = mutableListOf<String>()

    if (
        Regex("^(?:javascript|data|blob|vbscript):", RegexOption.IGNORE_CASE)
            .containsMatchIn(trimmed)
    ) {
        highReasons.add("Active script or embedded data URI can spoof login forms without a real domain.")
        return PhishingAssessment(rawInput, null, "", RiskLevel.High, highReasons)
    }

    val withScheme =
        if (Regex("^[a-zA-Z][a-zA-Z0-9+.-]*://").containsMatchIn(trimmed)) trimmed
        else "https://$trimmed"

    val authoritySection =
        withScheme.substringAfter("://", "").substringBefore('/').substringBefore('?').substringBefore('#')
    if ('@' in authoritySection) {
        highReasons.add("URL contains an '@' credential prefix that hides the true destination host.")
    }

    val uri = runCatching { URI(withScheme) }.getOrNull()
    val rawHost =
        uri?.host?.removePrefix("[")?.removeSuffix("]")
            ?: authoritySection.substringAfterLast('@').substringBefore(':')
    if (rawHost.isBlank()) {
        return PhishingAssessment(
            rawInput,
            null,
            "",
            if (highReasons.isNotEmpty()) RiskLevel.High else RiskLevel.Medium,
            highReasons.ifEmpty { listOf("Malformed or unreadable destination host.") },
        )
    }

    val asciiHost =
        runCatching { IDN.toASCII(rawHost.trimEnd('.'), IDN.USE_STD3_ASCII_RULES).lowercase() }
            .getOrElse { rawHost.lowercase().trimEnd('.') }
    val unicodeHost = runCatching { IDN.toUnicode(asciiHost) }.getOrElse { asciiHost }
    val pathAndQuery =
        buildString {
            append(uri?.rawPath.orEmpty())
            uri?.rawQuery?.let {
                append('?')
                append(it)
            }
        }
    val sensitivePath = sensitivePathRegex.containsMatchIn(pathAndQuery)

    if (withScheme.startsWith("http://", ignoreCase = true) && sensitivePath) {
        mediumReasons.add("Unencrypted HTTP link targets a login or verification path.")
    }

    // 1. Threat Intelligence blocklist check
    if (
        threatFilter != null &&
            !threatFilter.allowedHost(asciiHost) &&
            threatFilter.blocked(asciiHost)
    ) {
        highReasons.add("Blocked by HaGeZi Threat Intelligence (known phishing, scam, or malware host).")
    }

    // 2. Raw, dotted-hex, dotted-octal, integer, or IPv6 IP address checks
    val isIpHost = ':' in asciiHost || parseIpv4Literal(asciiHost) != null
    if (isIpHost) {
        if (sensitivePath || pathAndQuery.endsWith(".apk", ignoreCase = true)) {
            highReasons.add("Raw or obfuscated IP address hosts a credential prompt or direct APK payload.")
        } else {
            mediumReasons.add("URL uses a raw or encoded IP address instead of a verifiable domain name.")
        }
    }

    // 3. Punycode / IDN homograph checks
    val labels = asciiHost.split('.').filter { it.isNotEmpty() }
    val hasPunycode = labels.any { it.startsWith("xn--") }
    if (hasPunycode || hasMixedConfusableScripts(unicodeHost)) {
        val skeleton = normalizeLookalikes(unicodeHost)
        val spoofedBrand =
            brandDomains.entries.firstOrNull { (brand, officialSet) ->
                val reg = registrableDomain(asciiHost)
                reg !in officialSet &&
                    (skeleton.contains(brand) ||
                        normalizeLookalikes(brand).let { nb ->
                            unicodeHost.split('.', '-').any { normalizeLookalikes(it) == nb }
                        })
            }?.key
        if (spoofedBrand != null || hasMixedConfusableScripts(unicodeHost)) {
            highReasons.add(
                "IDN homograph / Punycode lookalike domain ($asciiHost)" +
                    (spoofedBrand?.let { " impersonating ${it.uppercase()}" } ?: "") +
                    "."
            )
        } else if (sensitivePath) {
            mediumReasons.add("Internationalized Punycode domain ($asciiHost) serves an account or payment path.")
        }
    }

    // 4. Brand impersonation, multi-tenant cloud hosting lures, & deceptive subdomain chains
    if (!isIpHost && labels.size >= 2) {
        val regDomain = registrableDomain(asciiHost)
        val tld = labels.last()
        val sharedSuffix = matchingSharedHostSuffix(asciiHost)
        val tenantHostPart =
            if (sharedSuffix != null && asciiHost.length > sharedSuffix.length)
                asciiHost.removeSuffix(".$sharedSuffix")
            else asciiHost.substringBeforeLast(".$tld")
        val hostTokens = tenantHostPart.split('.', '-', '_').filter { it.isNotBlank() }
        val pathTokens =
            pathAndQuery.lowercase().split('/', '-', '_', '.', '?', '&', '=').filter { it.isNotBlank() }
        val hasLureToken = hostTokens.any { it in lureKeywords } || sensitivePath

        for ((brand, officialDomains) in brandDomains) {
            val isOfficial =
                officialDomains.any { asciiHost == it || asciiHost.endsWith(".$it") }
            if (isOfficial) continue
            val exactHostBrand = hostTokens.any { it == brand }
            val pathBrandOnSharedHost =
                sharedSuffix != null && hasLureToken && pathTokens.any { it == brand }
            val embeddedComSpoof =
                asciiHost.contains("$brand.com.") || asciiHost.contains("$brand.in.")
            val checkLabels =
                if (sharedSuffix != null) tenantHostPart.split('.') else labels.dropLast(1)
            val skeletonLabelMatch =
                checkLabels.any { label ->
                    label.isNotEmpty() &&
                        label != brand &&
                        label.length == brand.length &&
                        normalizeLookalikes(label) == normalizeLookalikes(brand)
                }
            if (
                embeddedComSpoof ||
                    (exactHostBrand && hasLureToken) ||
                    pathBrandOnSharedHost ||
                    skeletonLabelMatch
            ) {
                highReasons.add(
                    "Deceptive URL on '$regDomain' impersonates ${brand.uppercase()} outside official domains."
                )
                break
            }
        }

        if (sharedSuffix != null && hasLureToken && highReasons.isEmpty()) {
            mediumReasons.add(
                "Shared cloud/tunnel host ($sharedSuffix) serves a login or verification page."
            )
        }

        // 5. Abused TLD + login lure or deep subdomain obfuscation
        if (tld in abusedTlds && (hasLureToken || labels.size >= 4)) {
            if (tld == "zip" || tld == "mov") {
                highReasons.add("Deceptive '.$tld' top-level domain mimics a file extension on a sensitive link.")
            } else {
                mediumReasons.add("High-abuse '.$tld' TLD combined with account/verification keywords.")
            }
        }
        if (labels.size >= 5 && sharedSuffix == null) {
            mediumReasons.add("Deep subdomain chain (${labels.size} levels) often used to hide the real domain '$regDomain'.")
        }
    }

    val allReasons = (highReasons + mediumReasons).distinct()
    val level =
        when {
            highReasons.isNotEmpty() -> RiskLevel.High
            mediumReasons.isNotEmpty() -> RiskLevel.Medium
            else -> RiskLevel.Clean
        }
    return PhishingAssessment(rawInput, withScheme, asciiHost, level, allReasons)
}

/**
 * Analyzes pasted or shared text (single URL, domain, or multi-link SMS/chat message).
 * Returns assessments sorted highest-risk first, or an empty list when multi-word prose contains no links.
 */
fun analyzeTextForPhishing(rawText: String, threatFilter: Filter? = null): List<PhishingAssessment> {
    val trimmed = rawText.trim()
    if (trimmed.isEmpty()) return emptyList()
    val extracted = extractUrls(trimmed)
    val targets =
        when {
            extracted.isNotEmpty() -> extracted
            trimmed.any { it.isWhitespace() } -> return emptyList()
            else -> listOf(trimmed)
        }
    return targets
        .map { assessPhishing(it, threatFilter) }
        .sortedWith(
            compareByDescending<PhishingAssessment> { it.level.ordinal }
                .thenByDescending { it.reasons.size }
        )
}

internal fun parseDomPhishingTitleSignal(title: String?): String? {
    if (title.isNullOrBlank()) return null
    val match =
        Regex("""^\[AdShield:\s*Caution\s*-\s*(password|payment|otp)\s+prompt\]""")
            .find(title)
            ?: return null
    return match.groupValues[1]
}

// Checks immediate DOM and observes asynchronous SPA password/card/OTP form mounts for 5 seconds.
const val phishingDomProbeJs =
    """(function(){
 if(!document.querySelector)return '';
 function check(){
  const pw=document.querySelector('input[type="password"]');
  const cc=document.querySelector('input[autocomplete="cc-number"],input[name*="cardnumber" i],input[name*="cvv" i]');
  const otp=document.querySelector('input[autocomplete="one-time-code"]');
  return pw?'password':(cc?'payment':(otp?'otp':''));
 }
 const hit=check();
 if(hit)return hit;
 if(!window.__adshieldObs && window.MutationObserver && document.documentElement){
  window.__adshieldObs=true;
  const obs=new MutationObserver(function(){
   const found=check();
   if(found){
    obs.disconnect();
    document.title='[AdShield: Caution - '+found+' prompt] '+document.title;
   }
  });
  obs.observe(document.documentElement,{childList:true,subtree:true});
  setTimeout(function(){obs.disconnect();},5000);
 }
 return '';
})();"""
