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

private val brandDomains =
    mapOf(
        "google" to setOf("google.com", "google.co.in", "googleapis.com", "accounts.google.com", "youtube.com"),
        "apple" to setOf("apple.com", "icloud.com"),
        "microsoft" to setOf("microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"),
        "paypal" to setOf("paypal.com", "paypal.me"),
        "amazon" to setOf("amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"),
        "facebook" to setOf("facebook.com", "fb.com", "meta.com"),
        "instagram" to setOf("instagram.com"),
        "whatsapp" to setOf("whatsapp.com", "whatsapp.net"),
        "netflix" to setOf("netflix.com"),
        "github" to setOf("github.com", "githubusercontent.com", "github.io"),
        "sbi" to setOf("onlinesbi.sbi", "sbi.co.in", "sbicard.com"),
        "hdfc" to setOf("hdfcbank.com", "hdfc.com"),
        "icici" to setOf("icicibank.com"),
        "axisbank" to setOf("axisbank.com"),
        "paytm" to setOf("paytm.com"),
        "phonepe" to setOf("phonepe.com"),
        "binance" to setOf("binance.com"),
        "coinbase" to setOf("coinbase.com"),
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

private val ipv4Regex = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
private val numericIpTrick = Regex("""^(?:0x[0-9a-f]+|\d{8,10})$""", RegexOption.IGNORE_CASE)
private val sensitivePathRegex =
    Regex(
        """(?:/|^|[?&=])(login|signin|sign-in|verify|kyc|password|otp|wallet|recover|netbanking|upi|auth|account-update)(?:/|$|[?&=.-])""",
        RegexOption.IGNORE_CASE,
    )

private val multiPartSuffixes =
    setOf("co.in", "org.in", "gov.in", "nic.in", "ac.in", "co.uk", "org.uk", "com.au", "co.jp")

internal fun registrableDomain(asciiHost: String): String {
    val clean = asciiHost.lowercase().trimEnd('.')
    val parts = clean.split('.')
    if (parts.size <= 2) return clean
    val lastTwo = parts.takeLast(2).joinToString(".")
    return if (lastTwo in multiPartSuffixes && parts.size >= 3) {
        parts.takeLast(3).joinToString(".")
    } else lastTwo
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

    // 2. Raw IP address checks
    val isIpHost =
        ipv4Regex.matches(asciiHost) ||
            ':' in asciiHost ||
            numericIpTrick.matches(asciiHost)
    if (isIpHost) {
        if (sensitivePath || pathAndQuery.endsWith(".apk", ignoreCase = true)) {
            highReasons.add("Raw IP address hosts a credential prompt or direct APK payload.")
        } else {
            mediumReasons.add("URL uses a raw IP address instead of a verifiable domain name.")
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

    // 4. Brand impersonation & deceptive subdomain chains
    if (!isIpHost && labels.size >= 2) {
        val regDomain = registrableDomain(asciiHost)
        val tld = labels.last()
        val hostTokens =
            asciiHost
                .substringBeforeLast(".$tld")
                .split('.', '-', '_')
                .filter { it.isNotBlank() }
        val hasLureToken = hostTokens.any { it in lureKeywords } || sensitivePath

        for ((brand, officialDomains) in brandDomains) {
            val isOfficial =
                officialDomains.any { asciiHost == it || asciiHost.endsWith(".$it") }
            if (isOfficial) continue
            val exactTokenMatch = hostTokens.any { it == brand }
            val embeddedComSpoof =
                asciiHost.contains("$brand.com.") || asciiHost.contains("$brand.in.")
            val skeletonLabelMatch =
                labels.dropLast(1).any { label ->
                    label != brand &&
                        label.length == brand.length &&
                        normalizeLookalikes(label) == normalizeLookalikes(brand)
                }
            if (embeddedComSpoof || (exactTokenMatch && hasLureToken) || skeletonLabelMatch) {
                highReasons.add(
                    "Deceptive domain '$regDomain' impersonates ${brand.uppercase()} outside official domains."
                )
                break
            }
        }

        // 5. Abused TLD + login lure or deep subdomain obfuscation
        if (tld in abusedTlds && (hasLureToken || labels.size >= 4)) {
            if (tld == "zip" || tld == "mov") {
                highReasons.add("Deceptive '.$tld' top-level domain mimics a file extension on a sensitive link.")
            } else {
                mediumReasons.add("High-abuse '.$tld' TLD combined with account/verification keywords.")
            }
        }
        if (labels.size >= 5) {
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

const val phishingDomProbeJs =
    """(function(){
 if(!document.querySelector)return '';
 const pw=document.querySelector('input[type="password"]');
 const cc=document.querySelector('input[autocomplete="cc-number"],input[name*="cardnumber" i],input[name*="cvv" i]');
 const otp=document.querySelector('input[autocomplete="one-time-code"]');
 return pw?'password':(cc?'payment':(otp?'otp':''));
})();"""
