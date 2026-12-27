package dev.adshield

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.io.InputStream
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.util.zip.ZipInputStream

data class FileScanReport(
    val fileName: String,
    val sizeBytes: Long,
    val sha256: String,
    val detectedFormat: String,
    val level: RiskLevel,
    val findings: List<String>,
)

data class AppScanReport(
    val packageName: String,
    val label: String,
    val versionName: String,
    val isSystem: Boolean,
    val installer: String?,
    val level: RiskLevel,
    val findings: List<String>,
)

// Split across segments so static scanners never confuse our detector constant with an EICAR file.
private val eicarToken: String =
    buildString {
        append("X5O!P%@AP[4\\PZX54(P^)7CC)7}")
        append('$')
        append("EICAR-STANDARD-ANTIVIRUS-TEST-FILE!")
        append('$')
        append("H+H*")
    }

const val EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

fun buildEicarBytes(): ByteArray = eicarToken.encodeToByteArray()

private val directionOverrides = charArrayOf('\u202E', '\u202D', '\u202A', '\u202B', '\u200F', '\u2067')

private val passiveExtensions =
    setOf(
        "pdf",
        "jpg",
        "jpeg",
        "png",
        "gif",
        "webp",
        "bmp",
        "mp3",
        "mp4",
        "wav",
        "ogg",
        "txt",
        "csv",
        "md",
        "json",
    )

private val executableExtensions =
    setOf("apk", "dex", "so", "elf", "sh", "exe", "dll", "bat", "cmd", "scr", "ps1", "vbs", "jar", "js")

private val decoyExtensions =
    setOf("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "mp4", "mp3", "txt")

private fun detectHeaderFormat(header: ByteArray, read: Int): String {
    if (read >= 4 && header[0] == 0x50.toByte() && header[1] == 0x4B.toByte() &&
        header[2] == 0x03.toByte() && header[3] == 0x04.toByte()
    ) return "ZIP/APK"
    if (read >= 4 && header[0] == 0x64.toByte() && header[1] == 0x65.toByte() &&
        header[2] == 0x78.toByte() && header[3] == 0x0A.toByte()
    ) return "DEX"
    if (read >= 4 && header[0] == 0x7F.toByte() && header[1] == 0x45.toByte() &&
        header[2] == 0x4C.toByte() && header[3] == 0x46.toByte()
    ) return "ELF"
    if (read >= 2 && header[0] == 0x4D.toByte() && header[1] == 0x5A.toByte()) return "PE/EXE"
    if (read >= 5 && String(header, 0, 5, Charsets.US_ASCII) == "%PDF-") return "PDF"
    if (read >= 2 && header[0] == '#'.code.toByte() && header[1] == '!'.code.toByte()) return "SCRIPT"
    if (read >= 4 && header[0] == 0x89.toByte() && header[1] == 0x50.toByte() &&
        header[2] == 0x4E.toByte() && header[3] == 0x47.toByte()
    ) return "PNG"
    if (read >= 3 && header[0] == 0xFF.toByte() && header[1] == 0xD8.toByte() &&
        header[2] == 0xFF.toByte()
    ) return "JPEG"
    return "DATA"
}

private fun extractPrintableSample(bytes: ByteArray, limit: Int = bytes.size): String {
    val sb = StringBuilder(minOf(limit, 65536))
    var runStart = -1
    val end = minOf(bytes.size, limit)
    for (i in 0 until end) {
        val c = bytes[i].toInt() and 0xFF
        val printable = c in 32..126 || c == 9 || c == 10 || c == 13
        if (printable) {
            if (runStart < 0) runStart = i
        } else {
            if (runStart >= 0 && i - runStart >= 6) {
                sb.append(String(bytes, runStart, i - runStart, Charsets.US_ASCII))
                sb.append(' ')
                if (sb.length >= 262144) break
            }
            runStart = -1
        }
    }
    if (runStart >= 0 && end - runStart >= 6 && sb.length < 262144) {
        sb.append(String(bytes, runStart, end - runStart, Charsets.US_ASCII))
    }
    return sb.toString()
}

private fun inspectUrlsInText(
    text: String,
    threatFilter: Filter?,
    highFindings: MutableList<String>,
    mediumFindings: MutableList<String>,
) {
    val urls =
        Regex("""https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}""")
            .findAll(text)
            .map { it.value.trimEnd('.', ',', ';', ')', ']', '\'', '"') }
            .distinct()
            .take(40)
            .toList()
    for (u in urls) {
        val verdict = assessPhishing(u, threatFilter)
        if (verdict.level == RiskLevel.High) {
            val detail = verdict.reasons.firstOrNull() ?: "Suspicious embedded URL"
            highFindings.add("Embedded threat URL (${verdict.host.ifEmpty { u.take(48) }}): $detail")
            if (highFindings.size >= 6) return
        } else if (verdict.level == RiskLevel.Medium && mediumFindings.size < 4) {
            mediumFindings.add("Embedded URL warning (${verdict.host}): ${verdict.reasons.first()}")
        }
    }
}

fun scanFile(file: File, displayName: String = file.name, threatFilter: Filter? = null): FileScanReport {
    val high = mutableListOf<String>()
    val medium = mutableListOf<String>()
    val safeName = displayName.trim()
    val size = file.length()

    if (safeName.any { it in directionOverrides }) {
        high.add("Filename uses Unicode direction-override characters (RLO) to spoof its extension.")
    }

    val nameParts = safeName.lowercase().split('.').filter { it.isNotBlank() }
    val ext = if (nameParts.size >= 2) nameParts.last() else ""
    if (nameParts.size >= 3) {
        val prevExt = nameParts[nameParts.size - 2]
        if (prevExt in decoyExtensions && ext in executableExtensions) {
            high.add("Deceptive double extension '.$prevExt.$ext' disguises an executable file.")
        }
    }

    val digest = MessageDigest.getInstance("SHA-256")
    val head = ByteArray(65536)
    var headLen = 0
    val pdfWindow = ByteArray(262144)
    var pdfLen = 0

    file.inputStream().use { input ->
        val buf = ByteArray(16384)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            digest.update(buf, 0, n)
            if (headLen < head.size) {
                val copy = minOf(n, head.size - headLen)
                buf.copyInto(head, headLen, 0, copy)
                headLen += copy
            }
            if (pdfLen < pdfWindow.size) {
                val copy = minOf(n, pdfWindow.size - pdfLen)
                buf.copyInto(pdfWindow, pdfLen, 0, copy)
                pdfLen += copy
            }
        }
    }

    val sha256 = digest.digest().joinToString("") { "%02x".format(it) }
    val format = detectHeaderFormat(head, headLen)
    val headSample = String(head, 0, headLen, Charsets.ISO_8859_1)

    if (sha256 == EICAR_SHA256 || headSample.contains(eicarToken)) {
        high.add("EICAR antivirus test signature detected (scanner verification payload).")
    }

    // Check extension vs magic-byte mismatch
    if (ext in passiveExtensions && format in setOf("ZIP/APK", "DEX", "ELF", "PE/EXE", "SCRIPT")) {
        high.add("Disguised payload: filename ends with '.$ext' but binary header is $format.")
    }
    if (format in setOf("DEX", "ELF", "PE/EXE") && ext !in setOf("so", "dex", "exe", "dll")) {
        high.add("Raw executable binary ($format) detected inside '$safeName'.")
    }

    // Deep inspection by format
    when (format) {
        "ZIP/APK" -> inspectZipOrApk(file, ext, size, threatFilter, high, medium)
        "PDF" -> {
            val pdfText = String(pdfWindow, 0, pdfLen, Charsets.ISO_8859_1)
            if (Regex("""/(?:JavaScript|JS)\b""").containsMatchIn(pdfText)) {
                high.add("PDF contains embedded /JavaScript active code.")
            }
            if (Regex("""/Launch\b""").containsMatchIn(pdfText)) {
                high.add("PDF contains a /Launch external command trigger.")
            }
            if (Regex("""/EmbeddedFiles?\b""").containsMatchIn(pdfText)) {
                medium.add("PDF carries embedded file attachments.")
            }
            inspectUrlsInText(extractPrintableSample(pdfWindow, pdfLen), threatFilter, high, medium)
        }
        "SCRIPT" -> {
            medium.add("Executable shell/interpreter script header ('#!').")
            if (Regex("""\b(?:su\s+-c|chmod\s+\+x|curl\s+.*\|\s*sh|wget\s+.*\|\s*sh)\b""")
                    .containsMatchIn(headSample)
            ) {
                high.add("Script invokes privilege escalation or remote pipe-to-shell execution.")
            }
            inspectUrlsInText(headSample, threatFilter, high, medium)
        }
        else -> {
            if (ext in setOf("html", "htm", "xhtml", "svg", "xml")) {
                if (ext == "svg" && Regex("""<script\b|javascript:|onload\s*=""", RegexOption.IGNORE_CASE)
                        .containsMatchIn(headSample)
                ) {
                    high.add("SVG vector image embeds active JavaScript execution.")
                }
                if (ext in setOf("html", "htm", "xhtml") &&
                    Regex("""<input[^>]+type\s*=\s*["']?password""", RegexOption.IGNORE_CASE)
                        .containsMatchIn(headSample)
                ) {
                    medium.add("Local HTML file renders a password input form (common email/chat credential phishing lure).")
                }
                inspectUrlsInText(headSample, threatFilter, high, medium)
            }
        }
    }

    val allFindings = (high + medium).distinct()
    val level =
        when {
            high.isNotEmpty() -> RiskLevel.High
            medium.isNotEmpty() -> RiskLevel.Medium
            else -> RiskLevel.Clean
        }
    return FileScanReport(safeName, size, sha256, format, level, allFindings)
}

private fun inspectZipOrApk(
    file: File,
    ext: String,
    compressedFileSize: Long,
    threatFilter: Filter?,
    high: MutableList<String>,
    medium: MutableList<String>,
) {
    val officeExtensions = setOf("docx", "xlsx", "pptx", "odt", "ods", "odp", "epub")
    var entryCount = 0
    var totalUncompressed = 0L
    var hasManifest = false
    var hasDex = false
    var sampledBytes = 0
    val scratch = ByteArray(8192)

    runCatching {
        ZipInputStream(file.inputStream().buffered()).use { zis ->
            while (entryCount < 4000) {
                val entry = zis.nextEntry ?: break
                entryCount++
                val name = entry.name
                if (
                    name.startsWith("/") ||
                        name.startsWith("\\") ||
                        name.contains("../") ||
                        name.contains("..\\")
                ) {
                    high.add("Archive contains path-traversal entry '$name' (Zip-Slip exploit).")
                    break
                }
                val lower = name.lowercase()
                if (lower == "androidmanifest.xml") hasManifest = true
                if (lower.endsWith(".dex")) hasDex = true

                if (ext !in setOf("apk", "aab", "xapk", "apks") && ext !in officeExtensions) {
                    val innerExt = lower.substringAfterLast('.', "")
                    if (innerExt in setOf("apk", "dex", "exe", "bat", "cmd", "scr", "ps1", "vbs", "elf")) {
                        medium.add("Archive bundles executable file '$name'.")
                    }
                }

                // Stream-measure uncompressed bytes safely to detect Zip-Bombs and sample DEX/text
                val sampleCap =
                    if (sampledBytes < 1_500_000 &&
                        (lower.endsWith(".dex") || lower.endsWith(".xml") || lower.endsWith(".js") || lower.endsWith(".sh"))
                    ) 262_144 else 0
                val sampleOut = if (sampleCap > 0) java.io.ByteArrayOutputStream() else null

                var entryBytes = 0L
                while (true) {
                    val r = zis.read(scratch)
                    if (r < 0) break
                    entryBytes += r
                    totalUncompressed += r
                    if (sampleOut != null && sampleOut.size() < sampleCap) {
                        val take = minOf(r, sampleCap - sampleOut.size())
                        sampleOut.write(scratch, 0, take)
                        sampledBytes += take
                    }
                    if (totalUncompressed > 600_000_000L) {
                        high.add("Archive expands beyond 600 MB safety threshold (potential Zip-Bomb).")
                        return@use
                    }
                    if (
                        compressedFileSize > 0 &&
                            totalUncompressed > 25_000_000L &&
                            totalUncompressed / compressedFileSize > 120L
                    ) {
                        high.add("Extreme archive compression ratio (>120x) indicates a Zip-Bomb.")
                        return@use
                    }
                }

                if (sampleOut != null && sampleOut.size() > 0) {
                    val printable = extractPrintableSample(sampleOut.toByteArray())
                    if (lower.endsWith(".dex")) {
                        if (printable.contains("InMemoryDexClassLoader") || printable.contains("DexClassLoader")) {
                            medium.add("APK bytecode uses dynamic DEX code loading (DexClassLoader).")
                        }
                        if (printable.contains("/system/xbin/su") || printable.contains("su -c")) {
                            medium.add("APK bytecode references root shell ('su') execution.")
                        }
                    }
                    inspectUrlsInText(printable, threatFilter, high, medium)
                }
                zis.closeEntry()
            }
        }
    }.onFailure {
        medium.add("Malformed or encrypted ZIP/APK container could not be fully unpacked.")
    }

    if (hasManifest && hasDex) {
        if (ext !in setOf("apk", "xapk", "apks", "aab")) {
            high.add("Hidden Android APK application disguised inside a '.$ext' file.")
        } else {
            medium.add("Installable Android APK package — review permissions and signer before opening.")
        }
    }
}

private val trustedInstallers =
    setOf(
        "com.android.vending",
        "com.google.android.packageinstaller",
        "com.sec.android.app.samsungapps",
        "org.fdroid.fdroid",
        "com.aurora.store",
    )

@SuppressLint("QueryPermissionsNeeded")
fun scanInstalledApps(
    context: Context,
    onProgress: ((scanned: Int, total: Int) -> Unit)? = null,
): List<AppScanReport> {
    val pm = context.packageManager
    val launcherSet =
        pm.queryIntentActivities(
                Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),
                0,
            )
            .map { it.activityInfo.packageName }
            .toSet()

    val flags =
        PackageManager.GET_PERMISSIONS or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_SIGNING_CERTIFICATES
    val packages =
        pm.getInstalledPackages(flags).filter { it.packageName != context.packageName }
    val reports = ArrayList<AppScanReport>(packages.size)

    packages.forEachIndexed { index, info ->
        onProgress?.invoke(index + 1, packages.size)
        reports.add(evaluatePackage(pm, info, info.packageName in launcherSet))
    }

    return reports.sortedWith(
        compareByDescending<AppScanReport> { it.level.ordinal }
            .thenByDescending { it.findings.size }
            .thenBy { it.label.lowercase() }
    )
}

@Suppress("DEPRECATION")
private fun evaluatePackage(
    pm: PackageManager,
    info: PackageInfo,
    hasLauncher: Boolean,
): AppScanReport {
    val pkg = info.packageName
    val appInfo = info.applicationInfo
    val label =
        appInfo?.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() } ?: pkg
    val version = info.versionName ?: info.longVersionCode.toString()
    val sysFlags = ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
    val isSystem = appInfo != null && (appInfo.flags and sysFlags) != 0
    val installer =
        runCatching {
                if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
                else pm.getInstallerPackageName(pkg)
            }
            .getOrNull()

    val high = mutableListOf<String>()
    val medium = mutableListOf<String>()

    val perms = info.requestedPermissions.orEmpty().toSet()
    val hasInternet = android.Manifest.permission.INTERNET in perms
    val hasSms =
        perms.any {
            it == android.Manifest.permission.READ_SMS ||
                it == android.Manifest.permission.RECEIVE_SMS ||
                it == android.Manifest.permission.SEND_SMS
        }
    val hasOverlay = android.Manifest.permission.SYSTEM_ALERT_WINDOW in perms
    val hasInstallPackages = android.Manifest.permission.REQUEST_INSTALL_PACKAGES in perms
    val hasBoot = android.Manifest.permission.RECEIVE_BOOT_COMPLETED in perms
    val hasCallLogOrMic =
        perms.any {
            it == android.Manifest.permission.READ_CALL_LOG ||
                it == android.Manifest.permission.RECORD_AUDIO ||
                it == android.Manifest.permission.PROCESS_OUTGOING_CALLS
        }

    val declaresAccessibility =
        info.services?.any { it.permission == android.Manifest.permission.BIND_ACCESSIBILITY_SERVICE } == true
    val declaresDeviceAdmin =
        info.receivers?.any { it.permission == android.Manifest.permission.BIND_DEVICE_ADMIN } == true
    val declaresNotificationListener =
        info.services?.any {
            it.permission == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
        } == true

    // Certificate checks
    val debugSigned =
        runCatching {
                val signers = info.signingInfo?.apkContentsSigners.orEmpty()
                val cf = CertificateFactory.getInstance("X.509")
                signers.any { sig ->
                    val cert =
                        cf.generateCertificate(ByteArrayInputStream(sig.toByteArray()))
                            as X509Certificate
                    cert.subjectX500Principal.name.contains("Android Debug", ignoreCase = true)
                }
            }
            .getOrDefault(false)

    if (!isSystem) {
        if (
            pkg.startsWith("com.android.system") ||
                pkg.startsWith("android.system.") ||
                pkg.startsWith("com.google.android.gms.")
        ) {
            high.add("Non-system package masquerades under a reserved Android/Google system namespace.")
        }

        if (declaresAccessibility && (hasSms || (hasOverlay && hasInstallPackages))) {
            high.add(
                "Trojan/spyware risk pattern: Accessibility service combined with SMS or screen-overlay installer access."
            )
        } else if (declaresAccessibility && hasInternet && installer !in trustedInstallers) {
            medium.add("Sideloaded app declares an Accessibility service with full internet access.")
        }

        if (declaresDeviceAdmin && (hasSms || hasOverlay)) {
            high.add("Device Administrator persistence combined with SMS or screen-overlay permissions.")
        } else if (declaresDeviceAdmin && installer !in trustedInstallers) {
            medium.add("Sideloaded app registers a Device Administrator receiver.")
        }

        if (!hasLauncher && hasInternet && hasBoot && installer !in trustedInstallers) {
            if (hasSms || hasCallLogOrMic || hasOverlay) {
                high.add(
                    "Hidden-icon sideloaded app starts at boot with internet and SMS/audio/overlay access (stalkerware indicator)."
                )
            } else {
                medium.add("Sideloaded app has no launcher icon, starts at boot, and accesses the internet.")
            }
        }

        if (declaresNotificationListener && hasInternet && installer !in trustedInstallers) {
            medium.add("Sideloaded app can read all incoming notifications (including 2FA/OTP codes).")
        }

        if (hasInstallPackages && hasInternet && installer !in trustedInstallers) {
            medium.add("Sideloaded app can download and prompt installation of other APK packages.")
        }

        val cleartext =
            appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0
        if (cleartext && hasInternet && hasSms) {
            medium.add("Allows unencrypted HTTP cleartext traffic while holding SMS permissions.")
        }

        if (debugSigned) {
            medium.add("Signed with a development 'Android Debug' test certificate.")
        }
    }

    val allFindings = (high + medium).distinct()
    val level =
        when {
            high.isNotEmpty() -> RiskLevel.High
            medium.isNotEmpty() -> RiskLevel.Medium
            else -> RiskLevel.Clean
        }
    return AppScanReport(pkg, label, version, isSystem, installer, level, allFindings)
}
