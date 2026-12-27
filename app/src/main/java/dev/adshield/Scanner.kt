package dev.adshield

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipFile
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

private fun detectHeaderFormat(header: ByteArray, read: Int): Pair<String, Int> {
    if (
        read >= 4 &&
            header[0] == 0x50.toByte() &&
            header[1] == 0x4B.toByte() &&
            header[2] == 0x03.toByte() &&
            header[3] == 0x04.toByte()
    ) return "ZIP/APK" to 0
    if (
        read >= 4 &&
            header[0] == 0x64.toByte() &&
            header[1] == 0x65.toByte() &&
            header[2] == 0x78.toByte() &&
            header[3] == 0x0A.toByte()
    ) return "DEX" to 0
    if (
        read >= 4 &&
            header[0] == 0x7F.toByte() &&
            header[1] == 0x45.toByte() &&
            header[2] == 0x4C.toByte() &&
            header[3] == 0x46.toByte()
    ) return "ELF" to 0
    if (read >= 2 && header[0] == 0x4D.toByte() && header[1] == 0x5A.toByte()) return "PE/EXE" to 0
    if (read >= 2 && header[0] == '#'.code.toByte() && header[1] == '!'.code.toByte())
        return "SCRIPT" to 0
    // PDF spec allows %PDF- anywhere within the first 1024 bytes.
    val pdfScanLimit = minOf(read, 1024)
    if (pdfScanLimit >= 5) {
        val prefix = String(header, 0, pdfScanLimit, Charsets.ISO_8859_1)
        val idx = prefix.indexOf("%PDF-")
        if (idx >= 0) return "PDF" to idx
    }
    if (
        read >= 4 &&
            header[0] == 0x89.toByte() &&
            header[1] == 0x50.toByte() &&
            header[2] == 0x4E.toByte() &&
            header[3] == 0x47.toByte()
    ) return "PNG" to 0
    if (
        read >= 3 &&
            header[0] == 0xFF.toByte() &&
            header[1] == 0xD8.toByte() &&
            header[2] == 0xFF.toByte()
    ) return "JPEG" to 0
    return "DATA" to 0
}

private fun hasTrailingZipCentralDir(file: File): Boolean {
    val len = file.length()
    if (len < 22L) return false
    return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val tailSize = minOf(len, 65557L).toInt()
                val buf = ByteArray(tailSize)
                raf.seek(len - tailSize)
                raf.readFully(buf)
                for (i in buf.size - 22 downTo 0) {
                    if (
                        buf[i] == 0x50.toByte() &&
                            buf[i + 1] == 0x4B.toByte() &&
                            buf[i + 2] == 0x05.toByte() &&
                            buf[i + 3] == 0x06.toByte()
                    ) {
                        return@use true
                    }
                }
                false
            }
        }
        .getOrDefault(false)
}

private val pdfHexEscapeRegex = Regex("""#([0-9A-Fa-f]{2})""")

internal fun decodePdfNames(text: String): String =
    if ('#' !in text) text
    else
        pdfHexEscapeRegex.replace(text) { m ->
            val code = m.groupValues[1].toInt(16)
            if (code in 32..126) code.toChar().toString() else m.value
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

private val embeddedUrlRegex =
    Regex("""https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}""")

private fun inspectUrlsInText(
    text: String,
    threatFilter: Filter?,
    highFindings: MutableList<String>,
    mediumFindings: MutableList<String>,
    seenUrls: MutableSet<String> = HashSet(),
) {
    val urls =
        embeddedUrlRegex
            .findAll(text)
            .map { it.value.trimEnd('.', ',', ';', ')', ']', '\'', '"') }
            .filter { seenUrls.size < 120 && seenUrls.add(it) }
            .toList()
    for (u in urls) {
        val verdict = assessPhishing(u, threatFilter)
        if (verdict.level == RiskLevel.High) {
            val detail = verdict.reasons.firstOrNull() ?: "Suspicious embedded URL"
            highFindings.add(
                "Embedded threat URL (${verdict.host.ifEmpty { u.take(48) }}): $detail"
            )
            if (highFindings.size >= 8) return
        } else if (verdict.level == RiskLevel.Medium && mediumFindings.size < 5) {
            mediumFindings.add("Embedded URL warning (${verdict.host}): ${verdict.reasons.first()}")
        }
    }
}

private fun streamScanBinaryTokens(
    input: InputStream,
    maxBytesToRead: Long,
    threatFilter: Filter?,
    high: MutableList<String>,
    medium: MutableList<String>,
    seenUrls: MutableSet<String>,
    onWindow: (String) -> Unit,
): Long {
    val buf = ByteArray(16384)
    var carry = ""
    var totalRead = 0L
    while (totalRead < maxBytesToRead) {
        val n = input.read(buf)
        if (n < 0) break
        totalRead += n
        val chunk = carry + String(buf, 0, n, Charsets.ISO_8859_1)
        onWindow(chunk)
        inspectUrlsInText(chunk, threatFilter, high, medium, seenUrls)
        carry = if (chunk.length > 256) chunk.takeLast(256) else chunk
    }
    return totalRead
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
        }
    }

    val sha256 = digest.digest().joinToString("") { "%02x".format(it) }
    val (baseFormat, headerOffset) = detectHeaderFormat(head, headLen)
    val trailingZip = hasTrailingZipCentralDir(file)
    val isPolyglotZip = trailingZip && baseFormat != "ZIP/APK"
    var format = if (isPolyglotZip) "POLYGLOT($baseFormat+ZIP)" else baseFormat
    val headSample = String(head, 0, headLen, Charsets.ISO_8859_1)

    if (sha256 == EICAR_SHA256 || headSample.contains(eicarToken)) {
        high.add("EICAR antivirus test signature detected (scanner verification payload).")
    }

    if (isPolyglotZip) {
        high.add(
            "Polyglot / prepended-header archive detected ('$baseFormat' header with trailing ZIP Central Directory — 'Janus' evasion pattern)."
        )
    }

    if (baseFormat == "PDF" && headerOffset > 0) {
        medium.add("PDF header is offset by $headerOffset leading bytes.")
    }

    // Check extension vs magic-byte mismatch
    val effectiveFormats =
        if (isPolyglotZip) setOf(baseFormat, "ZIP/APK") else setOf(baseFormat)
    if (
        ext in passiveExtensions &&
            effectiveFormats.any { it in setOf("ZIP/APK", "DEX", "ELF", "PE/EXE", "SCRIPT") }
    ) {
        high.add("Disguised payload: filename ends with '.$ext' but binary container is $format.")
    }
    if (baseFormat in setOf("DEX", "ELF", "PE/EXE") && ext !in setOf("so", "dex", "exe", "dll")) {
        high.add("Raw executable binary ($baseFormat) detected inside '$safeName'.")
    }

    val seenUrls = HashSet<String>()

    // Full-stream PDF inspection (including #XX hex-escaped PDF Name tokens across the entire file)
    if ("PDF" in effectiveFormats) {
        var foundJs = false
        var foundLaunch = false
        var foundEmbed = false
        file.inputStream().buffered().use { pdfStream ->
            streamScanBinaryTokens(pdfStream, 150_000_000L, threatFilter, high, medium, seenUrls) {
                rawWindow ->
                val decoded = decodePdfNames(rawWindow)
                if (!foundJs && Regex("""/(?:JavaScript|JS)\b""").containsMatchIn(decoded)) {
                    foundJs = true
                    high.add("PDF contains embedded /JavaScript active code.")
                }
                if (!foundLaunch && Regex("""/Launch\b""").containsMatchIn(decoded)) {
                    foundLaunch = true
                    high.add("PDF contains a /Launch external command trigger.")
                }
                if (!foundEmbed && Regex("""/EmbeddedFiles?\b""").containsMatchIn(decoded)) {
                    foundEmbed = true
                    medium.add("PDF carries embedded file attachments.")
                }
            }
        }
    }

    if ("ZIP/APK" in effectiveFormats) {
        val isApkPayload = inspectZipOrApk(file, ext, size, threatFilter, high, medium, seenUrls)
        if (!isPolyglotZip) {
            val officeExtensions = setOf("docx", "xlsx", "pptx", "odt", "ods", "odp", "epub")
            format =
                when {
                    isApkPayload || ext in setOf("apk", "xapk", "apks", "aab") -> "APK"
                    ext in officeExtensions -> "DOCUMENT (ZIP)"
                    else -> "ZIP"
                }
        }
    } else if (baseFormat == "SCRIPT") {
        medium.add("Executable shell/interpreter script header ('#!').")
        if (
            Regex("""\b(?:su\s+-c|chmod\s+\+x|curl\s+.*\|\s*sh|wget\s+.*\|\s*sh)\b""")
                .containsMatchIn(headSample)
        ) {
            high.add("Script invokes privilege escalation or remote pipe-to-shell execution.")
        }
        inspectUrlsInText(headSample, threatFilter, high, medium, seenUrls)
    } else if (baseFormat != "PDF" && ext in setOf("html", "htm", "xhtml", "svg", "xml")) {
        if (
            ext == "svg" &&
                Regex("""<script\b|javascript:|onload\s*=""", RegexOption.IGNORE_CASE)
                    .containsMatchIn(headSample)
        ) {
            high.add("SVG vector image embeds active JavaScript execution.")
        }
        if (
            ext in setOf("html", "htm", "xhtml") &&
                Regex("""<input[^>]+type\s*=\s*["']?password""", RegexOption.IGNORE_CASE)
                    .containsMatchIn(headSample)
        ) {
            medium.add(
                "Local HTML file renders a password input form (common credential phishing attachment)."
            )
        }
        inspectUrlsInText(headSample, threatFilter, high, medium, seenUrls)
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

private fun isZipSlipName(name: String): Boolean =
    name.startsWith("/") ||
        name.startsWith("\\") ||
        name.contains("../") ||
        name.contains("..\\")

private fun hasEncryptedZipEntryFlag(file: File): Boolean =
    runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val len = minOf(raf.length(), 262144L).toInt()
                val buf = ByteArray(len)
                raf.readFully(buf)
                var i = 0
                while (i + 30 <= len) {
                    if (
                        buf[i] == 0x50.toByte() &&
                            buf[i + 1] == 0x4B.toByte() &&
                            buf[i + 2] == 0x03.toByte() &&
                            buf[i + 3] == 0x04.toByte()
                    ) {
                        val flags = (buf[i + 6].toInt() and 0xFF) or ((buf[i + 7].toInt() and 0xFF) shl 8)
                        if ((flags and 0x1) != 0) return@use true
                    }
                    i++
                }
                false
            }
        }
        .getOrDefault(false)

private fun inspectZipOrApk(
    file: File,
    ext: String,
    compressedFileSize: Long,
    threatFilter: Filter?,
    high: MutableList<String>,
    medium: MutableList<String>,
    seenUrls: MutableSet<String>,
): Boolean {
    val officeExtensions = setOf("docx", "xlsx", "pptx", "odt", "ods", "odp", "epub")
    val centralNames = LinkedHashSet<String>()
    val localNames = HashSet<String>()
    var hasManifest = false
    var hasDex = false
    var totalUncompressed = 0L
    var centralOpened = false

    if (hasEncryptedZipEntryFlag(file)) {
        medium.add("Archive contains password-encrypted ZIP entries that hide payloads from static scan.")
    }

    // 1. Authoritative Central Directory scan via ZipFile (what Android PackageInstaller uses)
    runCatching {
        ZipFile(file).use { zf ->
            centralOpened = true
            val entries = zf.entries()
            var count = 0
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                count++
                if (count > 10000) {
                    high.add("Archive exceeds 10,000 entries safety threshold (archive flood / evasion).")
                    return@use
                }
                val name = entry.name
                centralNames.add(name)
                if (isZipSlipName(name)) {
                    high.add("Archive contains path-traversal entry '$name' (Zip-Slip exploit).")
                    return@use
                }
                val lower = name.lowercase()
                if (lower == "androidmanifest.xml") hasManifest = true
                if (lower.endsWith(".dex")) hasDex = true

                if (ext !in setOf("apk", "aab", "xapk", "apks") && ext !in officeExtensions) {
                    val innerExt = lower.substringAfterLast('.', "")
                    if (
                        innerExt in
                            setOf("apk", "dex", "exe", "bat", "cmd", "scr", "ps1", "vbs", "elf", "sh")
                    ) {
                        medium.add("Archive bundles executable file '$name'.")
                    }
                }

                // Stream-measure & full-scan DEX / script / XML entries up to 16 MB each
                val inspectTokens =
                    lower.endsWith(".dex") ||
                        lower.endsWith(".xml") ||
                        lower.endsWith(".js") ||
                        lower.endsWith(".sh")
                var foundInMemoryDex = false
                var foundSu = false
                zf.getInputStream(entry).buffered().use { eis ->
                    if (inspectTokens) {
                        val readBytes =
                            streamScanBinaryTokens(
                                eis,
                                16_000_000L,
                                threatFilter,
                                high,
                                medium,
                                seenUrls,
                            ) { window ->
                                if (lower.endsWith(".dex")) {
                                    if (
                                        !foundInMemoryDex &&
                                            window.contains("InMemoryDexClassLoader")
                                    ) {
                                        foundInMemoryDex = true
                                        medium.add(
                                            "APK bytecode uses in-memory dynamic DEX loading (InMemoryDexClassLoader)."
                                        )
                                    }
                                    if (
                                        !foundSu &&
                                            (window.contains("/system/xbin/su") ||
                                                window.contains("su -c"))
                                    ) {
                                        foundSu = true
                                        medium.add(
                                            "APK bytecode references root shell ('su') execution."
                                        )
                                    }
                                }
                            }
                        totalUncompressed += readBytes
                    } else {
                        val scratch = ByteArray(8192)
                        while (true) {
                            val r = eis.read(scratch)
                            if (r < 0) break
                            totalUncompressed += r
                            if (totalUncompressed > 600_000_000L) break
                        }
                    }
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
        }
    }

    // 2. Sequential Local File Header cross-check via ZipInputStream to catch header differentials
    val localResult =
        runCatching {
            ZipInputStream(file.inputStream().buffered()).use { zis ->
                var count = 0
                while (count < 10005) {
                    val entry = zis.nextEntry ?: break
                    count++
                    val name = entry.name
                    localNames.add(name)
                    if (isZipSlipName(name)) {
                        high.add("Archive contains path-traversal entry '$name' (Zip-Slip exploit).")
                        break
                    }
                    val lower = name.lowercase()
                    if (lower == "androidmanifest.xml") hasManifest = true
                    if (lower.endsWith(".dex")) hasDex = true
                    zis.closeEntry()
                }
            }
        }

    if (centralOpened) {
        val hiddenFromStream =
            (centralNames - localNames).filter { n ->
                val l = n.lowercase()
                l == "androidmanifest.xml" ||
                    l.substringAfterLast('.', "") in executableExtensions
            }
        if (hiddenFromStream.isNotEmpty()) {
            high.add(
                "ZIP header differential: Central Directory contains executable entry '${hiddenFromStream.first()}' hidden from sequential stream headers."
            )
        }
    } else if (localResult.isFailure) {
        medium.add("Malformed or encrypted ZIP/APK container could not be unpacked.")
    }

    if (hasManifest && hasDex) {
        if (ext !in setOf("apk", "xapk", "apks", "aab")) {
            high.add("Hidden Android APK application disguised inside a '.$ext' file.")
        } else {
            medium.add("Installable Android APK package — review permissions and signer before opening.")
        }
    }
    return hasManifest || hasDex
}

// Curated app store installers only — never include manual APK sideloaders (com.google.android.packageinstaller / com.android.packageinstaller).
private val trustedInstallers =
    setOf(
        "com.android.vending",
        "com.sec.android.app.samsungapps",
        "org.fdroid.fdroid",
        "com.aurora.store",
    )

internal fun isTrustedStoreInstaller(installerPackage: String?): Boolean =
    installerPackage != null && installerPackage in trustedInstallers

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
