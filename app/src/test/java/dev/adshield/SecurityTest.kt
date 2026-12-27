package dev.adshield

import androidx.datastore.preferences.core.mutablePreferencesOf
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.*
import org.junit.Test

class SecurityTest {
    private val threatFilter = Filter(setOf("evil-c2.example", "phish-bank.example"))

    @Test
    fun phishingDetectsSpoofingTenantAbuseAndOctalIpsWhileLeavingOfficialSitesClean() {
        // Legitimate first-party sites and benign shared-hosting project pages must stay Clean
        for (cleanUrl in
            listOf(
                "https://accounts.google.com/ServiceLogin",
                "https://www.paypal.com/signin",
                "https://onlinesbi.sbi/",
                "https://www.hdfcbank.com/personal",
                "https://en.wikipedia.org/wiki/Transport_Layer_Security",
                "https://github.com/pastemedia/Mobile-Ad-Blocker-",
                "https://docs-demo.github.io/portfolio/",
            )) {
            val res = assessPhishing(cleanUrl, threatFilter)
            assertEquals("Expected Clean for $cleanUrl: ${res.reasons}", RiskLevel.Clean, res.level)
        }

        // Known Threat Intelligence domain
        assertEquals(
            RiskLevel.High,
            assessPhishing("https://login.phish-bank.example/auth", threatFilter).level,
        )

        // Brand impersonation, multi-tenant cloud lures (SEC-05), dotted-hex/octal IPs, homographs
        for (phishUrl in
            listOf(
                "https://paypal-login-verify.top/signin",
                "https://sbi-kyc-update.xyz/verify",
                "https://accounts.google.com.security-alert.org/login",
                "https://accounts.google.com@attacker.example/signin",
                "https://198.51.100.42/login",
                "https://0xc6.0x33.0x64.0x2a/login",
                "https://0306.063.0144.052/verify",
                "https://github-security-verify.attacker.github.io/login",
                "https://random-user.github.io/sbi-kyc/login",
                "https://phish-bucket.s3.amazonaws.com/amazon-account/verify",
                "https://storage.googleapis.com/google-login/signin",
                "https://statement-download.zip/login",
                "https://xn--pple-43d.com/signin",
                "javascript:alert(document.cookie)",
            )) {
            val res = assessPhishing(phishUrl, threatFilter)
            assertEquals("Expected High for $phishUrl (${res.reasons})", RiskLevel.High, res.level)
            assertTrue(res.blockedByDefault)
        }
    }

    @Test
    fun ssrfAndLocalHostProtectionBlocksLoopbackLanAndEncodedPrivateIps() {
        for (localUrl in
            listOf(
                "https://localhost/admin",
                "https://router.local/setup",
                "https://127.0.0.1:8443/api",
                "https://192.168.1.1/login",
                "https://10.0.0.1/",
                "https://172.16.5.4/",
                "https://169.254.169.254/latest/meta-data",
                "https://0x7f.0.0.1/",
                "https://0177.0.0.1/",
                "https://2130706433/",
                "https://[::1]/",
                "https://[fe80::1]/",
            )) {
            assertFalse("Expected safeWebUrl=false for $localUrl", safeWebUrl(localUrl))
        }
        assertTrue(safeWebUrl("https://www.wikipedia.org/"))
        assertTrue(safeWebUrl("https://example.com:8443/app"))
    }

    @Test
    fun extractUrlsPullsLinksFromMessages() {
        val sms =
            "URGENT: Your account KYC expires today. Verify immediately at http://sbi-kyc-alert.top/verify or visit support.example.com/help."
        val urls = extractUrls(sms)
        assertTrue(urls.contains("http://sbi-kyc-alert.top/verify"))
        assertTrue(urls.contains("support.example.com/help"))
    }

    @Test
    fun malwareScannerCatchesPolyglotsHexEscapedPdfsLargeDexUrlsAndDisguisedApks() {
        val dir = Files.createTempDirectory("adshield-scan-test").toFile()
        try {
            // 1. EICAR test file
            val eicar = File(dir, "eicar.com").apply { writeBytes(buildEicarBytes()) }
            val eicarRep = scanFile(eicar, "eicar.com", threatFilter)
            assertEquals(EICAR_SHA256, eicarRep.sha256)
            assertEquals(RiskLevel.High, eicarRep.level)

            // 2. Clean PDF vs PDF with #XX hex-escaped /JavaScript placed past 300 KB (SEC-03)
            val cleanPdf =
                File(dir, "receipt.pdf").apply {
                    writeText("%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
                }
            assertEquals(RiskLevel.Clean, scanFile(cleanPdf, "receipt.pdf", threatFilter).level)

            val hexPdf =
                File(dir, "stealth_exploit.pdf").apply {
                    outputStream().use { out ->
                        out.write("%PDF-1.7\n".encodeToByteArray())
                        out.write(ByteArray(320_000) { ' '.code.toByte() })
                        // /#4aava#53cript and /#4caunch past the old 256 KB window!
                        out.write(
                            "\n<< /OpenAction << /S /#4aava#53cript /#4A#53 (1) >> /#4caunch >>\n"
                                .encodeToByteArray()
                        )
                    }
                }
            val hexPdfRep = scanFile(hexPdf, "stealth_exploit.pdf", threatFilter)
            assertEquals(RiskLevel.High, hexPdfRep.level)
            assertTrue(hexPdfRep.findings.any { it.contains("/JavaScript") })
            assertTrue(hexPdfRep.findings.any { it.contains("/Launch") })

            // 3. Disguised APK + C2 URL positioned past 300 KB inside classes.dex (SEC-03)
            val fakePdfApk = File(dir, "statement.pdf")
            ZipOutputStream(fakePdfApk.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write("manifest".encodeToByteArray())
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write("dex\n035\u0000".encodeToByteArray())
                zos.write(ByteArray(310_000) { 'A'.code.toByte() })
                zos.write("\u0000https://evil-c2.example/stage2\u0000".encodeToByteArray())
                zos.closeEntry()
            }
            val disguisedRep = scanFile(fakePdfApk, "statement.pdf", threatFilter)
            assertEquals(RiskLevel.High, disguisedRep.level)
            assertTrue(disguisedRep.findings.any { it.contains("Disguised payload") })
            assertTrue(disguisedRep.findings.any { it.contains("evil-c2.example") })

            // 4. Prepended-byte ("Janus"-style) polyglot archive (SEC-03)
            val zipBytes =
                ByteArrayOutputStream().also { baos ->
                    ZipOutputStream(baos).use { zos ->
                        zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                        zos.write("manifest".encodeToByteArray())
                        zos.closeEntry()
                        zos.putNextEntry(ZipEntry("classes.dex"))
                        zos.write("dex\n035\u0000".encodeToByteArray())
                        zos.closeEntry()
                    }
                }.toByteArray()
            val polyglot =
                File(dir, "polyglot.apk").apply {
                    outputStream().use { out ->
                        out.write("LEADING_JUNK_BYTES".encodeToByteArray())
                        out.write(zipBytes)
                    }
                }
            val polyRep = scanFile(polyglot, "polyglot.apk", threatFilter)
            assertEquals(RiskLevel.High, polyRep.level)
            assertTrue(polyRep.findings.any { it.contains("Polyglot") })

            // 5. Zip-Slip path traversal archive
            val zipSlip = File(dir, "archive.zip")
            ZipOutputStream(zipSlip.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("../../data/local/tmp/payload.sh"))
                zos.write("echo pwn".encodeToByteArray())
                zos.closeEntry()
            }
            val slipRep = scanFile(zipSlip, "archive.zip", threatFilter)
            assertEquals(RiskLevel.High, slipRep.level)
            assertTrue(slipRep.findings.any { it.contains("Zip-Slip") })

            // 6. Double extension & Unicode RLO spoofing
            val cleanTxt = File(dir, "note.txt").apply { writeText("hello world") }
            assertEquals(RiskLevel.High, scanFile(cleanTxt, "invoice.pdf.apk", threatFilter).level)
            assertEquals(RiskLevel.High, scanFile(cleanTxt, "report\u202Efdp.apk", threatFilter).level)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun backupDiffSummaryWarnsOnSecurityRegressions() {
        val current =
            mutablePreferencesOf(
                threats to true,
                phishingGuard to true,
                noWifi to setOf("com.example.tracker"),
            )
        val downgraded =
            backup(
                mutablePreferencesOf(
                    threats to false,
                    phishingGuard to false,
                    allowed to setOf("ads.example.com"),
                )
            )
        val summary = summarizeBackupChanges(downgraded, current)
        assertTrue(summary.any { it.contains("Turns OFF heuristic anti-phishing") })
        assertTrue(summary.any { it.contains("Turns OFF HaGeZi Threat Intelligence") })
        assertTrue(summary.any { it.contains("ads.example.com") })
    }

    @Test
    fun sandboxSanitizerAndNonDestructiveJunkClassifier() {
        assertEquals("report.pdf", sanitizeReleaseName("../../report\u202E.pdf"))
        assertEquals("hidden.txt", sanitizeReleaseName("...hidden.txt"))

        val now = 1_700_000_000_000L
        val twoHoursAgo = now - 2 * 3600_000L
        val twoDaysAgo = now - 48 * 3600_000L
        val fiveMinsAgo = now - 5 * 60_000L

        assertEquals(true, classifySafeJunk("Thumbs.db", 4096, twoHoursAgo, now)?.second)
        assertEquals(true, classifySafeJunk(".DS_Store", 1024, twoHoursAgo, now)?.second)
        assertEquals(true, classifySafeJunk("video.mp4.crdownload", 50000, twoHoursAgo, now)?.second)
        assertEquals(true, classifySafeJunk("orphan.tmp", 0, fiveMinsAgo, now)?.second)

        assertNull(classifySafeJunk("active-download.crdownload", 50000, fiveMinsAgo, now))
        assertEquals(false, classifySafeJunk("debug.log", 2048, twoDaysAgo, now)?.second)

        for (precious in
            listOf("passport.pdf", "family_photo.jpg", "AdShield-settings.json", "notes.txt", "archive.zip")) {
            assertNull("Must never flag $precious", classifySafeJunk(precious, 1024, twoDaysAgo, now))
        }

        assertEquals("0 B", formatBytes(0))
        assertEquals("1.5 KB", formatBytes(1536))
        assertEquals("2.0 MB", formatBytes(2L * 1024L * 1024L))
    }

    @Test
    fun apkSigningBlockDetectionRejectsUnsignedArchives() {
        val tmp = Files.createTempFile("unsigned-", ".apk").toFile()
        try {
            ZipOutputStream(tmp.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write("manifest".encodeToByteArray())
                zos.closeEntry()
            }
            assertFalse(hasApkSigningBlockV2OrV3(tmp))
        } finally {
            tmp.delete()
        }
    }

    @Test
    fun cloudSafPipePermittedWhileSelfUidAndDeviceNodesBlocked() {
        val myUid = 10234
        val driveUid = 10150
        // Regular local file from external provider -> allowed
        assertTrue(isPermittedExternalStat(driveUid, myUid, isReg = true, isFifo = false))
        // Google Drive / cloud SAF pipe stream -> allowed (UT-01)
        assertTrue(isPermittedExternalStat(driveUid, myUid, isReg = false, isFifo = true))
        // Confused-deputy internal AdShield file or pipe -> strictly blocked (SEC-01)
        assertFalse(isPermittedExternalStat(myUid, myUid, isReg = true, isFifo = false))
        assertFalse(isPermittedExternalStat(myUid, myUid, isReg = false, isFifo = true))
        // External directory / socket / char device -> blocked
        assertFalse(isPermittedExternalStat(driveUid, myUid, isReg = false, isFifo = false))

        assertTrue(
            describeTransferFailure(IllegalStateException("Response too large"))
                .contains("150 MB")
        )
        assertTrue(
            describeTransferFailure(IllegalArgumentException("HTTP 401"))
                .contains("HTTP 401")
        )
    }

    @Test
    fun authenticatedDownloadsScopeCookiesAndFlagUnexpectedLoginHtml() {
        assertTrue(shouldForwardFirstPartyCookies("portal.example.com", "PORTAL.example.com"))
        assertFalse(shouldForwardFirstPartyCookies("portal.example.com", "cdn.otherdomain.net"))
        assertFalse(shouldForwardFirstPartyCookies("", "portal.example.com"))

        assertEquals(
            "Statement_Q4.pdf",
            parseDispositionFileName("""attachment; filename="Statement_Q4.pdf""""),
        )
        assertEquals(
            "Report 2026.pdf",
            parseDispositionFileName("attachment; filename*=UTF-8''Report%202026.pdf"),
        )
        assertEquals(
            "evil.apk",
            parseDispositionFileName("""attachment; filename="../../evil.apk""""),
        )

        val loginHtml = "<!DOCTYPE html><html><body>Please sign in</body></html>".encodeToByteArray()
        assertTrue(
            isUnexpectedHtmlForBinaryTarget(
                fileName = "statement.pdf",
                requestedMime = "application/pdf",
                responseMime = "text/html; charset=utf-8",
                headBytes = loginHtml,
                headLen = loginHtml.size,
            )
        )
        val realPdf = "%PDF-1.7\n1 0 obj".encodeToByteArray()
        assertFalse(
            isUnexpectedHtmlForBinaryTarget(
                fileName = "statement.pdf",
                requestedMime = "application/pdf",
                responseMime = "application/pdf",
                headBytes = realPdf,
                headLen = realPdf.size,
            )
        )
        assertFalse(
            isUnexpectedHtmlForBinaryTarget(
                fileName = "page.html",
                requestedMime = "text/html",
                responseMime = "text/html",
                headBytes = loginHtml,
                headLen = loginHtml.size,
            )
        )
    }

    @Test
    fun phishingTextAnalysisHandlesLinklessProseSortsRisksFirstAndParsesSpaSignals() {
        // Linkless SMS must not report a false "Malformed host" warning (UT-03)
        assertTrue(
            analyzeTextForPhishing(
                "URGENT: Your card is temporarily locked. Call 1800-555-0199 immediately.",
                threatFilter,
            ).isEmpty()
        )

        // Multi-link chat message sorts High risk above Clean links (UT-11)
        val mixed =
            analyzeTextForPhishing(
                "Read https://www.wikipedia.org/ first, then verify at https://paypal-login-verify.top/signin",
                threatFilter,
            )
        assertEquals(2, mixed.size)
        assertEquals(RiskLevel.High, mixed.first().level)
        assertEquals("paypal-login-verify.top", mixed.first().host)
        assertEquals(RiskLevel.Clean, mixed.last().level)

        // Async SPA DOM MutationObserver title signal (UT-08)
        assertEquals(
            "password",
            parseDomPhishingTitleSignal("[AdShield: Caution - password prompt] Sign in"),
        )
        assertEquals(
            "payment",
            parseDomPhishingTitleSignal("[AdShield: Caution - payment prompt] Checkout"),
        )
        assertNull(parseDomPhishingTitleSignal("Welcome to My Portal"))
        assertNull(parseDomPhishingTitleSignal("[AdShield: Caution - arbitrary prompt]"))

        // Default Threat Intelligence feed ON in v2.2.0 (UT-07)
        assertTrue(mutablePreferencesOf().lists().contains("threat"))
        assertFalse(mutablePreferencesOf(threats to false).lists().contains("threat"))
    }

    @Test
    fun scannerDistinguishesOfficeDocsInMemoryDexAndPackageInstallerSideloads() {
        assertTrue(isTrustedStoreInstaller("com.android.vending"))
        assertTrue(isTrustedStoreInstaller("org.fdroid.fdroid"))
        assertFalse(isTrustedStoreInstaller("com.google.android.packageinstaller"))
        assertFalse(isTrustedStoreInstaller("com.android.packageinstaller"))
        assertFalse(isTrustedStoreInstaller(null))

        val dir = Files.createTempDirectory("adshield-ut09").toFile()
        try {
            val docx = File(dir, "Resume.docx")
            ZipOutputStream(docx.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("[Content_Types].xml"))
                zos.write("<Types/>".encodeToByteArray())
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("word/document.xml"))
                zos.write("<w:document>Hello</w:document>".encodeToByteArray())
                zos.closeEntry()
            }
            val docxRep = scanFile(docx, "Resume.docx", threatFilter)
            assertEquals("DOCUMENT (ZIP)", docxRep.detectedFormat)
            assertEquals(RiskLevel.Clean, docxRep.level)

            val normalApk = File(dir, "jetpack.apk")
            ZipOutputStream(normalApk.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write("manifest".encodeToByteArray())
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write("dex\n035\u0000Ldalvik/system/DexClassLoader;\u0000".encodeToByteArray())
                zos.closeEntry()
            }
            val normalApkRep = scanFile(normalApk, "jetpack.apk", threatFilter)
            assertEquals("APK", normalApkRep.detectedFormat)
            assertFalse(normalApkRep.findings.any { it.contains("InMemoryDexClassLoader") })

            val dropperApk = File(dir, "dropper.apk")
            ZipOutputStream(dropperApk.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write("manifest".encodeToByteArray())
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write("dex\n035\u0000Ldalvik/system/InMemoryDexClassLoader;\u0000".encodeToByteArray())
                zos.closeEntry()
            }
            val dropperRep = scanFile(dropperApk, "dropper.apk", threatFilter)
            assertTrue(dropperRep.findings.any { it.contains("InMemoryDexClassLoader") })
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun buildTestAxml(pkg: String, versionCode: Int, versionName: String): ByteArray {
        val poolStrings = listOf("manifest", "package", "versionCode", "versionName", pkg, versionName)
        val encodedStrings =
            poolStrings.map { s ->
                val utf16 = s.toByteArray(Charsets.UTF_16LE)
                java.nio.ByteBuffer.allocate(2 + utf16.size + 2)
                    .order(java.nio.ByteOrder.LITTLE_ENDIAN)
                    .putShort(s.length.toShort())
                    .put(utf16)
                    .putShort(0)
                    .array()
            }
        val offsets = IntArray(encodedStrings.size)
        var dataLen = 0
        for (i in encodedStrings.indices) {
            offsets[i] = dataLen
            dataLen += encodedStrings[i].size
        }
        val paddedDataLen = (dataLen + 3) and -4
        val poolChunkSize = 28 + offsets.size * 4 + paddedDataLen
        // Resource map covers indices 0..3; index 2 -> 0x0101021b (versionCode), index 3 -> 0x0101021c (versionName)
        val resMapChunkSize = 8 + 4 * 4
        // Start element <manifest> with 3 attributes (20 bytes each): header(16) + extHeader(20) + 3*20 = 96
        val startElemChunkSize = 16 + 20 + 3 * 20
        val totalSize = 8 + poolChunkSize + resMapChunkSize + startElemChunkSize

        val buf =
            java.nio.ByteBuffer.allocate(totalSize).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        // RES_XML_TYPE
        buf.putShort(0x0003)
        buf.putShort(8)
        buf.putInt(totalSize)

        // RES_STRING_POOL_TYPE
        buf.putShort(0x0001)
        buf.putShort(28)
        buf.putInt(poolChunkSize)
        buf.putInt(poolStrings.size)
        buf.putInt(0)
        buf.putInt(0) // UTF-16LE
        buf.putInt(28 + offsets.size * 4)
        buf.putInt(0)
        for (off in offsets) buf.putInt(off)
        for (bytes in encodedStrings) buf.put(bytes)
        repeat(paddedDataLen - dataLen) { buf.put(0) }

        // RES_XML_RESOURCE_MAP_TYPE
        buf.putShort(0x0180)
        buf.putShort(8)
        buf.putInt(resMapChunkSize)
        buf.putInt(0)
        buf.putInt(0)
        buf.putInt(0x0101021b)
        buf.putInt(0x0101021c)

        // RES_XML_START_ELEMENT_TYPE (<manifest>)
        buf.putShort(0x0102)
        buf.putShort(16)
        buf.putInt(startElemChunkSize)
        buf.putInt(1) // lineNumber
        buf.putInt(-1) // comment
        buf.putInt(-1) // ns
        buf.putInt(0) // name = "manifest"
        buf.putShort(20) // attrStart
        buf.putShort(20) // attrSize
        buf.putShort(3) // attrCount
        buf.putShort(0)
        buf.putShort(0)
        buf.putShort(0)

        // Attr 0: package="com.example.updater" (str idx 4)
        buf.putInt(-1)
        buf.putInt(1) // "package"
        buf.putInt(4) // rawValue = pkg
        buf.putShort(8)
        buf.put(0)
        buf.put(0x03) // TYPE_STRING
        buf.putInt(4)

        // Attr 1: android:versionCode = versionCode
        buf.putInt(-1)
        buf.putInt(2) // "versionCode" (resId 0x0101021b)
        buf.putInt(-1)
        buf.putShort(8)
        buf.put(0)
        buf.put(0x10) // TYPE_INT_DEC
        buf.putInt(versionCode)

        // Attr 2: android:versionName = versionName (str idx 5)
        buf.putInt(-1)
        buf.putInt(3) // "versionName" (resId 0x0101021c)
        buf.putInt(5)
        buf.putShort(8)
        buf.put(0)
        buf.put(0x03) // TYPE_STRING
        buf.putInt(5)

        return buf.array()
    }

    @Test
    fun systemUpdateAndUninstallRemainsClassification() {
        // 1. Streaming binary AXML APK manifest extraction
        val apkBytes =
            ByteArrayOutputStream().also { baos ->
                ZipOutputStream(baos).use { zos ->
                    zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                    zos.write(buildTestAxml("com.example.updater", 42, "3.1.0"))
                    zos.closeEntry()
                }
            }.toByteArray()
        val parsed = extractApkManifestFromStream(apkBytes.inputStream())
        assertNotNull(parsed)
        assertEquals("com.example.updater", parsed!!.packageName)
        assertEquals(42L, parsed.versionCode)
        assertEquals("3.1.0", parsed.versionName)

        // 2. Superseded update APK vs newer pending APK vs uninstalled app APK
        val installed = mapOf("com.example.updater" to 42L)
        val sameVer = classifyApkRemain(parsed, installed, ageMinutes = 120L)
        assertNotNull(sameVer)
        assertEquals(RemainsKind.Update, sameVer!!.third)
        assertTrue(sameVer.second) // Auto-selected safe update remain

        val olderVer =
            classifyApkRemain(parsed.copy(versionCode = 39L, versionName = "3.0.0"), installed, 120L)
        assertNotNull(olderVer)
        assertEquals(RemainsKind.Update, olderVer!!.third)
        assertTrue(olderVer.second)

        // Pending NEWER update (v43 > installed v42) must NEVER be flagged for deletion!
        assertNull(
            classifyApkRemain(parsed.copy(versionCode = 43L, versionName = "3.2.0"), installed, 120L)
        )

        // Uninstalled app's leftover APK (>24h old) -> flagged for Review (unchecked by default)
        val uninstalledApk = classifyApkRemain(parsed, emptyMap(), ageMinutes = 2000L)
        assertNotNull(uninstalledApk)
        assertEquals(RemainsKind.Uninstall, uninstalledApk!!.third)
        assertFalse(uninstalledApk.second)

        // 3. System / OTA update remains vs normal ZIPs
        val now = 1_700_000_000_000L
        val twoHoursAgo = now - 2 * 3600_000L
        val tenDaysAgo = now - 10L * 24 * 3600_000L

        val partialOta = classifyRemainOrSafeJunk("pixel_ota_update.zip.part", 40_000_000L, twoHoursAgo, now)
        assertEquals(RemainsKind.Update, partialOta?.third)
        assertEquals(true, partialOta?.second)

        val otaStaging = classifyRemainOrSafeJunk("payload_properties.txt", 256L, twoHoursAgo, now)
        assertEquals(RemainsKind.Update, otaStaging?.third)
        assertEquals(true, otaStaging?.second)

        val oldFullOta = classifyRemainOrSafeJunk("lineage-incremental_ota-2026.zip", 850_000_000L, tenDaysAgo, now)
        assertEquals(RemainsKind.Update, oldFullOta?.third)
        assertEquals(false, oldFullOta?.second) // Unchecked by default for user review

        assertNull(classifyRemainOrSafeJunk("vacation_photos_2026.zip", 850_000_000L, tenDaysAgo, now))

        // 4. Uninstalled app package folders vs installed app folders & non-cache user content
        val installedLower = setOf("com.whatsapp", "org.telegram.messenger")
        assertNull(
            classifyUninstalledPackageFolder(
                folderName = "com.whatsapp",
                installedLowerPackages = installedLower,
                ageMinutes = 5000L,
                fileCount = 0,
                allFilesDisposableCache = true,
            )
        )

        val uninstalledCacheDir =
            classifyUninstalledPackageFolder(
                folderName = "com.oldgame.studio",
                installedLowerPackages = installedLower,
                ageMinutes = 3000L,
                fileCount = 4,
                allFilesDisposableCache = true,
            )
        assertEquals(RemainsKind.Uninstall, uninstalledCacheDir?.third)
        assertEquals(true, uninstalledCacheDir?.second)

        // Uninstalled folder containing non-cache files must stay UNCHECKED by default!
        val uninstalledWithUserFiles =
            classifyUninstalledPackageFolder(
                folderName = "com.oldeditor.exports",
                installedLowerPackages = installedLower,
                ageMinutes = 3000L,
                fileCount = 3,
                allFilesDisposableCache = false,
            )
        assertEquals(RemainsKind.Uninstall, uninstalledWithUserFiles?.third)
        assertEquals(false, uninstalledWithUserFiles?.second)
    }
}
