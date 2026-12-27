package dev.adshield

import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.*
import org.junit.Test

class SecurityTest {
    private val threatFilter = Filter(setOf("evil-c2.example", "phish-bank.example"))

    @Test
    fun phishingDetectsSpoofingAndLeavesOfficialSitesClean() {
        // Legitimate sites must stay Clean
        for (cleanUrl in
            listOf(
                "https://accounts.google.com/ServiceLogin",
                "https://www.paypal.com/signin",
                "https://onlinesbi.sbi/",
                "https://www.hdfcbank.com/personal",
                "https://en.wikipedia.org/wiki/Transport_Layer_Security",
                "https://github.com/pastemedia/Mobile-Ad-Blocker-",
            )) {
            val res = assessPhishing(cleanUrl, threatFilter)
            assertEquals("Expected Clean for $cleanUrl: ${res.reasons}", RiskLevel.Clean, res.level)
        }

        // Known Threat Intelligence domain
        assertEquals(
            RiskLevel.High,
            assessPhishing("https://login.phish-bank.example/auth", threatFilter).level,
        )

        // Brand impersonation & subdomain deception
        for (phishUrl in
            listOf(
                "https://paypal-login-verify.top/signin",
                "https://sbi-kyc-update.xyz/verify",
                "https://accounts.google.com.security-alert.org/login",
                "https://accounts.google.com@attacker.example/signin",
                "https://198.51.100.42/login",
                "https://statement-download.zip/login",
                "https://xn--pple-43d.com/signin",
                "javascript:alert(document.cookie)",
            )) {
            val res = assessPhishing(phishUrl, threatFilter)
            assertEquals("Expected High for $phishUrl", RiskLevel.High, res.level)
            assertTrue(res.blockedByDefault)
        }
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
    fun malwareScannerCatchesEicarDisguisedApksZipSlipAndMaliciousPdfs() {
        val dir = Files.createTempDirectory("adshield-scan-test").toFile()
        try {
            // 1. EICAR test file
            val eicar = File(dir, "eicar.com").apply { writeBytes(buildEicarBytes()) }
            val eicarRep = scanFile(eicar, "eicar.com", threatFilter)
            assertEquals(EICAR_SHA256, eicarRep.sha256)
            assertEquals(RiskLevel.High, eicarRep.level)

            // 2. Clean PDF vs PDF with /JavaScript & /Launch
            val cleanPdf =
                File(dir, "receipt.pdf").apply {
                    writeText("%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
                }
            assertEquals(RiskLevel.Clean, scanFile(cleanPdf, "receipt.pdf", threatFilter).level)

            val exploitPdf =
                File(dir, "invoice.pdf").apply {
                    writeText(
                        "%PDF-1.7\n1 0 obj\n<< /OpenAction << /S /JavaScript /JS (app.alert(1)) >> /Launch /Win >>\nendobj\n"
                    )
                }
            assertEquals(RiskLevel.High, scanFile(exploitPdf, "invoice.pdf", threatFilter).level)

            // 3. Disguised APK named "statement.pdf" + embedded C2 URL in classes.dex
            val fakePdfApk = File(dir, "statement.pdf")
            ZipOutputStream(fakePdfApk.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write("manifest".encodeToByteArray())
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write("dex\n035\u0000https://evil-c2.example/beacon".encodeToByteArray())
                zos.closeEntry()
            }
            val disguisedRep = scanFile(fakePdfApk, "statement.pdf", threatFilter)
            assertEquals(RiskLevel.High, disguisedRep.level)
            assertTrue(disguisedRep.findings.any { it.contains("Disguised payload") })
            assertTrue(disguisedRep.findings.any { it.contains("evil-c2.example") })

            // 4. Zip-Slip path traversal archive
            val zipSlip = File(dir, "archive.zip")
            ZipOutputStream(zipSlip.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("../../data/local/tmp/payload.sh"))
                zos.write("echo pwn".encodeToByteArray())
                zos.closeEntry()
            }
            val slipRep = scanFile(zipSlip, "archive.zip", threatFilter)
            assertEquals(RiskLevel.High, slipRep.level)
            assertTrue(slipRep.findings.any { it.contains("Zip-Slip") })

            // 5. Double extension & Unicode RLO spoofing
            val cleanTxt = File(dir, "note.txt").apply { writeText("hello world") }
            assertEquals(
                RiskLevel.High,
                scanFile(cleanTxt, "invoice.pdf.apk", threatFilter).level,
            )
            assertEquals(
                RiskLevel.High,
                scanFile(cleanTxt, "report\u202Efdp.apk", threatFilter).level,
            )
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun sandboxSanitizerAndNonDestructiveJunkClassifier() {
        assertEquals("report.pdf", sanitizeReleaseName("../../report\u202E.pdf"))
        assertEquals("hidden.txt", sanitizeReleaseName("...hidden.txt"))

        val now = 1_700_000_000_000L
        val twoHoursAgo = now - 2 * 3600_000L
        val twoDaysAgo = now - 48 * 3600_000L
        val fiveMinsAgo = now - 5 * 60_000L

        // Safe non-destructive junk is detected
        assertEquals(true, classifySafeJunk("Thumbs.db", 4096, twoHoursAgo, now)?.second)
        assertEquals(true, classifySafeJunk(".DS_Store", 1024, twoHoursAgo, now)?.second)
        assertEquals(true, classifySafeJunk("video.mp4.crdownload", 50000, twoHoursAgo, now)?.second)
        assertEquals(true, classifySafeJunk("orphan.tmp", 0, fiveMinsAgo, now)?.second)

        // Active recent partial downloads (<1h) are NOT touched
        assertNull(classifySafeJunk("active-download.crdownload", 50000, fiveMinsAgo, now))

        // Old .log / .bak files are opt-in (defaultSelected == false)
        assertEquals(false, classifySafeJunk("debug.log", 2048, twoDaysAgo, now)?.second)

        // User documents, media, photos, backups are NEVER flagged as junk
        for (precious in
            listOf("passport.pdf", "family_photo.jpg", "AdShield-settings.json", "notes.txt", "archive.zip")) {
            assertNull("Must never flag $precious", classifySafeJunk(precious, 1024, twoDaysAgo, now))
        }

        assertEquals("0 B", formatBytes(0))
        assertEquals("1.5 KB", formatBytes(1536))
        assertEquals("2.0 MB", formatBytes(2L * 1024L * 1024L))
    }
}
