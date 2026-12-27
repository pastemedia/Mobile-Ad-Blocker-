package dev.adshield

import org.junit.Assert.*
import org.junit.Test

class WebRulesTest {
    private val f = Filter(setOf("adnetwork.example"), setOf("allow.adnetwork.example"), webHosts)

    @Test
    fun networkAds() {
        assertTrue(f.webBlocked("adserver.adnetwork.example", "/anything", false))
        assertTrue(f.webBlocked("securepubads.g.doubleclick.net", "/serve", false))
        assertTrue(f.blocked("c.amazon-adsystem.com"))
        assertFalse(f.blocked("amazon.com"))
        assertFalse(f.blocked("notamazon-adsystem.com"))
    }

    @Test
    fun firstPartyResources() {
        for (path in
            listOf(
                "/ads/banner.png",
                "/lib/prebid.min.js",
                "/assets/adsbygoogle.js",
                "/AdServer/click",
                "/js/gpt_pubads.min.js",
            )) assertTrue(f.webBlocked("news.example", path, false))
        assertFalse(f.webBlocked("news.example", "/ads/article", true))
        assertFalse(f.webBlocked("news.example", "/uploads/image.png", false))
        assertFalse(f.webBlocked("news.example", "/ad/locale-home", false))
        assertFalse(f.webBlocked("news.example", "/assets/gpt.js", false))
        assertFalse(f.webBlocked("allow.adnetwork.example", "/ads/a", false))
    }

    @Test
    fun startDoesNotNeedAWebView() {
        assertEquals(BrowseStage.Start, browseStage(null, false, false, false))
        assertEquals(BrowseStage.Start, browseStage(null, true, true, false))
        val url = destination("wikipedia.org")!!
        assertEquals(BrowseStage.Preparing, browseStage(url, false, false, false))
        assertEquals(BrowseStage.Opening, browseStage(url, true, false, false))
        assertEquals(BrowseStage.Page, browseStage(url, true, true, false))
        assertEquals(BrowseStage.Error, browseStage(url, false, false, true))
        assertEquals(BrowseStage.Error, browseStage(url, true, false, true))
    }

    @Test
    fun navigation() {
        assertEquals("https://example.org/news", destination("example.org/news"))
        assertEquals("https://test.com/page", destination("http://test.com/page"))
        assertEquals("https://example.com:8443/app", destination("example.com:8443/app"))
        assertEquals("https://duckduckgo.com/?q=weather+today", destination("weather today"))
        assertEquals(
            "https://duckduckgo.com/?q=site%3Areddit.com+ad+blocker",
            destination("site:reddit.com ad blocker"),
        )
        assertEquals(
            "https://duckduckgo.com/?q=site%3Areddit.com",
            destination("site:reddit.com"),
        )
        assertEquals(
            "https://duckduckgo.com/?q=define%3Aentropy",
            destination("define:entropy"),
        )
        for (text in
            listOf(
                "file:///sdcard",
                "https://trusted.com@other.com",
                "http://trusted.com@other.com",
                "javascript:alert(1)",
                "javascript: alert(1)",
                "intent://example.org",
                "ftp://example.org/file",
                "mailto:test@example.org",
                "data:text/html,hello",
                "example.com:99999",
                "https://",
                "http://",
                "",
            )) assertNull("Expected null for $text", destination(text))
    }
}
