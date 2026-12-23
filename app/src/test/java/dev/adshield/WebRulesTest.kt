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
            )) assertTrue(f.webBlocked("news.example", path, false))
        assertFalse(f.webBlocked("news.example", "/ads/article", true))
        assertFalse(f.webBlocked("news.example", "/uploads/image.png", false))
        assertFalse(f.webBlocked("allow.adnetwork.example", "/ads/a", false))
    }

    @Test
    fun navigation() {
        assertEquals("https://example.org/news", destination("example.org/news"))
        assertEquals("https://duckduckgo.com/?q=weather+today", destination("weather today"))
        for (text in
            listOf(
                "file:///sdcard",
                "https://trusted.com@other.com",
                "http://test.com",
                "javascript:alert(1)",
                "intent://example.org",
                "data:text/html,hello",
                "https://",
                "",
            )) assertNull(destination(text))
    }
}
