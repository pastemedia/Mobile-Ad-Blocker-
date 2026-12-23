package dev.adshield

import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.os.Bundle
import android.view.ViewGroup
import android.webkit.*
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import java.io.ByteArrayInputStream
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*

class BrowseActivity : ComponentActivity() {
    private var browser: WebView? = null
    private var address by mutableStateOf("")
    private var origin by mutableStateOf("")
    private var notice by mutableStateOf("")
    private var busy by mutableStateOf(false)
    private val hits = MutableStateFlow(0)
    private val filters = MutableStateFlow<Filter?>(null)
    @Volatile private var filtering = true

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val ready by filters.collectAsState()
            val count by hits.collectAsState()
            val focus = LocalFocusManager.current
            var enabledHere by remember { mutableStateOf(true) }
            LaunchedEffect(Unit) {
                withContext(Dispatchers.IO) {
                    prefs.data.collect { p ->
                        val lists = cachedLists((p[refreshed] ?: 0L) to p.lists())
                        filters.value = Filter(lists, p[allowed].orEmpty(), p.blockRules())
                    }
                }
            }
            fun go() {
                val url = destination(address)
                if (url == null) {
                    notice = "Enter an HTTPS address or search terms."
                    return
                }
                focus.clearFocus()
                browser?.loadUrl(url)
            }
            BackHandler {
                val v = browser
                if (v != null && v.canGoBack()) v.goBack() else finish()
            }
            MaterialTheme(
                colorScheme =
                    if (isSystemInDarkTheme()) darkColorScheme(primary = mint)
                    else lightColorScheme(primary = green)
            ) {
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.safeDrawingPadding().imePadding()) {
                        Row(
                            Modifier.fillMaxWidth().padding(horizontal = 8.dp),
                            verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
                        ) {
                            TextButton({ finish() }) { Text("Close") }
                            OutlinedTextField(
                                address,
                                { address = it },
                                Modifier.weight(1f),
                                singleLine = true,
                                placeholder = { Text("Search or URL", maxLines = 1) },
                                keyboardOptions =
                                    KeyboardOptions(
                                        keyboardType = KeyboardType.Uri,
                                        imeAction = ImeAction.Go,
                                    ),
                                keyboardActions = KeyboardActions(onGo = { go() }),
                                enabled = ready != null,
                            )
                            TextButton({ go() }, enabled = ready != null) { Text("Go") }
                        }
                        Row(
                            Modifier.fillMaxWidth().padding(horizontal = 12.dp),
                            verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
                        ) {
                            Text(
                                if (origin == "") "Browse" else origin,
                                Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            TextButton({ browser?.reload() }, enabled = origin.isNotEmpty()) {
                                Text("Reload")
                            }
                            FilterChip(
                                enabledHere,
                                {
                                    enabledHere = !enabledHere
                                    filtering = enabledHere
                                    browser?.reload()
                                },
                                { Text(if (enabledHere) "$count blocked" else "Ads allowed") },
                            )
                        }
                        if (busy || ready == null) LinearProgressIndicator(Modifier.fillMaxWidth())
                        if (notice.isNotEmpty())
                            Text(
                                notice,
                                Modifier.padding(12.dp),
                                color = MaterialTheme.colorScheme.error,
                            )
                        if (origin.isEmpty())
                            Column(
                                Modifier.padding(20.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Title("Browse with AdShield")
                                Hint(
                                    "Enter an HTTPS address or search with DuckDuckGo. The counter shows blocked requests during this session. Tap it to change filtering for this tab."
                                )
                                Hint(
                                    "This tab uses its own filter and Android WebView’s network settings. The VPN pause, DNS resolver and schedule do not control this tab. Sites can save cookies and local data."
                                )
                            }
                        if (ready != null)
                            AndroidView(
                                factory = { createBrowser().also { browser = it } },
                                modifier = Modifier.fillMaxWidth().weight(1f),
                                onRelease = { v ->
                                    v.stopLoading()
                                    v.destroy()
                                    browser = null
                                },
                            )
                    }
                }
            }
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun createBrowser() =
        WebView(this).apply {
            layoutParams =
                ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                )
            settings.apply {
                allowFileAccess = false
                allowContentAccess = false
                mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                javaScriptEnabled = true
                domStorageEnabled = true
                javaScriptCanOpenWindowsAutomatically = false
                setSupportMultipleWindows(true)
                setSupportZoom(true)
                builtInZoomControls = true
                displayZoomControls = false
            }
            CookieManager.getInstance().setAcceptThirdPartyCookies(this, false)
            webChromeClient = WebChromeClient()
            webViewClient =
                object : WebViewClient() {
                    override fun shouldOverrideUrlLoading(
                        view: WebView,
                        request: WebResourceRequest,
                    ): Boolean {
                        if (!request.isForMainFrame) return request.url.scheme != "https"
                        val bad = !safeWebUrl(request.url.toString())
                        if (bad) notice = "Only HTTPS links can open in Browse."
                        return bad
                    }

                    override fun onPageStarted(v: WebView, url: String, icon: Bitmap?) {
                        busy = true
                        notice = ""
                        address = url
                        origin = android.net.Uri.parse(url).host.orEmpty()
                    }

                    override fun doUpdateVisitedHistory(
                        v: WebView,
                        url: String,
                        isReload: Boolean,
                    ) {
                        address = url
                        origin = android.net.Uri.parse(url).host.orEmpty()
                    }

                    override fun onPageFinished(v: WebView, url: String) {
                        busy = false
                        if (filtering && v.url == url && safeWebUrl(url))
                            v.evaluateJavascript(hideAds, null)
                    }

                    override fun onReceivedError(
                        v: WebView,
                        r: WebResourceRequest,
                        error: WebResourceError,
                    ) {
                        if (r.isForMainFrame) {
                            busy = false
                            notice = "Could not load this page. Check the connection or address."
                        }
                    }

                    override fun shouldInterceptRequest(
                        view: WebView,
                        r: WebResourceRequest,
                    ): WebResourceResponse? {
                        if (!filtering) return null
                        val uri = r.url
                        val host = uri.host ?: return null
                        if (
                            filters.value?.webBlocked(host, uri.path.orEmpty(), r.isForMainFrame) !=
                                true
                        )
                            return null
                        hits.update { it + 1 }
                        val message =
                            if (r.isForMainFrame)
                                "Blocked by AdShield. Tap the blocked counter to allow this tab, then reload."
                            else ""
                        return WebResourceResponse(
                            "text/plain",
                            "UTF-8",
                            403,
                            "Blocked",
                            mapOf("Cache-Control" to "no-store"),
                            ByteArrayInputStream(message.encodeToByteArray()),
                        )
                    }
                }
        }

    override fun onPause() {
        browser?.onPause()
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        browser?.onResume()
    }
}
