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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import java.io.ByteArrayInputStream
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*

class BrowseActivity : ComponentActivity() {
    private var browser by mutableStateOf<WebView?>(null)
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
            var request by remember { mutableStateOf<String?>(null) }
            var failure by remember { mutableStateOf<String?>(null) }
            var attempt by remember { mutableIntStateOf(0) }
            val stage = browseStage(request, ready != null, browser != null, failure != null)

            // The initial screen never depends on the WebView provider or disk I/O.
            LaunchedEffect(request != null, attempt) {
                if (request == null) return@LaunchedEffect
                try {
                    withContext(Dispatchers.IO) {
                        prefs.data.collect { p ->
                            val lists = cachedLists((p[refreshed] ?: 0L) to p.lists())
                            filters.value = Filter(lists, p[allowed].orEmpty(), p.blockRules())
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    failure = "Couldn’t load the ad filters. Try again."
                }
            }
            LaunchedEffect(stage, attempt) {
                if (stage == BrowseStage.Opening) {
                    try {
                        browser = createBrowser()
                    } catch (e: RuntimeException) {
                        failure =
                            "Couldn’t start the browser. Enable or update Android System WebView or Chrome, then retry."
                    }
                }
            }
            fun home() {
                request = null
                browser = null
                filters.value = null
                notice = ""
                failure = null
                busy = false
                address = ""
                origin = ""
                enabledHere = true
                filtering = true
                hits.value = 0
            }
            fun go(text: String) {
                val url = destination(text)
                if (url == null) {
                    notice = "Enter an HTTPS address or search terms."
                    return
                }
                focus.clearFocus()
                notice = ""
                address = url
                browser?.loadUrl(url) ?: run { request = url }
            }
            BackHandler {
                val v = browser
                when {
                    v != null && v.canGoBack() -> v.goBack()
                    request != null -> home()
                    else -> finish()
                }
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
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            TextButton({ if (request == null) finish() else home() }) {
                                Text(if (request == null) "Close" else "Home")
                            }
                            if (stage == BrowseStage.Page) {
                                OutlinedTextField(
                                    address,
                                    { address = it },
                                    Modifier.weight(1f),
                                    singleLine = true,
                                    keyboardOptions =
                                        KeyboardOptions(
                                            keyboardType = KeyboardType.Uri,
                                            imeAction = ImeAction.Go,
                                        ),
                                    keyboardActions = KeyboardActions(onGo = { go(address) }),
                                )
                                TextButton({ go(address) }) { Text("Go") }
                            } else Text("AdShield Browse", fontWeight = FontWeight.SemiBold)
                        }
                        if (stage == BrowseStage.Start) {
                            Column(
                                Modifier.fillMaxWidth()
                                    .verticalScroll(rememberScrollState())
                                    .padding(horizontal = 24.dp, vertical = 28.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(16.dp),
                            ) {
                                Icon(
                                    painterResource(R.drawable.shield),
                                    null,
                                    Modifier.size(64.dp),
                                    tint = MaterialTheme.colorScheme.primary,
                                )
                                Text(
                                    "Browse with AdShield",
                                    fontSize = 23.sp,
                                    fontWeight = FontWeight.Bold,
                                )
                                OutlinedTextField(
                                    address,
                                    {
                                        address = it
                                        notice = ""
                                    },
                                    Modifier.fillMaxWidth(),
                                    label = { Text("Search or enter a website") },
                                    singleLine = true,
                                    keyboardOptions =
                                        KeyboardOptions(
                                            keyboardType = KeyboardType.Uri,
                                            imeAction = ImeAction.Go,
                                        ),
                                    keyboardActions = KeyboardActions(onGo = { go(address) }),
                                )
                                if (notice.isNotEmpty())
                                    Text(notice, color = MaterialTheme.colorScheme.error)
                                Button(
                                    { go(address) },
                                    Modifier.fillMaxWidth(),
                                    enabled = address.isNotBlank(),
                                ) {
                                    Text("Search or open")
                                }
                                Hint("Searches use DuckDuckGo. Websites open over HTTPS.")
                                HorizontalDivider()
                                Text(
                                    "Quick links",
                                    Modifier.fillMaxWidth(),
                                    fontWeight = FontWeight.SemiBold,
                                )
                                for ((label, url) in
                                    listOf(
                                        "DuckDuckGo" to "https://duckduckgo.com/",
                                        "Wikipedia" to "https://www.wikipedia.org/",
                                    )) {
                                    OutlinedButton({ go(url) }, Modifier.fillMaxWidth()) {
                                        Text(label)
                                    }
                                }
                                Hint(
                                    "Ad blocking starts with your first page. This tab works independently of the VPN. Sites can store cookies and local data."
                                )
                            }
                        } else if (stage != BrowseStage.Page) {
                            Column(
                                Modifier.fillMaxWidth().padding(24.dp),
                                verticalArrangement = Arrangement.spacedBy(14.dp),
                            ) {
                                if (stage == BrowseStage.Error) {
                                    Text(failure.orEmpty())
                                    Button({
                                        browser = null
                                        filters.value = null
                                        failure = null
                                        attempt++
                                    }) {
                                        Text("Retry")
                                    }
                                } else {
                                    LinearProgressIndicator(Modifier.fillMaxWidth())
                                    Text(
                                        if (stage == BrowseStage.Preparing) "Preparing ad filters…"
                                        else "Opening website…"
                                    )
                                }
                            }
                        } else {
                            Row(
                                Modifier.fillMaxWidth().padding(horizontal = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    origin.ifEmpty { "Opening…" },
                                    Modifier.weight(1f),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                TextButton({ browser?.reload() }) { Text("Reload") }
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
                            if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                            if (notice.isNotEmpty())
                                Text(
                                    notice,
                                    Modifier.padding(12.dp),
                                    color = MaterialTheme.colorScheme.error,
                                )
                            val current = checkNotNull(browser)
                            val first = checkNotNull(request)
                            AndroidView(
                                factory = { current.apply { loadUrl(first) } },
                                modifier = Modifier.fillMaxWidth().weight(1f),
                                onRelease = { v ->
                                    v.stopLoading()
                                    v.destroy()
                                },
                            )
                        }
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
