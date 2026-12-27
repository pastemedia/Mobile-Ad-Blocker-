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
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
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
import androidx.datastore.preferences.core.emptyPreferences
import java.io.ByteArrayInputStream
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*

class BrowseActivity : ComponentActivity() {
    private var browser by mutableStateOf<WebView?>(null)
    private var address by mutableStateOf("")
    private var origin by mutableStateOf("")
    private var notice by mutableStateOf("")
    private var busy by mutableStateOf(false)
    private var requestUrl by mutableStateOf<String?>(null)
    private var enabledTab by mutableStateOf(true)
    private var restoredWebState: Bundle? = null
    private val hits = MutableStateFlow(0)
    private val filters = MutableStateFlow<Filter?>(null)
    @Volatile private var filtering = true

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) {
            requestUrl = savedInstanceState.getString("requestUrl")
            address = savedInstanceState.getString("address").orEmpty()
            origin = savedInstanceState.getString("origin").orEmpty()
            enabledTab = savedInstanceState.getBoolean("enabledTab", true)
            filtering = enabledTab
            restoredWebState = savedInstanceState.getBundle("webState")
        }
        enableEdgeToEdge()
        setContent {
            val conf by prefs.data.collectAsState(initial = emptyPreferences())
            val ready by filters.collectAsState()
            val count by hits.collectAsState()
            val focus = LocalFocusManager.current
            var failure by rememberSaveable { mutableStateOf<String?>(null) }
            var attempt by rememberSaveable { mutableIntStateOf(0) }
            val stage = browseStage(requestUrl, ready != null, browser != null, failure != null)

            // The initial screen never depends on the WebView provider or disk I/O.
            LaunchedEffect(requestUrl != null, attempt) {
                if (requestUrl == null) return@LaunchedEffect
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
            fun destroyBrowser() {
                browser?.let { v ->
                    v.stopLoading()
                    v.destroy()
                }
                browser = null
            }
            fun home() {
                requestUrl = null
                restoredWebState = null
                destroyBrowser()
                filters.value = null
                notice = ""
                failure = null
                busy = false
                address = ""
                origin = ""
                enabledTab = true
                filtering = true
                hits.value = 0
            }
            fun go(text: String) {
                val url = destination(text)
                if (url == null) {
                    notice = "Enter a valid website address or search terms."
                    return
                }
                focus.clearFocus()
                notice = ""
                address = url
                browser?.loadUrl(url) ?: run { requestUrl = url }
            }
            BackHandler {
                val v = browser
                when {
                    v != null && v.canGoBack() -> v.goBack()
                    requestUrl != null -> home()
                    else -> finish()
                }
            }
            AdShieldTheme {
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.safeDrawingPadding().imePadding()) {
                        Row(
                            Modifier.fillMaxWidth().padding(horizontal = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            TextButton({ if (requestUrl == null) finish() else home() }) {
                                Text(if (requestUrl == null) "Close" else "Home")
                            }
                            if (stage == BrowseStage.Page) {
                                OutlinedTextField(
                                    address,
                                    { address = it },
                                    Modifier.weight(1f),
                                    placeholder = { Text("Website or search") },
                                    singleLine = true,
                                    trailingIcon =
                                        if (address.isNotEmpty()) {
                                            {
                                                IconButton({ address = "" }) {
                                                    Icon(Icons.Default.Clear, "Clear address")
                                                }
                                            }
                                        } else null,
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
                                    trailingIcon =
                                        if (address.isNotEmpty()) {
                                            {
                                                IconButton({
                                                    address = ""
                                                    notice = ""
                                                }) {
                                                    Icon(Icons.Default.Clear, "Clear address")
                                                }
                                            }
                                        } else null,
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
                                        destroyBrowser()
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
                            val siteHost = domain(origin)
                            val allowedSet = conf[allowed].orEmpty()
                            val exactAllowed = siteHost != null && siteHost in allowedSet
                            val parentAllowed =
                                siteHost != null &&
                                    !exactAllowed &&
                                    Filter(emptySet(), allowedSet).allowedHost(siteHost)
                            val siteAllowed = exactAllowed || parentAllowed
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
                                IconButton({ browser?.reload() }) {
                                    Icon(Icons.Default.Refresh, "Reload")
                                }
                                if (siteHost != null) {
                                    TextButton(
                                        {
                                            if (exactAllowed)
                                                save { it[allowed] = it[allowed].orEmpty() - siteHost }
                                            else rule(siteHost, true)
                                            browser?.reload()
                                        },
                                        enabled = !parentAllowed,
                                    ) {
                                        Text(if (siteAllowed) "Site allowed" else "Allow site")
                                    }
                                }
                                FilterChip(
                                    enabledTab && !siteAllowed,
                                    {
                                        enabledTab = !enabledTab
                                        filtering = enabledTab
                                        browser?.reload()
                                    },
                                    {
                                        Text(
                                            when {
                                                !enabledTab -> "Tab paused"
                                                siteAllowed -> "Ads allowed"
                                                else -> "$count blocked"
                                            }
                                        )
                                    },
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
                            val first = checkNotNull(requestUrl)
                            AndroidView(
                                factory = {
                                    current.apply {
                                        val saved = restoredWebState
                                        restoredWebState = null
                                        if (saved != null) restoreState(saved) else loadUrl(first)
                                    }
                                },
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
                setSupportMultipleWindows(false)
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
                        hits.value = 0
                        requestUrl = url
                        address = url
                        origin = android.net.Uri.parse(url).host.orEmpty()
                    }

                    override fun doUpdateVisitedHistory(
                        v: WebView,
                        url: String,
                        isReload: Boolean,
                    ) {
                        requestUrl = url
                        address = url
                        origin = android.net.Uri.parse(url).host.orEmpty()
                    }

                    override fun onPageFinished(v: WebView, url: String) {
                        busy = false
                        if (
                            filtering &&
                                v.url == url &&
                                safeWebUrl(url) &&
                                filters.value?.allowedHost(
                                    android.net.Uri.parse(url).host.orEmpty()
                                ) != true
                        )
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
                        val f = filters.value ?: return null
                        val pageHost =
                            r.requestHeaders["Referer"]?.let {
                                runCatching { android.net.Uri.parse(it).host }.getOrNull()
                            } ?: origin
                        if (!r.isForMainFrame && pageHost.isNotEmpty() && f.allowedHost(pageHost))
                            return null
                        if (!f.webBlocked(host, uri.path.orEmpty(), r.isForMainFrame)) return null
                        hits.update { it + 1 }
                        val message =
                            if (r.isForMainFrame)
                                "Blocked by AdShield. Tap Allow site or the blocked counter, then reload."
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

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString("requestUrl", requestUrl)
        outState.putString("address", address)
        outState.putString("origin", origin)
        outState.putBoolean("enabledTab", enabledTab)
        browser?.let { v ->
            val webBundle = Bundle()
            v.saveState(webBundle)
            outState.putBundle("webState", webBundle)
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

    override fun onDestroy() {
        browser?.let { v ->
            v.stopLoading()
            v.destroy()
        }
        browser = null
        super.onDestroy()
    }
}
