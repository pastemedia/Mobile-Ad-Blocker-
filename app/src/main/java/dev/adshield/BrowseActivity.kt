package dev.adshield

import android.annotation.SuppressLint
import android.content.Intent
import android.graphics.Bitmap
import android.os.Bundle
import android.view.ViewGroup
import android.webkit.*
import android.widget.Toast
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
    private var sandboxBanner by mutableStateOf<String?>(null)
    private var phishingBlock by mutableStateOf<PhishingAssessment?>(null)
    private var busy by mutableStateOf(false)
    private var requestUrl by mutableStateOf<String?>(null)
    private var enabledTab by mutableStateOf(true)
    private var restoredWebState: Bundle? = null
    private val bypassedPhishingHosts = HashSet<String>()
    private val hits = MutableStateFlow(0)
    private val filters = MutableStateFlow<Filter?>(null)
    private val threatFilters = MutableStateFlow<Filter?>(null)
    @Volatile private var filtering = true
    @Volatile private var phishingGuardOn = true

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

            LaunchedEffect(conf[phishingGuard]) {
                phishingGuardOn = conf[phishingGuard] != false
            }

            // The initial screen never depends on the WebView provider or disk I/O.
            // Load threatFilters BEFORE filters so BrowseStage.Opening never races ahead of phishing rules.
            LaunchedEffect(requestUrl != null, attempt) {
                if (requestUrl == null) return@LaunchedEffect
                try {
                    withContext(Dispatchers.IO) {
                        prefs.data
                            .map { p ->
                                listOf(
                                    p[refreshed] ?: 0L,
                                    p.lists(),
                                    p[allowed].orEmpty(),
                                    p[denied].orEmpty(),
                                    p.blockRules(),
                                )
                            }
                            .distinctUntilChanged()
                            .collect { snapshot ->
                                @Suppress("UNCHECKED_CAST")
                                val refreshedTs = snapshot[0] as Long
                                @Suppress("UNCHECKED_CAST")
                                val listNames = snapshot[1] as List<String>
                                @Suppress("UNCHECKED_CAST")
                                val allowSet = snapshot[2] as Set<String>
                                @Suppress("UNCHECKED_CAST")
                                val denySet = snapshot[3] as Set<String>
                                @Suppress("UNCHECKED_CAST")
                                val blockSet = snapshot[4] as Set<String>

                                val threatEntries = cachedFeed("threat")
                                val tf = Filter(threatEntries, allowSet, denySet)
                                threatFilters.value = tf
                                val target = requestUrl
                                if (phishingGuardOn && target != null) {
                                    val initialVerdict = assessPhishing(target, tf)
                                    if (
                                        initialVerdict.blockedByDefault &&
                                            initialVerdict.host !in bypassedPhishingHosts
                                    ) {
                                        withContext(Dispatchers.Main) {
                                            phishingBlock = initialVerdict
                                        }
                                    }
                                }
                                val feeds = cachedLists(refreshedTs to listNames)
                                filters.value = Filter(feeds, allowSet, blockSet)
                            }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    failure = "Couldn’t load the ad and phishing filters. Try again."
                }
            }
            LaunchedEffect(stage, phishingBlock, attempt) {
                if (stage == BrowseStage.Opening && phishingBlock == null) {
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
                phishingBlock = null
                sandboxBanner = null
                bypassedPhishingHosts.clear()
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
            fun checkPhishingBeforeLoad(url: String): Boolean {
                if (!phishingGuardOn) return false
                val verdict = assessPhishing(url, threatFilters.value)
                if (verdict.blockedByDefault && verdict.host !in bypassedPhishingHosts) {
                    phishingBlock = verdict
                    return true
                }
                return false
            }
            fun go(text: String) {
                val url = destination(text)
                if (url == null) {
                    notice = "Enter a valid website address or search terms."
                    return
                }
                focus.clearFocus()
                notice = ""
                phishingBlock = null
                address = url
                if (checkPhishingBeforeLoad(url)) return
                browser?.loadUrl(url) ?: run { requestUrl = url }
            }
            fun openSandboxTab() {
                startActivity(
                    Intent(this@BrowseActivity, MainActivity::class.java)
                        .putExtra("openTab", 2)
                        .putExtra("openSection", 0)
                )
            }
            BackHandler {
                val v = browser
                when {
                    phishingBlock != null -> phishingBlock = null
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

                        sandboxBanner?.let { msg ->
                            Surface(
                                Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 4.dp),
                                color = MaterialTheme.colorScheme.secondaryContainer,
                                shape = MaterialTheme.shapes.medium,
                            ) {
                                Row(
                                    Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        msg,
                                        Modifier.weight(1f),
                                        fontSize = 13.sp,
                                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                                    )
                                    TextButton({ openSandboxTab() }) { Text("Open Sandbox") }
                                    IconButton({ sandboxBanner = null }) {
                                        Icon(Icons.Default.Clear, "Dismiss banner")
                                    }
                                }
                            }
                        }

                        val activePhishing = phishingBlock
                        if (activePhishing != null) {
                            Column(
                                Modifier.fillMaxWidth()
                                    .verticalScroll(rememberScrollState())
                                    .padding(24.dp),
                                verticalArrangement = Arrangement.spacedBy(14.dp),
                            ) {
                                Text(
                                    "Phishing or malware threat blocked",
                                    fontSize = 22.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = MaterialTheme.colorScheme.error,
                                )
                                Text(
                                    "AdShield intercepted navigation to '${activePhishing.host.ifEmpty { activePhishing.input }}' before any data or credentials were sent.",
                                )
                                Panel {
                                    Title("Why this page was blocked")
                                    for (reason in activePhishing.reasons) {
                                        Text("• $reason", color = MaterialTheme.colorScheme.error)
                                    }
                                }
                                Button(
                                    onClick = {
                                        phishingBlock = null
                                        if (browser == null) home()
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text("Back to safety")
                                }
                                OutlinedButton(
                                    onClick = {
                                        val target = activePhishing.normalizedUrl
                                        if (activePhishing.host.isNotEmpty()) {
                                            bypassedPhishingHosts.add(activePhishing.host)
                                        }
                                        phishingBlock = null
                                        if (target != null) {
                                            browser?.loadUrl(target) ?: run { requestUrl = target }
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text("Proceed anyway (unsafe)")
                                }
                            }
                        } else if (stage == BrowseStage.Start) {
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
                                Hint("Searches use DuckDuckGo. Websites open over HTTPS with phishing & sandbox protection.")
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
                                OutlinedButton({ openSandboxTab() }, Modifier.fillMaxWidth()) {
                                    Text("View Download Sandbox")
                                }
                                Hint(
                                    "Ad blocking, anti-phishing checks, and sandboxed downloads work even when the VPN is off."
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
                                        if (stage == BrowseStage.Preparing) "Preparing ad & phishing shields…"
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
                cacheMode = WebSettings.LOAD_DEFAULT
                mediaPlaybackRequiresUserGesture = true
                javaScriptEnabled = true
                domStorageEnabled = true
                javaScriptCanOpenWindowsAutomatically = false
                setSupportMultipleWindows(false)
                setSupportZoom(true)
                builtInZoomControls = true
                displayZoomControls = false
            }
            CookieManager.getInstance().setAcceptThirdPartyCookies(this, false)
            setDownloadListener { url, userAgent, contentDisposition, mimeType, _ ->
                if (
                    url.startsWith("blob:", ignoreCase = true) ||
                        url.startsWith("data:", ignoreCase = true)
                ) {
                    notice =
                        "Browser-generated (blob:/data:) downloads cannot be fetched separately into Sandbox."
                    return@setDownloadListener
                }
                if (!safeWebUrl(url)) {
                    notice = "Blocked non-HTTPS or local-network file download."
                    return@setDownloadListener
                }
                val fileName = URLUtil.guessFileName(url, contentDisposition, mimeType)
                val cookie = runCatching { CookieManager.getInstance().getCookie(url) }.getOrNull()
                val currentReferer = this.url?.takeIf { safeWebUrl(it) }
                sandboxBanner = "Quarantined '$fileName' — scanning in Sandbox…"
                Toast.makeText(
                        this@BrowseActivity,
                        "Downloading '$fileName' to Sandbox for security scan…",
                        Toast.LENGTH_SHORT,
                    )
                    .show()
                appScope.launch {
                    val result =
                        SandboxStore.downloadToSandbox(
                            context = applicationContext,
                            url = url,
                            suggestedName = fileName,
                            mimeType = mimeType,
                            initialCookie = cookie,
                            userAgent = userAgent,
                            referer = currentReferer,
                        )
                    withContext(Dispatchers.Main) {
                        sandboxBanner =
                            when (result.state) {
                                SandboxState.Verified ->
                                    "'${result.originalName}' scanned clean • Open Sandbox to release"
                                SandboxState.Review ->
                                    "'${result.originalName}' needs review in Sandbox before release"
                                SandboxState.Blocked ->
                                    "Threat blocked in '${result.originalName}' • Quarantined!"
                                else ->
                                    result.findings.firstOrNull()
                                        ?: "Download '${result.originalName}' could not be completed"
                            }
                    }
                }
            }
            webChromeClient =
                object : WebChromeClient() {
                    override fun onReceivedTitle(view: WebView, title: String?) {
                        super.onReceivedTitle(view, title)
                        val warningKind = parseDomPhishingTitleSignal(title)
                        if (phishingGuardOn && warningKind != null) {
                            val currentUrl = view.url.orEmpty()
                            val host = android.net.Uri.parse(currentUrl).host.orEmpty()
                            if (
                                safeWebUrl(currentUrl) &&
                                    assessPhishing(currentUrl, threatFilters.value).level ==
                                        RiskLevel.Medium
                            ) {
                                notice =
                                    "Phishing caution: Suspicious domain '$host' is requesting $warningKind details."
                            }
                        }
                    }
                }
            webViewClient =
                object : WebViewClient() {
                    override fun shouldOverrideUrlLoading(
                        view: WebView,
                        request: WebResourceRequest,
                    ): Boolean {
                        val targetUrl = request.url.toString()
                        val bad = !safeWebUrl(targetUrl)
                        if (!request.isForMainFrame) {
                            if (bad) return true
                            if (phishingGuardOn) {
                                val subVerdict = assessPhishing(targetUrl, threatFilters.value)
                                if (subVerdict.blockedByDefault) return true
                            }
                            return false
                        }
                        if (bad) {
                            notice = "Only public HTTPS websites can open in Browse."
                            return true
                        }
                        if (phishingGuardOn) {
                            val verdict = assessPhishing(targetUrl, threatFilters.value)
                            if (
                                verdict.blockedByDefault &&
                                    verdict.host !in bypassedPhishingHosts
                            ) {
                                phishingBlock = verdict
                                return true
                            }
                        }
                        return false
                    }

                    override fun onPageStarted(v: WebView, url: String, icon: Bitmap?) {
                        if (!safeWebUrl(url)) {
                            v.stopLoading()
                            busy = false
                            notice = "Blocked non-HTTPS or local network page."
                            return
                        }
                        if (phishingGuardOn) {
                            val verdict = assessPhishing(url, threatFilters.value)
                            if (
                                verdict.blockedByDefault &&
                                    verdict.host !in bypassedPhishingHosts
                            ) {
                                v.stopLoading()
                                busy = false
                                phishingBlock = verdict
                                return
                            }
                        }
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
                        val host = android.net.Uri.parse(url).host.orEmpty()
                        if (
                            filtering &&
                                v.url == url &&
                                safeWebUrl(url) &&
                                filters.value?.allowedHost(host) != true
                        ) {
                            v.evaluateJavascript(hideAds, null)
                        }
                        if (phishingGuardOn && v.url == url && safeWebUrl(url)) {
                            val verdict = assessPhishing(url, threatFilters.value)
                            if (verdict.level == RiskLevel.Medium) {
                                v.evaluateJavascript(phishingDomProbeJs) { rawResult ->
                                    val cleaned = rawResult?.trim('"').orEmpty()
                                    if (cleaned.isNotEmpty()) {
                                        notice =
                                            "Phishing caution: Suspicious domain '$host' is requesting $cleaned details."
                                    }
                                }
                            }
                        }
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
                        val uri = r.url
                        val targetUrl = uri.toString()
                        if (!safeWebUrl(targetUrl)) {
                            return WebResourceResponse(
                                "text/plain",
                                "UTF-8",
                                403,
                                "Blocked",
                                mapOf("Cache-Control" to "no-store"),
                                ByteArrayInputStream(ByteArray(0)),
                            )
                        }
                        val host = uri.host ?: return null
                        if (phishingGuardOn) {
                            val allowBypass = r.isForMainFrame && host in bypassedPhishingHosts
                            if (!allowBypass) {
                                val tf = threatFilters.value
                                val threatHit =
                                    tf != null && !tf.allowedHost(host) && tf.blocked(host)
                                val subframePhish =
                                    !r.isForMainFrame &&
                                        assessPhishing(targetUrl, tf).blockedByDefault
                                if (threatHit || subframePhish) {
                                    hits.update { it + 1 }
                                    return WebResourceResponse(
                                        "text/plain",
                                        "UTF-8",
                                        403,
                                        "Blocked",
                                        mapOf("Cache-Control" to "no-store"),
                                        ByteArrayInputStream(ByteArray(0)),
                                    )
                                }
                            }
                        }
                        if (!filtering) return null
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
        browser?.pauseTimers()
        super.onPause()
    }

    override fun onResume() {
        super.onResume()
        browser?.resumeTimers()
        browser?.onResume()
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (level >= TRIM_MEMORY_UI_HIDDEN) {
            browser?.clearCache(false)
        }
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
