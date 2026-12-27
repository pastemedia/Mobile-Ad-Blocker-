# AdShield 2.2.1 for Android

[Download AdShield 2.2.1 for Android](https://github.com/pastemedia/Mobile-Ad-Blocker-/releases/download/v2.2.1/AdShield.apk) · [Release notes](https://github.com/pastemedia/Mobile-Ad-Blocker-/releases/tag/v2.2.1)

## Browsing & security protection

**Chrome, Firefox and other browsers** use AdShield's DNS protection when the VPN is running, DNS filter is on for the browser under Firewall, and queries use Android's VPN resolver. Extra web ad domains and HaGeZi Threat Intelligence (125,000+ malware and phishing domains) are enabled by default and can be configured under Settings → Filtering or Security → Phishing. Custom encrypted DNS in a browser or Android Private DNS may bypass filtering unless Strict DNS is enabled under Firewall.

**Home → Browse with ad & phishing blocking** opens a native search screen without waiting for WebView or the blocklists. Enter a website address (HTTP addresses entered in the bar upgrade to HTTPS), search with DuckDuckGo (including `site:` or `define:` operators), or choose a shortcut. Browse intercepts deceptive phishing pages (Punycode homographs, brand-spoofing login lures, `@` credential tricks, raw-IP login prompts, delayed SPA password forms, and Threat Intelligence hosts) before credentials can be sent, and automatically routes HTTPS file downloads (preserving first-party session cookies on the origin host) into the **Download Quarantine Sandbox** to be scanned before release to `Downloads/AdShield/`.

Browse uses Android WebView inside the VPN-excluded AdShield process. It filters independently of VPN state, pauses, the schedule and encrypted resolver selection. Sites can save first-party cookies and local data. Search terms go to DuckDuckGo. The tab has no certificate interception or native JavaScript interface.

AdShield runs on Android 10 and newer with a local VPN and 100% on-device scanning—no root access, cloud uploads, subscription or account.

## Install or update

1. Open **AdShield.apk** on your phone. Allow installation from the app opening the file if Android asks. Existing v2.1.2+ users can install v2.2.1 directly in place with the same signing identity. Users upgrading from v1.0–v2.1.1 should export their rules under **Settings → Backup & restore**, uninstall the older build once, install v2.2.1, and restore the backup.
2. Tap the shield and grant Android’s VPN permission. Only one VPN can run at a time. The green shield indicates DNS filtering is active.
3. Start with **Balanced**. If a game needs ads for rewards, use **Gaming mode → Reward pause** before requesting the video. A pause affects DNS filtering for all apps while firewall rules remain active.

## Controls

| Where | What you can do |
|---|---|
| Home | Start or stop protection, pause for 5, 15 or 30 minutes, enable Gaming mode for the Pro list and a one-minute reward pause, or jump straight to Download Sandbox, Malware Scan, Phishing Check, and System Cleanup. |
| Firewall | Block Wi-Fi, Mobile, or all network access per app (including internet-capable system apps), enforce **Strict DNS** (drop external port 53/853 and public DoH/DoQ resolver IP bypasses), or **Block exploit & lateral ports** (Telnet 23, RPC/NetBIOS 135–139, SMB 445, wireless ADB 5555). |
| Security → Sandbox | Quarantine files downloaded in Browse or imported/shared from any app (including Google Drive and cloud SAF providers), inspect SHA-256, magic-byte/polyglot spoofing, archive Zip-Slip/Zip-Bomb risks, PDF `/JavaScript`/`/Launch` triggers, and embedded C2/phishing URLs, then **Release to Downloads** and **Open file** directly, or delete threats. Includes a 1-tap **Test EICAR** self-test. |
| Security → Malware scan | Audit installed apps offline for banking-overlay trojan combos, stalkerware hidden-boot agents, system namespace masquerading, and debug certificates, or scan standalone APK/PDF/Office/archive files. Cut off network access in 1 tap via Firewall. |
| Security → Phishing | Manage the 125k+ Threat Intelligence DNS feed and Browse heuristic guard, or paste/share suspicious links and SMS messages via Android's Share Sheet to inspect them (sorted highest-risk first) without opening a browser. |
| Security → Cleanup | Non-destructively clean system & app update remains (superseded/installed update APKs, interrupted OTA staging files, shader/code caches), uninstalled-app remains (ghost firewall/DNS rules, orphaned package folders, skeleton directories), app & Browse caches (keeping logins intact unless opted in), SQLite WAL bloat, and previewed `.crdownload`/`.part`/`.tmp`/crash-dump clutter. |
| Activity | Opt into local blocked-domain history with app attribution, search by domain or app, and allow or undo individual domain rules. |
| Settings | Configure Light/Balanced/Aggressive filtering, Cloudflare IPv4/IPv6 DoH or pooled DoT, daily DNS schedules, custom domain rules, JSON backup & restore, and signature-verified GitHub APK update checks (**AdShield 2.2.1**). |

The Quick Settings tile reflects active, paused and scheduled states and stops protection when tapped while running. Optional reboot recovery requires prior VPN consent and a running session before restart. Daily list updates default to unmetered Wi-Fi with HTTP `ETag` / `If-Modified-Since` (`304 Not Modified`) delta checks and `gzip` transfer so unchanged feeds download zero bytes. Failed validation keeps that feed’s previous file.

## Network behavior and limitations

- The default VPN routes only the two virtual DNS addresses. Standard UDP DNS requests are filtered locally against zero-object packed byte-arena blocklists shared across the VPN, Browse, and Scanner, with a bounded TTL-aware local DNS response cache and HTTP/2 / TLS keep-alive reuse for encrypted resolvers. No web content is decrypted. An app using its own encrypted DNS, direct IP connections, cached ads or ads hosted with content can still display advertising.
- If a firewall rule applies on the current network, the VPN routes both IP families through an on-device TCP/UDP relay built with gVisor. The relay opens direct outbound sockets under the excluded AdShield UID. It does not send traffic to a remote VPN. When no rule applies, the relay shuts down and returns unused memory pages to Android.
- The firewall uses Android connection ownership and network callbacks. Unidentified non-DNS flows are dropped in relay mode. Unattributed DNS can still be resolved. ICMP, fragments, IPv6 extension chains and some local network traffic are unsupported. Unknown networks use both restriction lists. Shared Android UIDs share restrictions. Switching networks or changing rules can interrupt connections. Do not rely on this testing build as a security boundary.
- Possible bypass warnings use Android Private DNS status and, during relay mode, external DNS ports and known resolver addresses. They can miss custom encrypted resolvers and can flag ordinary connections. They do not prove a bypass.
- Counts represent blocked DNS requests. Multiple requests can relate to one ad. Android may report a system resolver, shared UID or no owner. These requests are labeled **Unattributed**. Per-app counts begin with v2.0. Existing daily totals are preserved.
- GitHub sees update requests. The selected resolver sees allowed queries. There are no analytics uploads. Local history and aggregate counts stay on the device.

## Build and test

Open in Android Studio or use JDK 17, Android SDK 35 and build tools 34.0.0 with ANDROID_HOME set. Gradle uses the bundled wrapper. Native libraries are included for arm64-v8a, armeabi-v7a, x86 and x86_64.

    ./gradlew testDebugUnitTest lintDebug assembleDebug
    adb install -r app/build/outputs/apk/debug/app-debug.apk

To rebuild the local relay on Linux x86_64, install Go 1.24.6 and set ANDROID_NDK_HOME to Android NDK r27d. Run these commands before building the APK.

    (cd firewall && go test -v ./...)
    ./firewall/build.sh
    ./gradlew assembleRelease

Sign your own release with Android Studio or zipalign and apksigner. Private signing keys are excluded. A differently signed build cannot replace the official APK in place.

## Verification

JVM tests cover the bundled blocklists, domain matching, malformed DNS, checksums, scheduling, profiles, firewall decisions, bypass signals, version comparisons and settings backups. The Go tests pass synthetic TCP and UDP traffic through the local relay to an in-memory echo endpoint. These tests do not simulate Android’s VPN service or a mobile carrier.

Before relying on the build, test installation over v1.0, network handovers with each firewall rule, DNS encryption and failure handling, app attribution, scheduled pauses, reboot behavior, battery use and backup restoration on your phone.

## Third-party sources

The [HaGeZi lists](https://github.com/hagezi/dns-blocklists/tree/main/wildcard) are included unmodified under GPL v3. The bundled files correspond to light-onlydomains, multi-onlydomains, pro-onlydomains and tif.mini-onlydomains. The relay uses [gVisor](https://github.com/google/gvisor) and modules pinned in firewall/go.mod. Third-party license texts are in app/src/main/assets. The project license is in LICENSE.
