# AdShield 2.1.2 for Android

[Download AdShield 2.1.2 for Android](https://github.com/pastemedia/Mobile-Ad-Blocker-/releases/download/v2.1.2/AdShield.apk) · [Release notes](https://github.com/pastemedia/Mobile-Ad-Blocker-/releases/tag/v2.1.2)

## Browsing protection

**Chrome, Firefox and other browsers** use AdShield's DNS protection when the VPN is running, Filter is on for the browser under Apps, and queries use Android's VPN resolver. Extra web ad domains are enabled by default under Settings → Filtering. Custom encrypted DNS in the browser or Android Private DNS may bypass that protection. A browser can still show empty ad spaces or ads served alongside content.

**Home → Browse with ad blocking** opens a native search screen without waiting for WebView or the blocklists. Enter a website address (HTTP addresses entered in the bar upgrade to HTTPS), search with DuckDuckGo (including `site:` or `define:` operators), or choose a shortcut. AdShield starts the filtered tab on your first request and preserves it across screen rotation. If initialization fails, tap Retry. Home returns to the search screen and ends the tab. The tab filters ad hosts, common ad scripts and resource paths, disables third-party cookies and hides common ad slots. The counter covers requests blocked on the current page, separate from VPN totals. Use **Allow site** to add or remove a persistent allow rule for the current domain, or tap the counter to pause blocking in the tab. Android Back navigates to the previous page.

Browse uses Android WebView inside the VPN-excluded AdShield process. It filters independently of VPN state, pauses, the schedule and encrypted resolver selection. Sites can save first-party cookies and local data. Search terms go to DuckDuckGo. The tab has no certificate interception or native JavaScript interface. It cannot remove all ads, including many sponsored posts and video ads. It does not change the layout of pages in other browsers.

AdShield filters ad and tracker domains on Android 10 and newer. It runs a local VPN and needs no root access, subscription or account. This is a personal testing build. The network features still need validation on physical Android devices.

## Install or update

1. Open **AdShield.apk** on your phone. Allow installation from the app opening the file if Android asks. Because v2.1.2 uses a new release signing key, users upgrading from v1.0–v2.1.1 should export their rules under **Settings → Backup & restore**, uninstall the older build once, install v2.1.2, and restore the backup.
2. Tap the shield and grant Android’s VPN permission. Only one VPN can run at a time. The green shield indicates DNS filtering is active.
3. Start with **Balanced**. If a game needs ads for rewards, use **Gaming mode → Reward pause** before requesting the video. A pause affects DNS filtering for all apps. A game may need to retry or restart to load ads.

## Controls

| Where | What you can do |
|---|---|
| Home | Start or stop protection, pause for 5, 15 or 30 minutes, or enable Gaming mode for the Pro list and a one-minute reward pause with live countdown. Gaming mode applies across apps. |
| Apps | Disable filtering for individual apps, filter by Modified or Most blocked, or toggle System apps to manage internet-capable background packages. Turn Wi-Fi or Mobile off for an app to block that connection while the VPN runs. Network restrictions take priority over exclusions. |
| Activity | Opt into local blocked-domain history with app attribution, search by domain or app, and allow or undo individual domain rules. Turning off recording clears entries. Up to 500 entries are stored and the most recent 150 within 24 hours are shown. Android can defer cleanup. |
| Settings → Filtering | Choose Light, Balanced or Aggressive for HaGeZi Light, Normal or Pro. Optionally add Threat Intelligence Mini for malware and phishing. Custom allow rules take priority and cover subdomains. |
| Settings → DNS resolver | Use the system resolver or send allowed queries to Cloudflare over IPv4/IPv6 using DNS over HTTPS or pooled DNS over TLS. Encrypted modes fail the lookup if the chosen transport fails and warn on captive-portal Wi-Fi. |
| Settings → Daily schedule | Pick local start and end times. Overnight ranges work. Equal times enable all-day filtering. Start the VPN once. DNS filtering follows the schedule while firewall rules remain active. Stopping the VPN disables both. |
| Settings → Backup & restore | Export preferences, domain rules and app selections as plain JSON. Keep it private. Restore only trusted files. Logs, statistics, active state and recording consent are excluded. |
| Settings → AdShield 2.1.2 | Check for stable GitHub releases. Automatic checks run daily on an unmetered network when battery permits. A newer APK is downloaded for SHA-256, package, version and signing certificate checks. Save and open it manually to install. |

The Quick Settings tile reflects active, paused and scheduled states and stops protection when tapped while running. Optional reboot recovery requires prior VPN consent and a running session before restart. Daily list updates refresh selected feeds. Failed validation keeps that feed’s previous file.

## Network behavior and limitations

- The default VPN routes only the two virtual DNS addresses. Standard UDP DNS requests are filtered locally. No web content is decrypted. An app using its own encrypted DNS, direct IP connections, cached ads or ads hosted with content can still display advertising.
- If a firewall rule applies on the current network, the VPN routes both IP families through an on-device TCP/UDP relay built with gVisor. The relay opens direct outbound sockets under the excluded AdShield UID. It does not send traffic to a remote VPN. When no rule applies, the relay shuts down. This reduces work during ordinary DNS filtering. Battery savings have not been measured.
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
