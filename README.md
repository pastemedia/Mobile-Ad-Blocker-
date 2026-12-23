# AdShield 2.0 for Android

[Download the signed APK](https://github.com/pastemedia/Mobile-Ad-Blocker-/releases/download/v2.0/AdShield.apk) · [Release notes](https://github.com/pastemedia/Mobile-Ad-Blocker-/releases/tag/v2.0)

AdShield filters ad and tracker domains on Android 10 and newer. It runs a local VPN and needs no root access, subscription or account. This is a personal testing build. The network features still need validation on physical Android devices.

## Install or update

1. Open **AdShield.apk** on your phone. Allow installation from the app opening the file if Android asks. Existing users of the original GitHub v1.0 release can install over that version with the same signing identity. Keep the existing app installed to retain its settings and history.
2. Tap the shield and grant Android’s VPN permission. Only one VPN can run at a time. The green shield indicates DNS filtering is active.
3. Start with **Balanced**. If a game needs ads for rewards, use **Gaming mode → Reward pause** before requesting the video. A pause affects DNS filtering for all apps. A game may need to retry or restart to load ads.

## Controls

| Where | What you can do |
|---|---|
| Home | Start or stop protection, pause for 5, 15 or 30 minutes, or enable Gaming mode for the Pro list and a one-minute reward pause. Gaming mode applies across apps. |
| Apps | Disable filtering for individual launchable apps. Turn Wi-Fi or Mobile off for an app to block that connection while the VPN runs. Network restrictions take priority over exclusions. |
| Activity | Opt into local blocked-domain history and allow individual domains. Turning off recording clears entries. Up to 500 entries are stored and the most recent 150 within 24 hours are shown. Android can defer cleanup. |
| Settings → Filtering | Choose Light, Balanced or Aggressive for HaGeZi Light, Normal or Pro. Optionally add Threat Intelligence Mini for malware and phishing. Custom allow rules take priority and cover subdomains. |
| Settings → DNS resolver | Use the system resolver or send allowed queries to Cloudflare using DNS over HTTPS or DNS over TLS. Encrypted modes fail the lookup if the chosen transport fails. |
| Settings → Daily schedule | Pick local start and end times. Overnight ranges work. Equal times enable all-day filtering. Start the VPN once. DNS filtering follows the schedule while firewall rules remain active. Stopping the VPN disables both. |
| Settings → Backup & restore | Export preferences, domain rules and app selections as plain JSON. Keep it private. Restore only trusted files. Logs, statistics, active state and recording consent are excluded. |
| Settings → AdShield 2.0 | Check for stable GitHub releases. Automatic checks run daily on an unmetered network when battery permits. A newer APK is downloaded for SHA-256, package, version and signing certificate checks. Save and open it manually to install. |

The Quick Settings tile toggles protection. Optional reboot recovery requires prior VPN consent and a running session before restart. Daily list updates refresh selected feeds. Failed validation keeps that feed’s previous file.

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
