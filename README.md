# AdShield for Android

[Download AdShield 1.0 for Android](https://github.com/pastemedia/Mobile-Ad-Blocker-/releases/download/v1.0/AdShield.apk) · [Release notes](https://github.com/pastemedia/Mobile-Ad-Blocker-/releases/tag/v1.0)

AdShield is a local DNS filter for Android 10 and newer. It uses the phone’s VPN slot to handle lookups to two virtual DNS addresses. It does not install a certificate, inspect HTTPS content, or route web traffic through a remote VPN.

## Install and use

1. Download AdShield.apk to your Android phone and open it. If prompted, allow installation from the app opening the file. You can turn that permission back off after installation.
2. Open AdShield. Tap the shield, allow notifications for convenient controls, and accept Android’s VPN prompt. Starting AdShield can disconnect another VPN. The shield turns green when the filter is running.
3. Open a game. To test a specific domain, add it under **Settings → Custom domains → Block**, then open it in a browser using system DNS with secure DNS override disabled. Use a fresh domain such as example.org to avoid cached results. Remove the test rule afterwards.
4. If an app stops working, turn off its switch in **Apps**. For a rewarded video use a timed pause on Home before requesting the video. Pause keeps the VPN connected and passes DNS queries through. Tap the active shield to release the VPN.
5. To see blocked domains, enable recording under **Activity**. Tap **Allow** to exempt a domain and its subdomains for every app. Allow takes priority over block. Remove rules in Settings.
6. To add the shortcut, edit Android Quick Settings and drag the AdShield tile into the active area. Enable restart after reboot in Settings if desired. Some manufacturers restrict background startup.

## Limits and privacy

- Counters measure blocked DNS queries. A single ad may cause several queries, and tracking domains also contribute.
- The local tunnel handles standard UDP DNS to its configured virtual resolvers. Android Private DNS, app-specific encrypted DNS, direct IP connections, TCP-only DNS, cached ads and ads served from content domains can escape filtering. If the counter stays at zero, check your Private DNS setting. Turning off encrypted DNS can reduce privacy.
- Allowed requests go through Android’s resolver on the underlying network. That resolver can see the requested domains. Blocking returns NXDOMAIN. An unavailable network or failed upstream lookup returns SERVFAIL.
- Daily totals stay on the device. Domain history is off by default. When enabled, Activity shows up to 150 recent blocked requests within 24 hours. Up to 500 records are stored. Older records are pruned on new entries and by scheduled cleanup, which Android may defer. Turning off recording clears the records.
- HaGeZi Normal is included unmodified in app/src/main/assets/normal.txt under the [project license](app/src/main/assets/LICENSE-HaGeZi). [Upstream source](https://github.com/hagezi/dns-blocklists/blob/main/wildcard/multi-onlydomains.txt). Daily and manual refreshes contact raw.githubusercontent.com over HTTPS. GitHub can see the connection IP. No DNS logs are uploaded. Invalid or incomplete updates leave the previous list in use.
- The APK is for direct personal testing. The private signing key is excluded from the source archive. A build signed with a different key requires uninstalling the previous app first, which deletes its settings and history.

## Build

Open the project root in Android Studio, or use JDK 17 with Android SDK Platform 35, Android Build Tools 34.0.0 and platform-tools installed. Set ANDROID_HOME to the SDK directory. The Gradle wrapper downloads Gradle 8.10.2. Dependencies come from Google Maven, Maven Central and Gradle Plugin Portal.

    ./gradlew testDebugUnitTest assembleDebug
    adb install -r app/build/outputs/apk/debug/app-debug.apk

For a personal release build, run `./gradlew assembleRelease` and use Android Studio’s signed APK workflow or Android SDK zipalign and apksigner with your own key. Keep that key private for future upgrades.

## Device acceptance checklist

- Check activation, permission refusal, notification controls, tile, VPN revocation, stop and restart.
- Test ordinary browsing, a blocked game ad, a rewarded video during pause, and an excluded app. Verify resumed blocking when each timer ends.
- Switch Wi-Fi to mobile data, try airplane mode, then reconnect. Check browsing and blocked counts recover. Restart with reboot preference on and off.
- Check manual updates online and offline. Confirm an old list still blocks after a failed update.
- Verify logging is optional and clearing works. Compare battery and memory use during an hour of normal gameplay with protection on and off.

## Verification for version 1.0

The release assembled successfully. All eight JVM tests passed, covering domain matching with real list entries, ordinary domains, custom input, allow precedence, corrupt downloads, malformed queries, NXDOMAIN and IPv4/IPv6 UDP checksums. Android lint reported zero errors and nine warnings about available upgrades and legacy backup configuration. Backup is disabled. The manifest documents a scoped lint exception for the system-exempt foreground service because Android allows user-authorized VPNs without exact-alarm permission.

The APK passed Android signature verification (v3), 16 KB native-library alignment, ZIP integrity and a byte comparison of the packaged blocklist. Android device tests in the checklist remain unverified because no phone was connected and hardware virtualization was unavailable.

APK SHA-256 is `f4cf5881154e15f048e28dd114726941a7f7de3c1fcf70300dd2b63877f47af8`.
