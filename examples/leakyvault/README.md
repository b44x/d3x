# LeakyVault: a deliberately vulnerable demo app

LeakyVault is a tiny Android app written for d3x. Every flaw in it is intentional, so d3x can be shown, tested and
recorded on an app that belongs to this project instead of someone else's.

> **Do not install it on a phone you use.** It runs shell commands sent by any app, opens any URL with a
> JavaScript bridge to its data, and forwards Intents on behalf of other apps. The keys in it are placeholders
> (`AKIAIOSFODNN7EXAMPLE` is AWS's documentation example).

Prebuilt APKs: [`dist/leakyvault-1.0.apk`](dist/leakyvault-1.0.apk) and [`dist/leakyvault-1.1.apk`](dist/leakyvault-1.1.apk).

```bash
d3x analyze examples/leakyvault/dist/leakyvault-1.0.apk
d3x diff examples/leakyvault/dist/leakyvault-1.0.apk examples/leakyvault/dist/leakyvault-1.1.apk
```

## What is wrong with it

| Where | Flaw | d3x finds it as |
|---|---|---|
| `CommandReceiver` | exported receiver runs `Runtime.exec(intent.getStringExtra("cmd"))` | data flow, CRITICAL (CWE-78) |
| `WebActivity` | `leakyvault://open?url=…` loads any page; JS bridge, universal file access | data flow + WebView rules |
| `ForwardActivity` | starts the Intent passed in the `next` extra | intent redirection (CWE-926) |
| `NotesProvider` | exported, no permission; SQL built from a query parameter; `openFile` path from the URI | data flow: SQL, path traversal |
| `SyncService` | `endpoint` extra → `AsyncTask` in another file → `new URL(...)`; guarded by a `normal` permission | cross-file data flow (CWE-918), weak permission |
| `Net` | trust-all `TrustManager`, allow-all `HostnameVerifier` | TLS rules |
| `Secrets`, `Crypto`, `MainActivity` | hardcoded key and password, `http://` endpoint, AES/ECB, MD5, token in logcat, mutable `PendingIntent` | source rules |
| Manifest | `debuggable`, `allowBackup`, cleartext traffic, custom-scheme deep link | manifest rules |

## What changes in 1.1

Version 1.1 exists to show `d3x diff`: it fixes some things and breaks others.

- **Fixed:** parameterized SQL in `NotesProvider`, SHA-256 instead of MD5, not debuggable, `targetSdk` 30 → 34.
- **New:** exported `PromoActivity` with an unverified `https://leakyvault.example/promo` App Link that loads the
  `banner` query parameter into a WebView, and the `CAMERA` permission.

## Building

No Gradle: `build.sh` runs `javac`, `d8`, `aapt2`, `zipalign` and `apksigner` from an Android SDK and signs with a
throwaway key.

```bash
ANDROID_JAR=$ANDROID_HOME/platforms/android-35/android.jar \
BUILD_TOOLS=$ANDROID_HOME/build-tools/35.0.1 ./build.sh
```
