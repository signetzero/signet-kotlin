# Signet Kotlin SDK

[Signet](https://signetzero.com/) licensing for Android apps and any Kotlin or Java app: desktop (Compose, Swing, JavaFX),
command-line tools and servers. Activate a key, check it offline whenever you like,
re-check it in the background, free the seat, and find updates.

Setup, from the console to the first check, is in the [Kotlin SDK guide](https://signetzero.com/docs/sdks/kotlin-sdk/) on
[signetzero.com](https://signetzero.com/).

It implements the [client spec](https://signetzero.com/docs/sdks/client-spec/) (`<server>/kit/spec.md`) exactly, and its tests run every
case in the kit's test vectors. One file, `SignetLicense.kt`, with no dependencies beyond
the Kotlin standard library. It uses only Java APIs Android has had since API 21
(BigInteger, MessageDigest, HttpURLConnection, java.io), so it runs on Android 5+ and any
JVM 8+. Tokens are checked with a built-in Ed25519 written to RFC 8032, since neither
Android nor Java 8 has one everywhere.

## Install

Copy `src/main/kotlin/SignetLicense.kt` into your source tree (package `signet.license`).
Java code calls it the same way: the factories are static and the optional arguments have
overloads.

## Quick start (desktop, CLI, server)

```kotlin
import signet.license.*
import java.io.File

// In your code, never in a file or setting the user can edit.
const val LICENSE_PUBLIC_KEY = "<64 hex characters>"

val data = File(System.getProperty("user.home"), ".my-app")
val license = LicenseClient(
    serverUrl = "https://api.example.com/t/your-account", // from the console (Settings)
    product = "my-app",                                   // the product's ID
    publicKey = LICENSE_PUBLIC_KEY,
    instance = Instance.machine(File(data, "install-id")), // a random ID kept in that file
    storage = FileStorage(File(data, "license.json")),
)

// Activation (a dialog, a command)
try {
    license.activate(keyTheUserTyped)
} catch (e: LicenseException) {
    println(e.message) // a sentence written for the user
}

// Whenever you need it: offline, instant
if (license.hasEntitlement("pro")) enablePremium()
if (license.status().state == LicenseState.GRACE) showRenewalNotice()

// At launch or on a timer: only calls the server when a re-check is due
license.revalidateIfDue()
```

`Instance.machine` creates a random ID on first run and sends its SHA-256: no hostnames,
MAC addresses or serials. Losing the file makes a new machine, so call `deactivate()`
from a "sign out" or "remove license" command. For something served on a domain, use
`Instance.domain(configuredUrl)`: it reduces the URL to the bare host the same way the
server does. Pass the URL your app is configured with, never a request's `Host` header.

`LicenseClient` is safe to share between threads. `status()` and `hasEntitlement()` never
touch the network; `activate`, `revalidate`, `deactivate` and `checkForUpdate` block.

## Android apps

```kotlin
val license = LicenseClient(
    serverUrl = "https://api.example.com/t/your-account",
    product = "my-app",
    publicKey = LICENSE_PUBLIC_KEY,
    instance = Instance.fromSeed(Settings.Secure.getString(contentResolver, Settings.Secure.ANDROID_ID)),
    storage = FileStorage(File(filesDir, "license.json")),
)

lifecycleScope.launch(Dispatchers.IO) { license.revalidateIfDue() } // network calls off the main thread
```

- **Reinstalls:** an app's files are deleted with it, so the install ID comes from
  `ANDROID_ID` instead (per device, user and signing key, Android 8+). A reinstall on the
  same phone is the same machine and takes no new seat; it is sent only as its SHA-256.
- **Permissions:** the manifest needs `android.permission.INTERNET`. No reflection, so R8
  needs no keep rules.
- **Backups:** a license restored to another phone doesn't verify there (the instance
  differs), and the buyer activates again. To skip that, leave `license.json` out of Auto
  Backup in your backup rules.
- **Developing:** plain http is allowed for `localhost` only, and the emulator reaches
  your computer as 10.0.2.2, so test against your server's HTTPS `/sandbox` URL.
- **Store rules:** Google and Apple generally require their own in-app billing to unlock
  features in store apps. License keys fit business and enterprise apps, apps installed
  outside the stores where that's allowed, and apps where a customer uses what they
  bought elsewhere where the rules permit it. Check the current Google Play rules before
  you ship.

## Updates

Publishing a release in the console is covered in [Ship an update](https://signetzero.com/docs/releases/ship-an-update/).

```kotlin
val update = license.checkForUpdate(BuildConfig.VERSION_NAME) // null when up to date
if (update != null) download(update.downloadUrl)                // valid for 15 minutes
```

With a build per platform (added under Releases, Platform builds), pass `target` (for
example `"windows-x86_64"`) and check your own update signature (`update.signature`)
before installing.

## What it handles for you

- **Verification in the spec's order:** three parts, EdDSA only (no `none`, no HMAC),
  the signature over the bytes as received, `exp`, then product and instance.
  `status().reason` says which step failed.
- **Re-check rules:** a verified token replaces the stored one; only `revoked`,
  `refunded`, `Instance not activated` and `Unknown license key` remove a license.
  Outages, proxies, captive portals and bad signatures keep it, and a failed attempt is
  retried after 6 hours. The attempt is recorded before the call, so several threads
  starting during a slow re-check don't all repeat it.
- **HTTPS only**, with plain HTTP allowed for `localhost` while developing. The default
  transport times out after 10 seconds, follows no redirects and reads at most 1 MiB.
- **Paths are appended to your account URL**, never resolved against the host, so
  `/t/<account>` is kept. The same goes for update download links.
- **No malleable signatures:** a signature with a non-canonical `S` is refused.

## Where to keep the license

`FileStorage` writes JSON (owner-only where the system allows it) to a temp file and
renames it over the old one, so a reader never sees half a write. It holds the license
key, so keep it with the app's private data. The file has the same format as the other
Signet SDKs'. To keep it elsewhere, implement `LicenseStorage` (`get`, `set`, `clear`);
`StoredLicense.toJson()` and `fromJson()` give the text to keep. For a proxy or your own
certificates, pass `transport:` your own `Transport`.

## A note on JVM code

Java and Kotlin bytecode is easy to decompile, and a user who patches the app can remove
any check. What this stops is the common case: a key shared between machines, a refunded
copy that keeps working, a copy installed past its seats. Keep the public key in your
code, so nobody can swap in their own and sign their own tokens; R8 or ProGuard makes the
checks harder to find.

## Developing against the sandbox

Test without real customers first: the [sandbox guide](https://signetzero.com/docs/getting-started/sandbox-testing/) explains the setup.

Point the server URL at `<your server URL>/sandbox` and use the sandbox public key from
`<server>/kit/keys.json`. The test keys `TEST-VALID`, `TEST-LIFETIME`, `TEST-EXPIRED`,
`TEST-REVOKED`, `TEST-SEATS-FULL` and `TEST-SERVER-DOWN` behave as the spec lists. The
sandbox key must never ship in your app: switch to the live key and server URL for
release builds.

## Development

```text
gradle test
```

JDK 17 for the build and tests (the library itself targets JVM 8 and is compiled against
the Java 8 API only). The tests run the kit's vectors, tokens signed for the edges,
the built-in Ed25519 against Java's own on random keys, then the client against a
scripted transport. With `SIGNET_E2E` set to the data folder of a running
`scripts/sdk_e2e_server.py`, they also run end to end: the sandbox test keys, then a live
license through update, download, seats and revocation. GitHub Actions runs both
(`.github/workflows/tests.yml`).

`android/` runs the vectors and the end-to-end flow (`src/shared/kotlin`) on Android
emulators, at API 21 (Android 5, the oldest this file supports) and a current one, after
compiling the file against the real Android API with lint's NewApi check
(`.github/workflows/kotlin-android.yml`).

## Other languages

Signet has SDKs for ten languages, all built on the same client spec: see
[Signet SDKs](https://signetzero.com/docs/sdks/).
