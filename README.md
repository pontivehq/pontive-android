# Pontive for Android

Sign users in to your Android app with [Pontive](https://pontive.com).

The SDK opens Pontive's hosted sign-in page in the browser, in an Auth Tab where the browser supports
one and a Custom Tab otherwise, so every sign-in method your instance has on (passwords, email codes,
passkeys, social providers, MFA) works without any sign-in screens in your app. It then keeps the
user's tokens encrypted on the device and hands you a valid access token whenever you call your API.

- OAuth 2.0 authorization code with PKCE, `state`, `nonce` and issuer (`iss`) checks, as a public client
  (no secret in the app).
- ID tokens verified against the issuer's keys.
- Refresh handled for you, one at a time across the whole process, so token rotation never logs a user out.
- Tokens encrypted with a key in the Android Keystore, and kept out of backups.
- No dependencies beyond AndroidX and Kotlin coroutines.

## Requirements

Android 8.0 (API 26) or later, and Kotlin.

## Set up your app in Pontive

1. In the dashboard, choose **Create app**, then **Mobile** and **Android**, and enter your app's
   package name, like `com.acme.app`.
2. The app is created with `com.acme.app://auth` as its redirect URI: your package name in lowercase,
   then `://auth`. The SDK's manifest already opens that address in your app.
3. Copy the instance's **issuer** and the app's **client ID**.

New native apps keep users signed in across days (*offline access*). If an app has it off, sign-in still
works, but the session ends after the instance's idle timeout (30 minutes by default), and
`Session.warnings` contains `Warning.OfflineAccessUnavailable` to tell you why.

## Install

In your app's `build.gradle.kts`:

```kotlin
dependencies {
    implementation("com.pontive.android:pontive:0.1.1") // x-release-please-version
}
```

And in `res/values/pontive.xml`:

```xml
<resources>
    <string name="pontive_issuer" translatable="false">https://acme.auth.us.pontive.com</string>
    <string name="pontive_client_id" translatable="false">app_…</string>
    <string name="pontive_redirect_uri" translatable="false">com.acme.app://auth</string>
</resources>
```

## Use it

```kotlin
import com.pontive.android.Configuration
import com.pontive.android.Pontive

// Make one, and keep it for the life of the app.
val pontive = Pontive(context, Configuration.fromResources(context))

// Sign in, from an activity.
val session = pontive.signIn(activity)
println(session.user.email ?: session.user.id)

// Call your API: a valid access token, refreshed first if needed.
val credentials = pontive.credentials()
request.header("Authorization", credentials.authorizationHeader)

// Sign out: revokes the refresh token, ends the browser session, clears the stored tokens.
pontive.signOut(activity)
```

Every call is a `suspend` function: call it from a coroutine, such as `lifecycleScope.launch { … }`.

### Who is signed in

`pontive.state` is a `StateFlow<AuthState>`: `Loading` while the stored session is read when the app
starts, then `SignedIn(user)` or `SignedOut`, updated on sign-in, sign-out, and a session that ended on
the server.

```kotlin
val state by pontive.state.collectAsState()   // in Compose
```

### Options

```kotlin
// One sign-in: pre-fill the email, force the page even with a browser session, or open sign-up.
pontive.signIn(activity, SignInOptions(loginHint = "ada@example.com", prompt = "login"))
pontive.signIn(activity, SignInOptions(prompt = "create"))

// An access token for one of your APIs (its identifier, as registered in Pontive).
pontive.signIn(activity, SignInOptions(resource = "https://api.acme.com"))

// Everything else is on Configuration.
val pontive = Pontive(context, Configuration(
    issuer = "https://acme.auth.us.pontive.com",
    clientId = "app_…",
    redirectUri = "com.acme.app://auth",
    ephemeralBrowsing = true,   // no single sign-on with the browser, where the browser supports it
))
```

### A different redirect URI

The SDK's manifest opens `<package name>://auth` with its `RedirectActivity`. To use another
redirect URI, register it on the app in the dashboard and declare it on that activity in your manifest:

```xml
<activity android:name="com.pontive.android.RedirectActivity" android:exported="true">
    <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="com.acme.app.debug" android:host="auth" />
    </intent-filter>
</activity>
```

`signIn` checks the redirect URI reaches your app before it opens the browser, and says what to fix if
it does not.

### Errors

Every error is a `PontiveException`:

| Error | When |
|---|---|
| `WebAuthException.UserCancelled` | The user closed the page. Usually ignored. |
| `WebAuthException.Authorization` | The hosted page refused the sign-in (`access_denied`, …). |
| `WebAuthException.StateMismatch`, `IssuerMismatch` | The redirect is not this sign-in's. |
| `WebAuthException.BrowserNotAvailable` | No browser on the device can open the page. |
| `CredentialsException.SessionExpired` | The session ended or was revoked: sign in again. |
| `CredentialsException.NoCredentials` | No one is signed in. |
| `TokenException.Network` | The issuer could not be reached. |
| `ConfigurationException` | A setting is missing, or the redirect URI does not reach the app. |

## How signing out works

A mobile app is a public client, and the server cannot tell which browser session belongs to it. So
`signOut(activity)` revokes the stored refresh token, opens Pontive's sign-out page in the browser to
end its session (skipped for ephemeral sessions, which share nothing), and clears the stored tokens.
Without an activity (`signOut()`), the browser session survives, so the next sign-in may complete
without showing the page; pass `SignInOptions(prompt = "login")` to show it anyway.

## Not in this version

A biometric check before the tokens are read, Java callback versions of the `suspend` functions, and
finishing a sign-in after Android stopped the app while the page was open (the user signs in again).

## Develop

```sh
./gradlew :pontive:testDebugUnitTest          # the JVM tests
./gradlew :pontive:connectedDebugAndroidTest  # the device tests, on a running emulator
```

## License

MIT. See [SECURITY.md](SECURITY.md) to report a vulnerability.
