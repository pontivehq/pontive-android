package com.pontive.android

import android.app.Activity
import android.content.Context
import com.pontive.android.internal.AuthorizationRequest
import com.pontive.android.internal.BrowserWebAuthProvider
import com.pontive.android.internal.CredentialsManager
import com.pontive.android.internal.Form
import com.pontive.android.internal.Jwt
import com.pontive.android.internal.OidcClient
import com.pontive.android.internal.Random
import com.pontive.android.internal.Transport
import com.pontive.android.internal.UrlConnectionTransport
import com.pontive.android.internal.WebAuthProvider
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * The Pontive SDK for Android (pontive-spec 64 §7).
 *
 * ```kotlin
 * val pontive = Pontive(context, Configuration.fromResources(context))
 * val session = pontive.signIn(activity)
 * val token = pontive.credentials().accessToken
 * ```
 *
 * Make one per app and keep it: it holds the signed-in state.
 */
public class Pontive internal constructor(
    public val configuration: Configuration,
    store: CredentialsStore,
    transport: Transport,
    private val provider: WebAuthProvider,
    private val io: CoroutineDispatcher,
    now: () -> Instant,
    sleep: suspend (Duration) -> Unit,
) {
    /**
     * @param store where credentials are kept: encrypted with a Keystore key by default.
     */
    public constructor(
        context: Context,
        configuration: Configuration,
        store: CredentialsStore? = null,
    ) : this(
        configuration = configuration,
        store = store ?: KeystoreCredentialsStore(context.applicationContext, storeKey(configuration)),
        transport = UrlConnectionTransport,
        provider = BrowserWebAuthProvider,
        io = Dispatchers.IO,
        now = Instant::now,
        sleep = { kotlinx.coroutines.delay(it) },
    )

    private val client = OidcClient(configuration, transport) { now().epochSecond }
    private val manager = CredentialsManager(
        client = client,
        store = store,
        storeKey = storeKey(configuration),
        now = now,
        sleep = sleep,
        onSignedOut = { mutableState.value = AuthState.SignedOut },
    )
    private val mutableState = MutableStateFlow<AuthState>(AuthState.Loading)

    /** Set once the app refused `offline_access`, so later sign-ins do not open the browser twice. */
    @Volatile
    private var offlineUnavailable = false

    /**
     * Who is signed in: [AuthState.Loading] while the stored session is read,
     * then [AuthState.SignedIn] or [AuthState.SignedOut], updated on sign-in,
     * sign-out and a session that ended on the server.
     */
    public val state: StateFlow<AuthState> = mutableState.asStateFlow()

    init {
        CoroutineScope(SupervisorJob() + io).launch {
            val user = if (runCatching { manager.hasValidCredentials() }.getOrDefault(false)) storedUser() else null
            mutableState.compareAndSet(AuthState.Loading, user?.let(AuthState::SignedIn) ?: AuthState.SignedOut)
        }
    }

    // Sign-in

    /**
     * Signs in through the hosted page in the browser (spec 64 §7.3):
     * authorization code + PKCE, `state` and `iss` checked, the ID token
     * validated, the credentials stored.
     *
     * @throws WebAuthException.UserCancelled when the user closes the page.
     */
    public suspend fun signIn(activity: Activity, options: SignInOptions = SignInOptions()): Session {
        val scopes = if (offlineUnavailable) configuration.scopes - "offline_access" else configuration.scopes
        return try {
            authorize(activity, options, scopes)
        } catch (e: WebAuthException.Authorization) {
            if (e.code != "invalid_scope" || "offline_access" !in scopes) throw e
            // The app is not offline-capable (spec 64 §3.5, A7): sign in session-bound instead.
            offlineUnavailable = true
            authorize(activity, options, scopes - "offline_access")
                .copy(warnings = listOf(Warning.OfflineAccessUnavailable))
        }
    }

    private suspend fun authorize(activity: Activity, options: SignInOptions, scopes: List<String>): Session {
        val metadata = client.metadata()
        val request = AuthorizationRequest(metadata.authorizationEndpoint, configuration, options, scopes)
        val callback = provider.authenticate(
            activity,
            request.url,
            request.redirectUri,
            options.ephemeralBrowsing ?: configuration.ephemeralBrowsing,
        )
        val code = request.code(callback, configuration.issuer)
        val response = client.exchange(code, request.pkce.verifier, request.redirectUri)
        val idToken = response.idToken ?: throw TokenException.InvalidResponse("no ID token: was openid granted?")
        val jwt = client.validateIdToken(idToken, request.nonce)
        val credentials = manager.makeCredentials(response, previous = null)
        withContext(io) { manager.save(credentials) }
        val user = jwt.user()
        mutableState.value = AuthState.SignedIn(user)
        return Session(user, credentials)
    }

    // Credentials

    /**
     * A valid access token with more than [minTtl] left, refreshed first if
     * needed. Safe to call from many places at once: concurrent callers share
     * one refresh (spec 64 §3.6, A2).
     */
    public suspend fun credentials(minTtl: Duration = 60.seconds): Credentials =
        withContext(io) { manager.credentials(minTtl) }

    /** Refreshes the access token now. */
    public suspend fun renew(): Credentials = withContext(io) { manager.renew() }

    /** Whether someone is signed in with credentials that are valid or renewable. */
    public suspend fun hasValidCredentials(): Boolean = withContext(io) { manager.hasValidCredentials() }

    /** The signed-in user, from the stored ID token, without a network call. */
    public suspend fun user(): User? = withContext(io) { storedUser() }

    private fun storedUser(): User? =
        runCatching { manager.stored()?.idToken?.let { Jwt(it).user() } }.getOrNull()

    // Sign-out

    /**
     * Signs out (spec 64 §3.8): revokes the refresh token, ends the browser
     * session when there is a shared one and an [activity] to open it from, and
     * clears the stored credentials.
     *
     * A public client cannot end its server session any other way. Without an
     * [activity] the browser session stays, so the next sign-in may be silent:
     * pass `SignInOptions(prompt = "login")` to show the page.
     */
    public suspend fun signOut(activity: Activity? = null) {
        val stored = withContext(io) { runCatching { manager.stored() }.getOrNull() }

        stored?.refreshToken?.let { token ->
            // Best effort: a token the server no longer knows is already dead.
            runCatching { client.revoke(token, "refresh_token") }
        }

        val endSession = runCatching { client.metadata().endSessionEndpoint }.getOrNull()
        if (activity != null && !configuration.ephemeralBrowsing && endSession != null) {
            val redirect = configuration.postLogoutRedirectUri ?: configuration.redirectUri
            val params = mutableListOf(
                "client_id" to configuration.clientId,
                "post_logout_redirect_uri" to redirect,
                "state" to Random.token(16),
            )
            stored?.idToken?.let { params += "id_token_hint" to it }
            // The user closing the page still signs them out here.
            runCatching { provider.authenticate(activity, Form.appendQuery(endSession, params), redirect, false) }
        }

        withContext(io) { manager.clear() }
        mutableState.value = AuthState.SignedOut
    }

    /** Forgets the stored credentials without contacting the issuer. */
    public suspend fun clear() {
        withContext(io) { manager.clear() }
        mutableState.value = AuthState.SignedOut
    }

    internal companion object {
        /** One store, and one refresh barrier, per issuer and app. */
        fun storeKey(configuration: Configuration): String = "${configuration.issuer}|${configuration.clientId}"
    }
}
