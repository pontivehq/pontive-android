package com.pontive.android.internal

import com.pontive.android.Credentials
import com.pontive.android.CredentialsException
import com.pontive.android.CredentialsStore
import com.pontive.android.TokenException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.time.Instant
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * One refresh per stored session, process-wide.
 *
 * Pontive always rotates refresh tokens and detects reuse: spending a retired
 * token outside a 30-second grace revokes the whole family. Two refreshes
 * racing with the same token, from two callers or from two `Pontive` instances
 * over the same store, would end the session. So every refresh for a store key
 * goes through this barrier, and concurrent callers share the one in flight
 * (pontive-spec 64 §3.6, §7.5, A2).
 *
 * The refresh runs in the barrier's own scope, not the caller's: a caller
 * cancelled mid-refresh must not drop the rotated token the server has already
 * issued, or the next refresh would spend a retired one.
 */
internal object RefreshBarrier {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Mutex()
    private val inFlight = HashMap<String, Deferred<Credentials>>()

    suspend fun run(key: String, operation: suspend () -> Credentials): Credentials {
        val deferred = lock.withLock {
            inFlight[key] ?: scope.async {
                try {
                    operation()
                } finally {
                    lock.withLock { inFlight.remove(key) }
                }
            }.also { inFlight[key] = it }
        }
        return deferred.await()
    }
}

/** Keeps the signed-in user's credentials and hands out a valid access token, refreshing it when needed. */
internal class CredentialsManager(
    private val client: OidcClient,
    private val store: CredentialsStore,
    private val storeKey: String,
    private val now: () -> Instant,
    private val sleep: suspend (Duration) -> Unit = { delay(it) },
    private val onSignedOut: () -> Unit = {},
) {
    /** Back-off between attempts at a refresh that failed transiently. */
    private val retryDelays = listOf(500.milliseconds, 1.seconds, 2.seconds)

    fun stored(): Credentials? = store.load()

    fun save(credentials: Credentials) = store.save(credentials)

    fun clear() = store.delete()

    /** Whether there are credentials that are valid now or can be renewed. */
    fun hasValidCredentials(): Boolean {
        val credentials = store.load() ?: return false
        return credentials.isValid(now = now()) || credentials.refreshToken != null
    }

    /** A valid access token with more than [minTtl] left, refreshed if not. */
    suspend fun credentials(minTtl: Duration): Credentials {
        val current = store.load() ?: throw CredentialsException.NoCredentials()
        if (current.isValid(minTtl, now())) return current
        if (current.refreshToken == null) throw CredentialsException.NoRefreshToken()
        return renew(minTtl)
    }

    /** Refreshes now, whatever the access token's age, unless another caller just did ([minTtl] > 0). */
    suspend fun renew(minTtl: Duration = Duration.ZERO): Credentials = RefreshBarrier.run(storeKey) {
        // Another caller may have refreshed while this one waited its turn:
        // read again, and spend the token only if it is still needed.
        val current = store.load() ?: throw CredentialsException.NoCredentials()
        if (minTtl > Duration.ZERO && current.isValid(minTtl, now())) return@run current
        val refreshToken = current.refreshToken ?: throw CredentialsException.NoRefreshToken()
        val response = refreshWithRetry(refreshToken)
        // On refresh there is no nonce to compare (OIDC Core §12.2).
        response.idToken?.let { client.validateIdToken(it, nonce = null) }
        makeCredentials(response, previous = current).also(store::save)
    }

    private suspend fun refreshWithRetry(refreshToken: String): TokenResponse {
        var attempt = 0
        while (true) {
            try {
                return client.refresh(refreshToken)
            } catch (e: TokenException) {
                if (e is TokenException.OAuth && e.code == "invalid_grant") {
                    // The session ended, was revoked, or the token was already
                    // rotated: nothing to renew. Forget it and report signed out.
                    runCatching { store.delete() }
                    onSignedOut()
                    throw CredentialsException.SessionExpired()
                }
                if (!e.isTransient || attempt >= retryDelays.size) throw e
                sleep(retryDelays[attempt++])
            }
        }
    }

    /**
     * Credentials from a token response whose ID token the caller validated. A
     * refresh may omit the ID token or the refresh token: keep the previous ones then.
     */
    fun makeCredentials(response: TokenResponse, previous: Credentials?): Credentials = Credentials(
        accessToken = response.accessToken,
        tokenType = response.tokenType,
        idToken = response.idToken ?: previous?.idToken,
        refreshToken = response.refreshToken ?: previous?.refreshToken,
        expiresAt = now().plusSeconds(response.expiresIn ?: 900),
        scope = response.scope?.split(' ')?.filter { it.isNotEmpty() } ?: previous?.scope ?: emptyList(),
    )
}
