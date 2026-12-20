package com.pontive.android

import java.time.Instant
import kotlin.time.Duration

/** The tokens of one signed-in user, as stored on the device. */
public data class Credentials(
    public val accessToken: String,
    public val tokenType: String = "Bearer",
    /** The ID token the credentials were issued with, or the last refresh's. */
    public val idToken: String?,
    /** With `offline_access` it outlives the browser session (pontive-spec 64 §3.5). */
    public val refreshToken: String?,
    /** When the access token expires. */
    public val expiresAt: Instant,
    /** The scopes granted, which may be fewer than asked for. */
    public val scope: List<String>,
) {
    /** Whether the access token has more than [minTtl] left. */
    public fun isValid(minTtl: Duration = Duration.ZERO, now: Instant = Instant.now()): Boolean =
        expiresAt.toEpochMilli() - now.toEpochMilli() > minTtl.inWholeMilliseconds

    /** Whether the grant includes offline access (a refresh token not bound to the browser session). */
    public val hasOfflineAccess: Boolean get() = "offline_access" in scope

    /** The `Authorization` header value for a call to your API. */
    public val authorizationHeader: String get() = "$tokenType $accessToken"

    override fun toString(): String = "Credentials(tokenType=$tokenType, expiresAt=$expiresAt, scope=$scope)"
}

/** Who is signed in, read from the validated ID token. */
public data class User(
    /** The user's id (`user_…`). */
    public val id: String,
    public val email: String?,
    public val emailVerified: Boolean?,
    public val name: String?,
    public val givenName: String?,
    public val familyName: String?,
    public val picture: String?,
    /** The session the ID token was issued in, when it is session-bound. */
    public val sessionId: String?,
)

/** Something that went less well than asked during a sign-in, without failing it. */
public enum class Warning {
    /**
     * The app is not offline-capable, so sign-in fell back to a session-bound
     * refresh token, which ends after the session's idle timeout (spec 64 §3.5, A7).
     */
    OfflineAccessUnavailable,
}

/** The result of a sign-in: who signed in, and their credentials. */
public data class Session(
    public val user: User,
    public val credentials: Credentials,
    public val warnings: List<Warning> = emptyList(),
)

/** Whether someone is signed in, as [Pontive.state] reports it. */
public sealed interface AuthState {
    /** The stored session is still being read, just after the app starts. */
    public data object Loading : AuthState

    public data object SignedOut : AuthState

    public data class SignedIn(public val user: User) : AuthState
}
