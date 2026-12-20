package com.pontive.android

/** Every error the SDK throws is a [PontiveException] (pontive-spec 64 §7.6). Its message can be shown. */
public sealed class PontiveException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** The configuration is incomplete or does not fit the app. */
public class ConfigurationException(message: String) : PontiveException(message)

/** The browser leg of sign-in or sign-out. */
public sealed class WebAuthException(message: String, cause: Throwable? = null) : PontiveException(message, cause) {
    /** The user closed the sign-in page. Apps usually ignore this one. */
    public class UserCancelled : WebAuthException("The user cancelled sign-in.")

    /** No browser on the device can open the sign-in page. */
    public class BrowserNotAvailable : WebAuthException("No browser is available to open the sign-in page.")

    /** The redirect came back without the `state` this sign-in sent: it is not ours to finish. */
    public class StateMismatch : WebAuthException("The sign-in response does not belong to this sign-in.")

    /** The redirect named an issuer other than the configured one (RFC 9207). */
    public class IssuerMismatch(public val expected: String, public val received: String?) :
        WebAuthException("The sign-in response came from ${received ?: "no issuer"}, not $expected.")

    /** The authorization server answered with an OAuth error on the redirect. */
    public class Authorization(public val code: String, public val description: String?) :
        WebAuthException(description?.let { "$code: $it" } ?: code)

    /** The redirect carried no authorization code. */
    public class MissingCode : WebAuthException("The sign-in response carried no authorization code.")

    /** The sign-in page could not be shown, or the browser failed to return a result. */
    public class Failed(why: String, cause: Throwable? = null) :
        WebAuthException("The sign-in page could not be shown: $why", cause)
}

/** The token endpoint and the tokens it returned. */
public sealed class TokenException(message: String, cause: Throwable? = null) : PontiveException(message, cause) {
    /** The token endpoint answered with an OAuth error (RFC 6749 §5.2). */
    public class OAuth(public val code: String, public val description: String?) :
        TokenException(description?.let { "$code: $it" } ?: code)

    /** The issuer answered with something that is not what was asked for. */
    public class InvalidResponse(why: String) : TokenException("Unexpected response from the issuer: $why")

    /** The ID token failed validation (spec 64 §3.7). */
    public class InvalidIdToken(public val why: String) : TokenException("The ID token is not valid: $why")

    /** A transport failure talking to the issuer. */
    public class Network(why: String, cause: Throwable? = null) :
        TokenException("Could not reach the issuer: $why", cause)

    /** Whether retrying the same request may succeed: transport failures and server errors. */
    internal val isTransient: Boolean
        get() = this is Network || (this is OAuth && (code == "temporarily_unavailable" || code == "server_error"))
}

/** The stored credentials. */
public sealed class CredentialsException(message: String, cause: Throwable? = null) : PontiveException(message, cause) {
    /** Nobody is signed in. */
    public class NoCredentials : CredentialsException("No one is signed in.")

    /** The access token expired and there is no refresh token to renew it. */
    public class NoRefreshToken : CredentialsException("The session expired and cannot be renewed.")

    /**
     * The refresh token was refused: the session ended, was revoked, or the
     * token was already rotated. The user must sign in again.
     */
    public class SessionExpired : CredentialsException("The session ended. Sign in again.")

    /** Reading or writing the stored credentials failed. */
    public class Storage(why: String, cause: Throwable? = null) :
        CredentialsException("The credentials could not be stored: $why", cause)
}
