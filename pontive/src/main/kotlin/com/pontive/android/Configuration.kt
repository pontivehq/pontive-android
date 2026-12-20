package com.pontive.android

import android.content.Context

/**
 * How the SDK talks to a Pontive instance (pontive-spec 64 §7.2).
 *
 * The values are what the dashboard shows for a native app: the instance's
 * issuer, the app's client id and the redirect URI registered on the app,
 * `<package name>://auth` (§7.4).
 */
public class Configuration(
    issuer: String,
    /** The native app's client id (`app_…`). */
    public val clientId: String,
    /** The redirect URI registered on the app, such as `com.acme.app://auth`. */
    public val redirectUri: String,
    /** Where the browser returns after sign-out. The redirect URI when null. */
    public val postLogoutRedirectUri: String? = null,
    scopes: List<String> = DEFAULT_SCOPES,
    /**
     * An ephemeral browser session shares no cookies with the browser: no
     * single sign-on with it (spec 64 D4: off by default). Used where the
     * browser supports it.
     */
    public val ephemeralBrowsing: Boolean = false,
    /** Seconds of clock skew tolerated when checking token times. */
    public val clockSkewSeconds: Long = 60,
) {
    /** The instance's issuer, such as `https://acme.auth.us.pontive.com`, without a trailing slash. */
    public val issuer: String = issuer.trimEnd('/')

    /**
     * The scopes to ask for. `openid` is always among them: without it there is
     * no ID token to validate. `offline_access` gives a refresh token that is
     * not bound to the browser session (§3.5).
     */
    public val scopes: List<String> = if ("openid" in scopes) scopes else listOf("openid") + scopes

    public companion object {
        public val DEFAULT_SCOPES: List<String> = listOf("openid", "email", "profile", "offline_access")

        /**
         * Reads the string resources `pontive_issuer`, `pontive_client_id` and
         * `pontive_redirect_uri` the app sets in its `res/values`: Android's
         * counterpart of iOS's Pontive.plist.
         */
        @JvmStatic
        public fun fromResources(context: Context): Configuration {
            fun value(id: Int, name: String): String = context.getString(id).trim().ifEmpty {
                throw ConfigurationException("Set the string resource $name in the app's res/values.")
            }
            return Configuration(
                issuer = value(R.string.pontive_issuer, "pontive_issuer"),
                clientId = value(R.string.pontive_client_id, "pontive_client_id"),
                redirectUri = value(R.string.pontive_redirect_uri, "pontive_redirect_uri"),
            )
        }
    }
}
