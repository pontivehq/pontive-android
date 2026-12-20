package com.pontive.android.internal

import com.pontive.android.Configuration
import com.pontive.android.SignInOptions
import com.pontive.android.WebAuthException
import java.net.URI

/** One sign-in in flight: what was sent, kept to check what comes back (pontive-spec 64 §3.3). */
internal class AuthorizationRequest(
    endpoint: String,
    configuration: Configuration,
    options: SignInOptions,
    scopes: List<String> = configuration.scopes,
    val state: String = Random.token(),
    val nonce: String = Random.token(),
    val pkce: Pkce = Pkce(),
) {
    val redirectUri: String = configuration.redirectUri
    val scopes: List<String> = scopes + options.additionalScopes.filter { it !in scopes }
    val url: String

    init {
        val params = mutableListOf(
            "response_type" to "code",
            "client_id" to configuration.clientId,
            "redirect_uri" to configuration.redirectUri,
            "scope" to this.scopes.joinToString(" "),
            "state" to state,
            "nonce" to nonce,
            "code_challenge" to pkce.challenge,
            "code_challenge_method" to pkce.method,
        )
        options.loginHint?.let { params += "login_hint" to it }
        if (options.uiLocales.isNotEmpty()) params += "ui_locales" to options.uiLocales.joinToString(" ")
        options.prompt?.let { params += "prompt" to it }
        options.organizationId?.let { params += "organization_id" to it }
        options.resource?.let { params += "resource" to it }
        url = Form.appendQuery(endpoint, params)
    }

    /**
     * Reads the redirect the browser came back with: the code, after checking it
     * is this sign-in's (`state`) and from this issuer (`iss`, RFC 9207, which
     * Pontive always sends).
     */
    fun code(callback: String, issuer: String): String {
        val query = try {
            URI(callback).rawQuery
        } catch (_: Exception) {
            throw WebAuthException.MissingCode()
        }
        val params = Form.decode(query)
        if (params["state"] != state) throw WebAuthException.StateMismatch()
        val iss = params["iss"]
        if (iss != issuer) throw WebAuthException.IssuerMismatch(issuer, iss)
        params["error"]?.let { throw WebAuthException.Authorization(it, params["error_description"]) }
        return params["code"]?.takeIf { it.isNotEmpty() } ?: throw WebAuthException.MissingCode()
    }
}
