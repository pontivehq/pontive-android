package com.pontive.android.internal

import com.pontive.android.Configuration
import com.pontive.android.TokenException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException

/** The issuer's discovery document, the fields the SDK uses. */
internal class ProviderMetadata(
    val issuer: String,
    val authorizationEndpoint: String,
    val tokenEndpoint: String,
    val jwksUri: String,
    val revocationEndpoint: String?,
    val endSessionEndpoint: String?,
)

/** A token endpoint answer (RFC 6749 §5.1). */
internal class TokenResponse(
    val accessToken: String,
    val tokenType: String,
    val expiresIn: Long?,
    val refreshToken: String?,
    val idToken: String?,
    val scope: String?,
)

/**
 * Talks to one Pontive issuer: discovery, JWKS, the token and revocation
 * endpoints. A public client: no secret is ever sent.
 */
internal class OidcClient(
    private val configuration: Configuration,
    private val transport: Transport,
    private val nowSeconds: () -> Long,
) {
    private val lock = Mutex()
    private var metadataCache: ProviderMetadata? = null
    private var jwksCache: Pair<Jwks, Long>? = null

    /** JWKS responses carry `max-age=600`. */
    private val jwksTtlSeconds = 600L

    suspend fun metadata(): ProviderMetadata = lock.withLock {
        metadataCache ?: run {
            val json = getJson("${configuration.issuer}/.well-known/openid-configuration")
            fun required(name: String) = json.optStringOrNull(name)
                ?: throw TokenException.InvalidResponse("discovery has no $name")
            val metadata = ProviderMetadata(
                issuer = required("issuer"),
                authorizationEndpoint = required("authorization_endpoint"),
                tokenEndpoint = required("token_endpoint"),
                jwksUri = required("jwks_uri"),
                revocationEndpoint = json.optStringOrNull("revocation_endpoint"),
                endSessionEndpoint = json.optStringOrNull("end_session_endpoint"),
            )
            // The document must describe this issuer (OIDC Discovery §4.3).
            if (metadata.issuer != configuration.issuer) {
                throw TokenException.InvalidResponse("discovery is for ${metadata.issuer}, not ${configuration.issuer}")
            }
            metadata.also { metadataCache = it }
        }
    }

    /**
     * The JWKS, refetched after its TTL or with [forceRefresh] (a token named a
     * `kid` the cached set does not have: the keys rotated).
     */
    private suspend fun jwks(forceRefresh: Boolean): Jwks {
        val now = nowSeconds()
        jwksCache?.let { (keys, fetchedAt) -> if (!forceRefresh && now - fetchedAt < jwksTtlSeconds) return keys }
        val keys = Jwks(getJson(metadata().jwksUri))
        jwksCache = keys to now
        return keys
    }

    /** Validates an ID token's signature and claims, refetching the JWKS once when its `kid` is unknown. */
    suspend fun validateIdToken(idToken: String, nonce: String?): Jwt {
        val jwt = Jwt(idToken)
        try {
            jwt.verifySignature(jwks(forceRefresh = false))
        } catch (e: TokenException.InvalidIdToken) {
            if (!e.why.startsWith("no key for kid")) throw e
            jwt.verifySignature(jwks(forceRefresh = true))
        }
        jwt.validateIdTokenClaims(
            issuer = configuration.issuer,
            clientId = configuration.clientId,
            nonce = nonce,
            nowSeconds = nowSeconds(),
            clockSkew = configuration.clockSkewSeconds,
        )
        return jwt
    }

    /** Redeems an authorization code (RFC 6749 §4.1.3 with RFC 7636). */
    suspend fun exchange(code: String, verifier: String, redirectUri: String): TokenResponse =
        postToken(
            mapOf(
                "grant_type" to "authorization_code",
                "code" to code,
                "code_verifier" to verifier,
                "redirect_uri" to redirectUri,
                "client_id" to configuration.clientId,
            ),
        )

    /** Spends a refresh token (RFC 6749 §6). Pontive always rotates it, so the response carries the next one. */
    suspend fun refresh(refreshToken: String): TokenResponse =
        postToken(
            mapOf(
                "grant_type" to "refresh_token",
                "refresh_token" to refreshToken,
                "client_id" to configuration.clientId,
            ),
        )

    /** Revokes a token (RFC 7009): 200 even for a token already dead. */
    suspend fun revoke(token: String, hint: String) {
        val endpoint = metadata().revocationEndpoint ?: return
        val response = send(formRequest(endpoint, mapOf("token" to token, "token_type_hint" to hint, "client_id" to configuration.clientId)))
        if (response.status !in 200..299) throw oauthError(response)
    }

    private suspend fun postToken(form: Map<String, String>): TokenResponse {
        val response = send(formRequest(metadata().tokenEndpoint, form))
        if (response.status !in 200..299) throw oauthError(response)
        val json = parse(response.body, "token endpoint")
        return TokenResponse(
            accessToken = json.optStringOrNull("access_token")
                ?: throw TokenException.InvalidResponse("token endpoint: no access_token"),
            tokenType = json.optStringOrNull("token_type") ?: "Bearer",
            expiresIn = if (json.has("expires_in")) json.optLong("expires_in") else null,
            refreshToken = json.optStringOrNull("refresh_token"),
            idToken = json.optStringOrNull("id_token"),
            scope = json.optStringOrNull("scope"),
        )
    }

    private fun formRequest(url: String, form: Map<String, String>) = HttpRequest(
        method = "POST",
        url = url,
        headers = mapOf("Content-Type" to "application/x-www-form-urlencoded", "Accept" to "application/json"),
        body = Form.encode(form),
    )

    private suspend fun getJson(url: String): JSONObject {
        val response = send(HttpRequest("GET", url, mapOf("Accept" to "application/json")))
        if (response.status !in 200..299) throw TokenException.InvalidResponse("$url answered ${response.status}")
        return parse(response.body, url)
    }

    private suspend fun send(request: HttpRequest): HttpResponse = try {
        transport.send(request)
    } catch (e: IOException) {
        throw TokenException.Network(e.message ?: e.javaClass.simpleName, e)
    }

    private fun parse(body: String, what: String): JSONObject = try {
        JSONObject(body)
    } catch (e: JSONException) {
        throw TokenException.InvalidResponse("$what: not JSON")
    }

    private fun oauthError(response: HttpResponse): TokenException {
        val json = try {
            JSONObject(response.body)
        } catch (_: JSONException) {
            null
        }
        json?.optStringOrNull("error")?.let { return TokenException.OAuth(it, json.optStringOrNull("error_description")) }
        // A 5xx with no OAuth body is the server's trouble, worth a retry.
        if (response.status >= 500) return TokenException.OAuth("server_error", "HTTP ${response.status}")
        return TokenException.InvalidResponse("HTTP ${response.status}")
    }
}
