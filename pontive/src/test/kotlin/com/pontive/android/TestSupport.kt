package com.pontive.android

import android.app.Activity
import com.pontive.android.internal.Base64Url
import com.pontive.android.internal.Form
import com.pontive.android.internal.HttpResponse
import com.pontive.android.internal.Transport
import com.pontive.android.internal.WebAuthProvider
import kotlinx.coroutines.Dispatchers
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.math.BigInteger
import java.net.URI
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.time.Instant
import java.util.Collections

/** An RSA key that signs ID tokens and publishes itself as a JWKS. */
class TestKey(val kid: String = "key_1") {
    private val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    fun sign(claims: JSONObject, kid: String? = this.kid, alg: String = "RS256"): String {
        val header = JSONObject().put("alg", alg).put("typ", "JWT").apply { kid?.let { put("kid", it) } }
        val input = "${b64(header.toString())}.${b64(claims.toString())}"
        val signature = Signature.getInstance("SHA256withRSA").run {
            initSign(pair.private as RSAPrivateKey)
            update(input.toByteArray())
            sign()
        }
        return "$input.${Base64Url.encode(signature)}"
    }

    val jwks: JSONObject
        get() {
            val key = pair.public as RSAPublicKey
            return JSONObject().put(
                "keys",
                JSONArray().put(
                    JSONObject().put("kty", "RSA").put("kid", kid).put("use", "sig").put("alg", "RS256")
                        .put("n", Base64Url.encode(unsigned(key.modulus)))
                        .put("e", Base64Url.encode(unsigned(key.publicExponent))),
                ),
            )
        }

    private fun b64(s: String) = Base64Url.encode(s.toByteArray())

    private fun unsigned(n: BigInteger): ByteArray = n.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
}

/** A Pontive issuer answering in memory, recording what it was asked. */
internal class MockIssuer(val key: TestKey = TestKey()) {
    val issuer = "https://acme.auth.us.pontive.test"

    data class Request(val method: String, val path: String, val form: Map<String, String>)

    private val handlers = Collections.synchronizedMap(HashMap<String, suspend (Map<String, String>) -> Pair<Int, String>>())
    val requests: MutableList<Request> = Collections.synchronizedList(mutableListOf())

    fun requests(path: String): List<Request> = synchronized(requests) { requests.filter { it.path == path } }

    init {
        on("/.well-known/openid-configuration") {
            200 to JSONObject()
                .put("issuer", issuer)
                .put("authorization_endpoint", "$issuer/oauth2/authorize")
                .put("token_endpoint", "$issuer/oauth2/token")
                .put("jwks_uri", "$issuer/oauth2/jwks.json")
                .put("revocation_endpoint", "$issuer/oauth2/revoke")
                .put("end_session_endpoint", "$issuer/oauth2/logout")
                .toString()
        }
        on("/oauth2/jwks.json") { 200 to key.jwks.toString() }
        on("/oauth2/revoke") { 200 to "{}" }
    }

    fun on(path: String, handler: suspend (Map<String, String>) -> Pair<Int, String>) {
        handlers[path] = handler
    }

    val transport = Transport { request ->
        val uri = URI(request.url)
        if (uri.host != URI(issuer).host) throw IOException("cannot find host ${uri.host}")
        val form = Form.decode(request.body)
        requests += Request(request.method, uri.path, form)
        val handler = handlers[uri.path]
        val (status, body) = handler?.invoke(form) ?: (404 to """{"error":"not_found"}""")
        HttpResponse(status, body)
    }

    fun configuration(scopes: List<String> = Configuration.DEFAULT_SCOPES, ephemeral: Boolean = false) =
        Configuration(
            issuer = issuer,
            clientId = "app_test",
            redirectUri = "com.example.app://auth",
            scopes = scopes,
            ephemeralBrowsing = ephemeral,
        )

    fun idToken(
        sub: String = "user_1",
        nonce: String? = null,
        aud: List<String> = listOf("app_test"),
        iss: String = issuer,
        exp: Instant = Instant.now().plusSeconds(3600),
        extra: Map<String, Any> = emptyMap(),
        kid: String? = key.kid,
        signer: TestKey = key,
    ): String {
        val claims = JSONObject()
            .put("iss", iss).put("sub", sub)
            .put("aud", if (aud.size == 1) aud[0] else JSONArray(aud))
            .put("exp", exp.epochSecond).put("iat", Instant.now().epochSecond)
            .put("email", "ada@example.com").put("email_verified", true).put("name", "Ada Lovelace")
        nonce?.let { claims.put("nonce", it) }
        extra.forEach { (k, v) -> claims.put(k, v) }
        return signer.sign(claims, kid)
    }

    fun tokenJson(
        accessToken: String = "at_1",
        refreshToken: String? = "rt_1",
        idToken: String? = null,
        expiresIn: Long = 900,
        scope: String = "openid email profile offline_access",
    ): String = JSONObject()
        .put("access_token", accessToken).put("token_type", "Bearer")
        .put("expires_in", expiresIn).put("scope", scope)
        .apply { refreshToken?.let { put("refresh_token", it) } }
        .apply { idToken?.let { put("id_token", it) } }
        .toString()

    /**
     * A Pontive over this issuer, [store] and [browser], its I/O inline and its
     * back-off instant.
     */
    fun pontive(
        store: CredentialsStore = MemoryStore(),
        browser: FakeBrowser = FakeBrowser(),
        configuration: Configuration = configuration(),
        now: () -> Instant = Instant::now,
    ) = Pontive(configuration, store, transport, browser, Dispatchers.Unconfined, now) {}
}

/** Credentials in memory. */
class MemoryStore(var credentials: Credentials? = null) : CredentialsStore {
    var saves = 0

    @Synchronized override fun load(): Credentials? = credentials

    @Synchronized override fun save(credentials: Credentials) {
        saves++
        this.credentials = credentials
    }

    @Synchronized override fun delete() {
        credentials = null
    }
}

/** A scripted browser: each sign-in takes the next outcome. */
internal class FakeBrowser(vararg outcomes: Outcome) : WebAuthProvider {
    sealed interface Outcome {
        /** Comes back with a code, as the hosted page would after a sign-in. */
        data object Code : Outcome

        /** Comes back with an OAuth error. */
        data class Error(val code: String) : Outcome

        /** The user closes the page. */
        data object Cancel : Outcome

        /** Comes back with this redirect, whatever was asked. */
        data class Custom(val redirect: (params: Map<String, String>) -> String) : Outcome
    }

    private val outcomes = ArrayDeque(outcomes.toList())
    val opened: MutableList<String> = Collections.synchronizedList(mutableListOf())

    override suspend fun authenticate(activity: Activity, url: String, redirectUri: String, ephemeral: Boolean): String {
        opened += url
        val outcome = synchronized(outcomes) { outcomes.removeFirstOrNull() } ?: Outcome.Cancel
        val params = Form.decode(URI(url).rawQuery)
        val issuer = URI(url).let { "${it.scheme}://${it.host}" }
        return when (outcome) {
            Outcome.Code -> "$redirectUri?code=code_1&state=${params["state"]}&iss=$issuer"
            is Outcome.Error -> "$redirectUri?error=${outcome.code}&state=${params["state"]}&iss=$issuer"
            Outcome.Cancel -> throw WebAuthException.UserCancelled()
            is Outcome.Custom -> outcome.redirect(params)
        }
    }

    /** The query of the [index]th page opened. */
    fun params(index: Int): Map<String, String> = Form.decode(URI(opened[index]).rawQuery)
}

/** An activity for the calls that need one; the fake browser never touches it. */
val testActivity = Activity()
