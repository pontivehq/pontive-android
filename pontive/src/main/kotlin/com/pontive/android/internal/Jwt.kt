package com.pontive.android.internal

import com.pontive.android.TokenException
import com.pontive.android.User
import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.RSAPublicKeySpec

/** A compact-serialized JWS (RFC 7515) holding a JWT (RFC 7519). */
internal class Jwt(token: String) {
    val alg: String
    val kid: String?
    val claims: JSONObject
    private val signingInput: ByteArray
    private val signature: ByteArray

    init {
        val parts = token.split('.')
        if (parts.size != 3) throw TokenException.InvalidIdToken("not a compact JWS")
        val header = parts[0].let(Base64Url::decode)
        val payload = parts[1].let(Base64Url::decode)
        signature = parts[2].let(Base64Url::decode) ?: throw TokenException.InvalidIdToken("malformed base64url")
        if (header == null || payload == null) throw TokenException.InvalidIdToken("malformed base64url")
        try {
            val headerJson = JSONObject(String(header, Charsets.UTF_8))
            alg = headerJson.optString("alg")
            kid = headerJson.optStringOrNull("kid")
            claims = JSONObject(String(payload, Charsets.UTF_8))
        } catch (e: Exception) {
            throw TokenException.InvalidIdToken("malformed JSON")
        }
        signingInput = "${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII)
    }

    val sub: String get() = claims.optString("sub")

    /** `aud` is a string or an array of strings (RFC 7519 §4.1.3). */
    val aud: List<String>
        get() = when (val value = claims.opt("aud")) {
            is String -> listOf(value)
            is JSONArray -> (0 until value.length()).mapNotNull { value.opt(it) as? String }
            else -> emptyList()
        }

    /**
     * Checks the ID token's claims (pontive-spec 64 §3.7): `iss`, `aud`, `azp`,
     * `exp`, `iat`, `sub` and, on sign-in, `nonce`. `at_hash` is not checked: the
     * platform does not emit it.
     */
    fun validateIdTokenClaims(issuer: String, clientId: String, nonce: String?, nowSeconds: Long, clockSkew: Long) {
        val iss = claims.optStringOrNull("iss")
        if (iss != issuer) throw TokenException.InvalidIdToken("iss is ${iss ?: "missing"}, expected $issuer")
        val audiences = aud
        if (clientId !in audiences) throw TokenException.InvalidIdToken("aud does not include $clientId")
        // With several audiences the authorized party must be this app (OIDC Core §3.1.3.7).
        if (audiences.size > 1 && claims.optStringOrNull("azp") != clientId) {
            throw TokenException.InvalidIdToken("azp is not $clientId")
        }
        if (!claims.has("exp")) throw TokenException.InvalidIdToken("exp is missing")
        if (claims.optLong("exp") + clockSkew <= nowSeconds) throw TokenException.InvalidIdToken("expired")
        if (claims.has("iat") && claims.optLong("iat") - clockSkew > nowSeconds) {
            throw TokenException.InvalidIdToken("issued in the future")
        }
        if (sub.isEmpty()) throw TokenException.InvalidIdToken("sub is missing")
        if (nonce != null && claims.optStringOrNull("nonce") != nonce) {
            throw TokenException.InvalidIdToken("nonce does not match this sign-in")
        }
    }

    /** Verifies the signature with the issuer's keys. Pontive signs RS256 with a `kid`; anything else is refused. */
    fun verifySignature(jwks: Jwks) {
        if (alg != "RS256") throw TokenException.InvalidIdToken("alg $alg is not RS256")
        val key = jwks.publicKey(kid) ?: throw TokenException.InvalidIdToken("no key for kid ${kid ?: "null"}")
        val ok = try {
            Signature.getInstance("SHA256withRSA").run {
                initVerify(key)
                update(signingInput)
                verify(signature)
            }
        } catch (_: Exception) {
            false
        }
        if (!ok) throw TokenException.InvalidIdToken("bad signature")
    }

    fun user(): User = User(
        id = sub,
        email = claims.optStringOrNull("email"),
        emailVerified = if (claims.has("email_verified")) claims.optBoolean("email_verified") else null,
        name = claims.optStringOrNull("name"),
        givenName = claims.optStringOrNull("given_name"),
        familyName = claims.optStringOrNull("family_name"),
        picture = claims.optStringOrNull("picture"),
        sessionId = claims.optStringOrNull("sid"),
    )
}

/** The issuer's JSON Web Key Set (RFC 7517). */
internal class Jwks(json: JSONObject) {
    private class Key(val kid: String?, val n: String, val e: String)

    private val keys: List<Key> = run {
        val array = json.optJSONArray("keys") ?: JSONArray()
        (0 until array.length()).mapNotNull { i ->
            val key = array.optJSONObject(i) ?: return@mapNotNull null
            val use = key.optStringOrNull("use")
            if (key.optString("kty") != "RSA" || (use != null && use != "sig")) return@mapNotNull null
            val n = key.optStringOrNull("n") ?: return@mapNotNull null
            val e = key.optStringOrNull("e") ?: return@mapNotNull null
            Key(key.optStringOrNull("kid"), n, e)
        }
    }

    /** The RSA signing key with this `kid`, or the only one when there is no `kid` and exactly one key. */
    fun publicKey(kid: String?): PublicKey? {
        val key = if (kid != null) keys.firstOrNull { it.kid == kid } else keys.singleOrNull()
        key ?: return null
        val n = Base64Url.decode(key.n) ?: return null
        val e = Base64Url.decode(key.e) ?: return null
        return try {
            KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(BigInteger(1, n), BigInteger(1, e)))
        } catch (_: Exception) {
            throw TokenException.InvalidIdToken("unusable RSA key")
        }
    }
}

/** A string member, or null when it is absent, JSON null or not a string. */
internal fun JSONObject.optStringOrNull(name: String): String? = opt(name) as? String
