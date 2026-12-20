package com.pontive.android

import com.pontive.android.internal.AuthorizationRequest
import com.pontive.android.internal.Base64Url
import com.pontive.android.internal.CredentialsJson
import com.pontive.android.internal.Form
import com.pontive.android.internal.Jwks
import com.pontive.android.internal.Jwt
import com.pontive.android.internal.Pkce
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class PrimitivesTest {
    private val issuer = MockIssuer()
    private val now = Instant.now().epochSecond

    @Test fun `S256 challenge matches RFC 7636 Appendix B`() {
        assertEquals(
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            Pkce.challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        )
    }

    @Test fun `a generated verifier is 43 URL-safe characters, and fresh each time`() {
        val a = Pkce()
        assertEquals(43, a.verifier.length)
        assertTrue(a.verifier.matches(Regex("[A-Za-z0-9_-]+")))
        assertNotEquals(a.verifier, Pkce().verifier)
        assertEquals("S256", a.method)
    }

    @Test fun `base64url round-trips and refuses an impossible length`() {
        val bytes = byteArrayOf(0xfb.toByte(), 0xff.toByte(), 0x00, 0x3e)
        assertEquals("-_8APg", Base64Url.encode(bytes))
        assertArrayEquals(bytes, Base64Url.decode("-_8APg"))
        assertNull(Base64Url.decode("abcde"))
    }

    @Test fun `form encoding escapes reserved characters, a space as percent-20`() {
        assertEquals("a=1%2B2&b=x%20y%26z~", Form.encode(mapOf("b" to "x y&z~", "a" to "1+2")))
        assertEquals(mapOf("a" to "1+2", "b" to "x y"), Form.decode("a=1%2B2&b=x+y&a=ignored"))
    }

    @Test fun `the authorization request carries every parameter the hosted page needs`() {
        val request = AuthorizationRequest(
            endpoint = "${issuer.issuer}/oauth2/authorize",
            configuration = issuer.configuration(),
            options = SignInOptions(
                loginHint = "ada+1@example.com", uiLocales = listOf("fr", "en"), prompt = "create",
                organizationId = "org_1", resource = "https://api.acme.com", additionalScopes = listOf("read", "email"),
            ),
        )
        val params = Form.decode(java.net.URI(request.url).rawQuery)
        assertEquals("code", params["response_type"])
        assertEquals("app_test", params["client_id"])
        assertEquals("com.example.app://auth", params["redirect_uri"])
        assertEquals("openid email profile offline_access read", params["scope"])
        assertEquals(request.state, params["state"])
        assertEquals(request.nonce, params["nonce"])
        assertEquals(request.pkce.challenge, params["code_challenge"])
        assertEquals("S256", params["code_challenge_method"])
        assertEquals("ada+1@example.com", params["login_hint"])
        assertEquals("fr en", params["ui_locales"])
        assertEquals("create", params["prompt"])
        assertEquals("org_1", params["organization_id"])
        assertEquals("https://api.acme.com", params["resource"])
        assertTrue("a + stays a +", "login_hint=ada%2B1%40example.com" in request.url)
    }

    @Test fun `openid is always asked for, and a trailing slash leaves the issuer`() {
        val configuration = Configuration("https://acme.auth.us.pontive.test/", "app_test", "com.example.app://auth", scopes = listOf("email"))
        assertEquals(listOf("openid", "email"), configuration.scopes)
        assertEquals("https://acme.auth.us.pontive.test", configuration.issuer)
    }

    @Test fun `an error's message is its own description`() {
        assertEquals("The user cancelled sign-in.", WebAuthException.UserCancelled().message)
        assertEquals("invalid_grant: expired", TokenException.OAuth("invalid_grant", "expired").message)
        assertEquals("The session ended. Sign in again.", CredentialsException.SessionExpired().message)
    }

    @Test fun `credentials survive their stored form, and print no token`() {
        val credentials = Credentials("at_1", "Bearer", "id_1", "rt_1", Instant.ofEpochMilli(1_800_000_000_000), listOf("openid", "offline_access"))
        assertEquals(credentials, CredentialsJson.decode(CredentialsJson.encode(credentials)))
        assertTrue(credentials.hasOfflineAccess)
        assertEquals("Bearer at_1", credentials.authorizationHeader)
        assertTrue("at_1" !in credentials.toString() && "rt_1" !in credentials.toString())
    }

    // The redirect

    private fun request() = AuthorizationRequest("${issuer.issuer}/oauth2/authorize", issuer.configuration(), SignInOptions())

    @Test fun `a matching state and issuer yield the code`() {
        val r = request()
        assertEquals("c_1", r.code("com.example.app://auth?code=c_1&state=${r.state}&iss=${issuer.issuer}", issuer.issuer))
    }

    @Test fun `another sign-in's state is refused`() {
        val r = request()
        assertThrows(WebAuthException.StateMismatch::class.java) {
            r.code("com.example.app://auth?code=c_1&state=other&iss=${issuer.issuer}", issuer.issuer)
        }
    }

    @Test fun `a redirect from another issuer is refused (RFC 9207), and so is a missing iss`() {
        val r = request()
        val e = assertThrows(WebAuthException.IssuerMismatch::class.java) {
            r.code("com.example.app://auth?code=c_1&state=${r.state}&iss=https://evil.test", issuer.issuer)
        }
        assertEquals("https://evil.test", e.received)
        assertThrows(WebAuthException.IssuerMismatch::class.java) {
            r.code("com.example.app://auth?code=c_1&state=${r.state}", issuer.issuer)
        }
    }

    @Test fun `an OAuth error on the redirect is reported as such`() {
        val r = request()
        val e = assertThrows(WebAuthException.Authorization::class.java) {
            r.code("com.example.app://auth?error=access_denied&error_description=No+thanks&state=${r.state}&iss=${issuer.issuer}", issuer.issuer)
        }
        assertEquals("access_denied", e.code)
        assertEquals("No thanks", e.description)
    }

    // ID tokens

    private fun validate(token: String, nonce: String? = "n_1", jwks: Jwks = Jwks(issuer.key.jwks)) {
        val jwt = Jwt(token)
        jwt.verifySignature(jwks)
        jwt.validateIdTokenClaims(issuer.issuer, "app_test", nonce, now, 60)
    }

    private fun refused(token: String, nonce: String? = "n_1"): String =
        assertThrows(TokenException.InvalidIdToken::class.java) { validate(token, nonce) }.why

    @Test fun `a good token passes, without at_hash (the platform does not emit it)`() {
        validate(issuer.idToken(nonce = "n_1"))
        val user = Jwt(issuer.idToken(nonce = "n_1", extra = mapOf("sid" to "ses_1"))).user()
        assertEquals("user_1", user.id)
        assertEquals("ada@example.com", user.email)
        assertEquals(true, user.emailVerified)
        assertEquals("ses_1", user.sessionId)
    }

    @Test fun `a tampered payload fails the signature`() {
        val parts = issuer.idToken(nonce = "n_1").split('.')
        val forged = JSONObject(String(Base64Url.decode(parts[1])!!)).put("sub", "user_2")
        assertEquals("bad signature", refused("${parts[0]}.${Base64Url.encode(forged.toString().toByteArray())}.${parts[2]}"))
    }

    @Test fun `a token signed by another key fails`() {
        assertEquals("bad signature", refused(issuer.idToken(nonce = "n_1", signer = TestKey(issuer.key.kid))))
        assertTrue(refused(issuer.idToken(nonce = "n_1", kid = "other")).startsWith("no key for kid"))
    }

    @Test fun `alg none and HS256 are refused`() {
        val claims = JSONObject(String(Base64Url.decode(issuer.idToken(nonce = "n_1").split('.')[1])!!))
        for (alg in listOf("none", "HS256")) {
            val header = Base64Url.encode("""{"alg":"$alg","kid":"key_1"}""".toByteArray())
            assertEquals("alg $alg is not RS256", refused("$header.${Base64Url.encode(claims.toString().toByteArray())}.c2ln"))
        }
    }

    @Test fun `wrong issuer, audience, expiry or nonce are each refused`() {
        assertTrue(refused(issuer.idToken(nonce = "n_1", iss = "https://evil.test")).startsWith("iss is https://evil.test"))
        assertEquals("aud does not include app_test", refused(issuer.idToken(nonce = "n_1", aud = listOf("app_other"))))
        assertEquals("expired", refused(issuer.idToken(nonce = "n_1", exp = Instant.now().minusSeconds(3600))))
        assertEquals("nonce does not match this sign-in", refused(issuer.idToken(nonce = "n_2")))
    }

    @Test fun `with several audiences, azp must be this app`() {
        assertEquals("azp is not app_test", refused(issuer.idToken(nonce = "n_1", aud = listOf("app_test", "api_1"))))
        validate(issuer.idToken(nonce = "n_1", aud = listOf("app_test", "api_1"), extra = mapOf("azp" to "app_test")))
    }

    @Test fun `expiry within the clock-skew leeway still passes`() {
        validate(issuer.idToken(nonce = "n_1", exp = Instant.now().minusSeconds(30)))
    }
}
