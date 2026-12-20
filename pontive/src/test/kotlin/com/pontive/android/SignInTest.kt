package com.pontive.android

import com.pontive.android.internal.Pkce
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SignInTest {
    private val issuer = MockIssuer()

    /** A token endpoint that answers a code with an ID token carrying the sign-in's nonce. */
    private fun answersCode(browser: FakeBrowser, scope: String = "openid email profile offline_access") {
        issuer.on("/oauth2/token") { form ->
            if (form["grant_type"] != "authorization_code") return@on 400 to """{"error":"unsupported_grant_type"}"""
            val nonce = browser.params(browser.opened.size - 1)["nonce"]
            200 to issuer.tokenJson(idToken = issuer.idToken(nonce = nonce), scope = scope)
        }
    }

    @Test fun `signs in through the hosted page - code + PKCE, ID token validated, credentials stored (A1)`() = runBlocking<Unit> {
        val browser = FakeBrowser(FakeBrowser.Outcome.Code)
        val store = MemoryStore()
        answersCode(browser)
        val pontive = issuer.pontive(store, browser)

        val session = pontive.signIn(testActivity)

        assertEquals("user_1", session.user.id)
        assertEquals("at_1", session.credentials.accessToken)
        assertTrue(session.warnings.isEmpty())
        assertEquals(session.credentials, store.credentials)
        assertEquals(AuthState.SignedIn(session.user), pontive.state.value)

        val sent = browser.params(0)
        assertTrue(browser.opened[0].startsWith("${issuer.issuer}/oauth2/authorize?"))
        val form = issuer.requests("/oauth2/token").single().form
        assertEquals("authorization_code", form["grant_type"])
        assertEquals("code_1", form["code"])
        assertEquals("com.example.app://auth", form["redirect_uri"])
        assertEquals("app_test", form["client_id"])
        assertEquals(sent["code_challenge"], Pkce.challenge(form["code_verifier"]!!))
        assertNull("a public client sends no secret", form["client_secret"])
    }

    @Test fun `the user closing the page is UserCancelled, and nothing is stored (A6)`() = runBlocking<Unit> {
        val store = MemoryStore()
        assertThrows(WebAuthException.UserCancelled::class.java) {
            runBlocking { issuer.pontive(store, FakeBrowser(FakeBrowser.Outcome.Cancel)).signIn(testActivity) }
        }
        assertNull(store.credentials)
        assertTrue(issuer.requests("/oauth2/token").isEmpty())
    }

    @Test fun `a redirect carrying another sign-in's state is not redeemed`() = runBlocking<Unit> {
        val browser = FakeBrowser(FakeBrowser.Outcome.Custom { "com.example.app://auth?code=c_1&state=other&iss=${issuer.issuer}" })
        assertThrows(WebAuthException.StateMismatch::class.java) { runBlocking { issuer.pontive(browser = browser).signIn(testActivity) } }
        assertTrue(issuer.requests("/oauth2/token").isEmpty())
    }

    @Test fun `an ID token with another sign-in's nonce is refused (A5)`() = runBlocking<Unit> {
        val store = MemoryStore()
        issuer.on("/oauth2/token") { 200 to issuer.tokenJson(idToken = issuer.idToken(nonce = "replayed")) }
        val e = assertThrows(TokenException.InvalidIdToken::class.java) {
            runBlocking { issuer.pontive(store, FakeBrowser(FakeBrowser.Outcome.Code)).signIn(testActivity) }
        }
        assertEquals("nonce does not match this sign-in", e.why)
        assertNull(store.credentials)
    }

    @Test fun `an app that is not offline-capable signs in session-bound, with a warning, once (A7)`() = runBlocking<Unit> {
        val browser = FakeBrowser(FakeBrowser.Outcome.Error("invalid_scope"), FakeBrowser.Outcome.Code, FakeBrowser.Outcome.Code)
        answersCode(browser, scope = "openid email profile")
        val pontive = issuer.pontive(browser = browser)

        val session = pontive.signIn(testActivity)

        assertEquals(listOf(Warning.OfflineAccessUnavailable), session.warnings)
        assertTrue("offline_access" in browser.params(0)["scope"]!!)
        assertEquals("openid email profile", browser.params(1)["scope"])
        assertTrue(!session.credentials.hasOfflineAccess)

        // The next sign-in no longer asks: one page, no warning.
        val next = pontive.signIn(testActivity)
        assertEquals(3, browser.opened.size)
        assertEquals("openid email profile", browser.params(2)["scope"])
        assertTrue(next.warnings.isEmpty())
    }

    @Test fun `an invalid_scope for an app that did not ask for offline_access is reported as is`() = runBlocking<Unit> {
        val browser = FakeBrowser(FakeBrowser.Outcome.Error("invalid_scope"))
        val pontive = issuer.pontive(browser = browser, configuration = issuer.configuration(scopes = listOf("openid", "email")))
        val e = assertThrows(WebAuthException.Authorization::class.java) { runBlocking { pontive.signIn(testActivity) } }
        assertEquals("invalid_scope", e.code)
        assertEquals(1, browser.opened.size)
    }

    @Test fun `sign-out revokes the refresh token, ends the browser session and clears the store (A4)`() = runBlocking<Unit> {
        val browser = FakeBrowser(FakeBrowser.Outcome.Code, FakeBrowser.Outcome.Custom { "com.example.app://auth?state=${it["state"]}" })
        answersCode(browser)
        val store = MemoryStore()
        val pontive = issuer.pontive(store, browser)
        val session = pontive.signIn(testActivity)

        pontive.signOut(testActivity)

        val revoke = issuer.requests("/oauth2/revoke").single().form
        assertEquals(mapOf("token" to "rt_1", "token_type_hint" to "refresh_token", "client_id" to "app_test"), revoke)
        assertTrue(browser.opened[1].startsWith("${issuer.issuer}/oauth2/logout?"))
        val logout = browser.params(1)
        assertEquals("app_test", logout["client_id"])
        assertEquals("com.example.app://auth", logout["post_logout_redirect_uri"])
        assertEquals(session.credentials.idToken, logout["id_token_hint"])
        assertNull(store.credentials)
        assertEquals(AuthState.SignedOut, pontive.state.value)
        assertThrows(CredentialsException.NoCredentials::class.java) { runBlocking { pontive.credentials() } }
    }

    @Test fun `sign-out without an activity still revokes and clears - it does not open the browser`() = runBlocking<Unit> {
        val browser = FakeBrowser(FakeBrowser.Outcome.Code)
        answersCode(browser)
        val store = MemoryStore()
        val pontive = issuer.pontive(store, browser)
        pontive.signIn(testActivity)

        pontive.signOut()

        assertEquals(1, issuer.requests("/oauth2/revoke").size)
        assertEquals(1, browser.opened.size)
        assertNull(store.credentials)
    }

    @Test fun `state starts from the stored session, then follows each sign-in and sign-out`() = runBlocking<Unit> {
        val browser = FakeBrowser(FakeBrowser.Outcome.Code)
        answersCode(browser)
        val pontive = issuer.pontive(browser = browser)
        assertEquals(AuthState.SignedOut, pontive.state.first { it != AuthState.Loading })

        val session = pontive.signIn(testActivity)
        assertEquals(AuthState.SignedIn(session.user), pontive.state.value)

        // A new Pontive over the same store starts signed in.
        val store = MemoryStore(session.credentials)
        assertEquals(AuthState.SignedIn(session.user), issuer.pontive(store).state.first { it != AuthState.Loading })

        pontive.clear()
        assertEquals(AuthState.SignedOut, pontive.state.value)
    }

    @Test fun `user() reads the stored ID token without a network call`() = runBlocking<Unit> {
        val store = MemoryStore(
            Credentials("at_1", idToken = issuer.idToken(), refreshToken = null, expiresAt = java.time.Instant.now().plusSeconds(60), scope = listOf("openid")),
        )
        val before = issuer.requests.size
        assertEquals("user_1", issuer.pontive(store).user()?.id)
        assertEquals(before, issuer.requests.size)
    }
}
