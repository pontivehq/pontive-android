package com.pontive.android

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.flow.first
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.seconds

class CredentialsTest {
    private val issuer = MockIssuer()

    private fun stored(expiresIn: Long, refreshToken: String? = "rt_1") = Credentials(
        accessToken = "at_old",
        idToken = issuer.idToken(),
        refreshToken = refreshToken,
        expiresAt = Instant.now().plusSeconds(expiresIn),
        scope = listOf("openid", "offline_access"),
    )

    /** A token endpoint that rotates: each refresh token is good once, and the next one is returned. */
    private fun rotating(delayMs: Long = 0): AtomicInteger {
        val refreshes = AtomicInteger()
        issuer.on("/oauth2/token") { form ->
            delay(delayMs)
            val n = refreshes.incrementAndGet()
            if (form["refresh_token"] != "rt_$n") 400 to """{"error":"invalid_grant"}"""
            else 200 to issuer.tokenJson(accessToken = "at_${n + 1}", refreshToken = "rt_${n + 1}", idToken = issuer.idToken())
        }
        return refreshes
    }

    @Test fun `a valid access token is returned as is, with no call to the issuer`() = runBlocking<Unit> {
        val store = MemoryStore(stored(expiresIn = 900))
        assertEquals("at_old", issuer.pontive(store).credentials().accessToken)
        assertTrue(issuer.requests("/oauth2/token").isEmpty())
    }

    @Test fun `an access token inside minTtl is refreshed, and the rotated refresh token stored`() = runBlocking<Unit> {
        val store = MemoryStore(stored(expiresIn = 30))
        rotating()
        val credentials = issuer.pontive(store).credentials(minTtl = 60.seconds)
        assertEquals("at_2", credentials.accessToken)
        assertEquals("rt_2", store.credentials?.refreshToken)
        val form = issuer.requests("/oauth2/token").single().form
        assertEquals(mapOf("grant_type" to "refresh_token", "refresh_token" to "rt_1", "client_id" to "app_test"), form)
    }

    @Test fun `concurrent callers share one refresh, so rotation never trips reuse detection (A2)`() = runBlocking<Unit> {
        val store = MemoryStore(stored(expiresIn = 0))
        val refreshes = rotating(delayMs = 100)
        val pontive = issuer.pontive(store)
        val tokens = (1..10).map { async { pontive.credentials().accessToken } }.awaitAll()
        assertEquals(1, refreshes.get())
        assertEquals(setOf("at_2"), tokens.toSet())
    }

    @Test fun `two Pontive instances over the same store also share one refresh (process-wide barrier)`() = runBlocking<Unit> {
        val store = MemoryStore(stored(expiresIn = 0))
        val refreshes = rotating(delayMs = 100)
        val a = issuer.pontive(store)
        val b = issuer.pontive(store)
        val tokens = (1..10).map { i -> async { (if (i % 2 == 0) a else b).credentials().accessToken } }.awaitAll()
        assertEquals(1, refreshes.get())
        assertEquals(setOf("at_2"), tokens.toSet())
    }

    @Test fun `a transient failure is retried with back-off`() = runBlocking<Unit> {
        val store = MemoryStore(stored(expiresIn = 0))
        val calls = AtomicInteger()
        issuer.on("/oauth2/token") {
            if (calls.incrementAndGet() < 3) 503 to "" else 200 to issuer.tokenJson(accessToken = "at_2", refreshToken = "rt_2")
        }
        assertEquals("at_2", issuer.pontive(store).credentials().accessToken)
        assertEquals(3, calls.get())
    }

    @Test fun `a refused refresh token means the session ended - store cleared, signed out reported`() = runBlocking<Unit> {
        val store = MemoryStore(stored(expiresIn = 0))
        issuer.on("/oauth2/token") { 400 to """{"error":"invalid_grant","error_description":"revoked"}""" }
        val pontive = issuer.pontive(store)
        assertTrue(pontive.state.first { it != AuthState.Loading } is AuthState.SignedIn)
        assertThrows(CredentialsException.SessionExpired::class.java) { runBlocking { pontive.credentials() } }
        assertNull(store.credentials)
        assertEquals(AuthState.SignedOut, pontive.state.value)
    }

    @Test fun `an expired token with no refresh token, or no credentials, is reported`() = runBlocking<Unit> {
        assertThrows(CredentialsException.NoRefreshToken::class.java) {
            runBlocking { issuer.pontive(MemoryStore(stored(expiresIn = 0, refreshToken = null))).credentials() }
        }
        assertThrows(CredentialsException.NoCredentials::class.java) { runBlocking { issuer.pontive().credentials() } }
        Unit
    }

    @Test fun `a refreshed ID token is validated - a bad one is refused and nothing stored`() = runBlocking<Unit> {
        val before = stored(expiresIn = 0)
        val store = MemoryStore(before)
        issuer.on("/oauth2/token") {
            200 to issuer.tokenJson(accessToken = "at_2", refreshToken = "rt_2", idToken = issuer.idToken(iss = "https://evil.test"))
        }
        assertThrows(TokenException.InvalidIdToken::class.java) { runBlocking { issuer.pontive(store).credentials() } }
        assertEquals(before, store.credentials)
    }

    @Test fun `a refresh that omits the ID token keeps the previous one`() = runBlocking<Unit> {
        val before = stored(expiresIn = 0)
        val store = MemoryStore(before)
        issuer.on("/oauth2/token") { 200 to issuer.tokenJson(accessToken = "at_2", refreshToken = "rt_2") }
        val renewed = issuer.pontive(store).renew()
        assertEquals(before.idToken, renewed.idToken)
        withTimeout(1000) { assertEquals("rt_2", store.credentials?.refreshToken) }
    }
}
