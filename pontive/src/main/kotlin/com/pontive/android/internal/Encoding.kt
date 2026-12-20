package com.pontive.android.internal

import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** Base64url without padding (RFC 4648 §5), as OAuth and JOSE use it. */
internal object Base64Url {
    fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun decode(value: String): ByteArray? = try {
        Base64.getUrlDecoder().decode(value)
    } catch (_: IllegalArgumentException) {
        null
    }
}

/** Random values for one sign-in: `state`, `nonce` and the PKCE verifier. */
internal object Random {
    private val random = SecureRandom()

    /** [bytes] bytes from the platform CSPRNG, base64url-encoded. */
    fun token(bytes: Int = 32): String = Base64Url.encode(ByteArray(bytes).also(random::nextBytes))
}

/** A PKCE pair (RFC 7636). Pontive requires S256 for every client, so `plain` is not offered. */
internal class Pkce(val verifier: String = Random.token(32)) {
    val challenge: String = challenge(verifier)
    val method: String = "S256"

    companion object {
        fun challenge(verifier: String): String =
            Base64Url.encode(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
    }
}

/** `application/x-www-form-urlencoded` (RFC 6749 Appendix B) and URL query strings. */
internal object Form {
    /** Percent-encodes everything but the unreserved characters; a space as %20. */
    fun escape(value: String): String =
        URLEncoder.encode(value, "UTF-8").replace("+", "%20").replace("*", "%2A").replace("%7E", "~")

    fun encode(form: Map<String, String>): String =
        form.entries.sortedBy { it.key }.joinToString("&") { "${escape(it.key)}=${escape(it.value)}" }

    /** A query string's parameters; the first wins when a name repeats. */
    fun decode(query: String?): Map<String, String> {
        if (query.isNullOrEmpty()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (pair in query.split('&')) {
            if (pair.isEmpty()) continue
            val i = pair.indexOf('=')
            val name = URLDecoder.decode(if (i < 0) pair else pair.substring(0, i), "UTF-8")
            val value = if (i < 0) "" else URLDecoder.decode(pair.substring(i + 1), "UTF-8")
            out.putIfAbsent(name, value)
        }
        return out
    }

    /** [url] with [params] appended to its query. */
    fun appendQuery(url: String, params: List<Pair<String, String>>): String {
        val query = params.joinToString("&") { "${escape(it.first)}=${escape(it.second)}" }
        return if ('?' in url) "$url&$query" else "$url?$query"
    }
}
