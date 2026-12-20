package com.pontive.android.internal

import com.pontive.android.Credentials
import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant

/** The stored form of [Credentials]. */
internal object CredentialsJson {
    fun encode(credentials: Credentials): String = JSONObject().apply {
        put("access_token", credentials.accessToken)
        put("token_type", credentials.tokenType)
        credentials.idToken?.let { put("id_token", it) }
        credentials.refreshToken?.let { put("refresh_token", it) }
        put("expires_at", credentials.expiresAt.toEpochMilli())
        put("scope", JSONArray(credentials.scope))
    }.toString()

    fun decode(json: String): Credentials {
        val o = JSONObject(json)
        val scope = o.optJSONArray("scope") ?: JSONArray()
        return Credentials(
            accessToken = o.getString("access_token"),
            tokenType = o.optString("token_type", "Bearer"),
            idToken = o.optStringOrNull("id_token"),
            refreshToken = o.optStringOrNull("refresh_token"),
            expiresAt = Instant.ofEpochMilli(o.getLong("expires_at")),
            scope = (0 until scope.length()).map { scope.getString(it) },
        )
    }
}
