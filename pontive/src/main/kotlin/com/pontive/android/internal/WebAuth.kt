package com.pontive.android.internal

import android.app.Activity
import android.content.Intent
import android.net.Uri
import com.pontive.android.AuthenticationActivity
import com.pontive.android.ConfigurationException
import com.pontive.android.WebAuthException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/** Opens a URL in the browser and returns the redirect it comes back with. Swappable for the tests. */
internal fun interface WebAuthProvider {
    /** The full redirect URI the browser returned to. */
    suspend fun authenticate(activity: Activity, url: String, redirectUri: String, ephemeral: Boolean): String
}

/** How one browser round trip ended. */
internal sealed interface AuthOutcome {
    class Redirected(val uri: String) : AuthOutcome

    data object Cancelled : AuthOutcome

    class Failed(val why: String, val cause: Throwable? = null) : AuthOutcome

    data object NoBrowser : AuthOutcome
}

/** The browser round trips in flight, by id, completed by [AuthenticationActivity]. */
internal object AuthFlows {
    private val flows = ConcurrentHashMap<String, CompletableDeferred<AuthOutcome>>()

    fun start(): Pair<String, CompletableDeferred<AuthOutcome>> {
        val id = UUID.randomUUID().toString()
        return id to CompletableDeferred<AuthOutcome>().also { flows[id] = it }
    }

    fun complete(id: String?, outcome: AuthOutcome) {
        id?.let(flows::remove)?.complete(outcome)
    }

    fun remove(id: String) {
        flows.remove(id)
    }
}

/** The system browser, through [AuthenticationActivity]: an Auth Tab where supported, a Custom Tab otherwise. */
internal object BrowserWebAuthProvider : WebAuthProvider {
    override suspend fun authenticate(activity: Activity, url: String, redirectUri: String, ephemeral: Boolean): String {
        checkRedirectHandled(activity, redirectUri)
        val (id, outcome) = AuthFlows.start()
        try {
            withContext(Dispatchers.Main) {
                activity.startActivity(AuthenticationActivity.startIntent(activity, id, url, redirectUri, ephemeral))
            }
            return when (val result = outcome.await()) {
                is AuthOutcome.Redirected -> result.uri
                AuthOutcome.Cancelled -> throw WebAuthException.UserCancelled()
                AuthOutcome.NoBrowser -> throw WebAuthException.BrowserNotAvailable()
                is AuthOutcome.Failed -> throw WebAuthException.Failed(result.why, result.cause)
            }
        } finally {
            AuthFlows.remove(id)
        }
    }

    /**
     * The redirect must reach this app: by the library's filter, whose scheme is
     * the app's package name, or by one the app declares (pontive-spec 64 §7.4).
     * Checked here, before the browser opens, rather than found out as a sign-in
     * that never returns.
     */
    private fun checkRedirectHandled(activity: Activity, redirectUri: String) {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(redirectUri))
            .addCategory(Intent.CATEGORY_BROWSABLE)
            .setPackage(activity.packageName)
        if (activity.packageManager.queryIntentActivities(intent, 0).isEmpty()) {
            val scheme = activity.packageName.lowercase()
            throw ConfigurationException(
                "Nothing in this app opens the redirect URI $redirectUri. Use $scheme://auth, the app's " +
                    "package name in lowercase as its scheme, or declare an intent filter for it on " +
                    "com.pontive.android.RedirectActivity.",
            )
        }
    }
}
