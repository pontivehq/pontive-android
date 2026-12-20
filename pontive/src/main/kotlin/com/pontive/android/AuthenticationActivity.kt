package com.pontive.android

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.result.ActivityResultLauncher
import androidx.browser.auth.AuthTabIntent
import androidx.browser.customtabs.CustomTabsClient
import androidx.browser.customtabs.CustomTabsIntent
import com.pontive.android.internal.AuthFlows
import com.pontive.android.internal.AuthOutcome

/**
 * The SDK's own invisible activity for one browser round trip (pontive-spec 64
 * §7.3). Owning it is what lets the Auth Tab's result launcher be registered
 * before the activity starts, as Auth Tab requires.
 *
 * It opens the page in [onResume] the first time; the next [onResume] without
 * a redirect means the user closed the page. A redirect arrives either as the
 * Auth Tab's result or, from a Custom Tab, through [RedirectActivity] as a new
 * intent.
 */
internal class AuthenticationActivity : ComponentActivity() {
    private lateinit var authTab: ActivityResultLauncher<Intent>
    private var flowId: String? = null
    private var launched = false
    private var done = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        authTab = AuthTabIntent.registerActivityResultLauncher(this, ::onAuthTabResult)
        flowId = savedInstanceState?.getString(EXTRA_FLOW) ?: intent.getStringExtra(EXTRA_FLOW)
        launched = savedInstanceState?.getBoolean(STATE_LAUNCHED) ?: false
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val data = intent.data
        when {
            data != null -> finishWith(AuthOutcome.Redirected(data.toString()))
            intent.hasExtra(EXTRA_URL) -> {
                // Another sign-in started while this one was open: it replaces it.
                AuthFlows.complete(flowId, AuthOutcome.Cancelled)
                setIntent(intent)
                flowId = intent.getStringExtra(EXTRA_FLOW)
                launched = false
                done = false
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (done) return
        if (!launched) {
            launched = true
            launch()
        } else {
            // Back from the browser with no redirect: the page was closed.
            finishWith(AuthOutcome.Cancelled)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(EXTRA_FLOW, flowId)
        outState.putBoolean(STATE_LAUNCHED, launched)
    }

    private fun launch() {
        val url = intent.getStringExtra(EXTRA_URL)
        val redirect = intent.getStringExtra(EXTRA_REDIRECT)
        if (url == null || redirect == null || flowId == null) {
            // Recreated after the process died: the sign-in that started this is gone.
            finishWith(AuthOutcome.Cancelled)
            return
        }
        val ephemeral = intent.getBooleanExtra(EXTRA_EPHEMERAL, false)
        val uri = Uri.parse(url)
        val browser = CustomTabsClient.getPackageName(this, null)
        try {
            if (browser != null && CustomTabsClient.isAuthTabSupported(this, browser)) {
                val authIntent = AuthTabIntent.Builder()
                    .setEphemeralBrowsingEnabled(ephemeral && CustomTabsClient.isEphemeralBrowsingSupported(this, browser))
                    .build()
                authIntent.intent.setPackage(browser)
                authIntent.launch(authTab, uri, Uri.parse(redirect).scheme!!)
            } else {
                val tab = CustomTabsIntent.Builder().apply {
                    if (ephemeral && browser != null && CustomTabsClient.isEphemeralBrowsingSupported(this@AuthenticationActivity, browser)) {
                        setEphemeralBrowsingEnabled(true)
                    }
                }.build()
                browser?.let(tab.intent::setPackage)
                tab.launchUrl(this, uri)
            }
        } catch (_: ActivityNotFoundException) {
            finishWith(AuthOutcome.NoBrowser)
        } catch (e: Exception) {
            finishWith(AuthOutcome.Failed(e.message ?: e.javaClass.simpleName, e))
        }
    }

    private fun onAuthTabResult(result: AuthTabIntent.AuthResult) {
        finishWith(
            when (result.resultCode) {
                AuthTabIntent.RESULT_OK -> result.resultUri?.let { AuthOutcome.Redirected(it.toString()) }
                    ?: AuthOutcome.Failed("the Auth Tab returned no redirect")
                // Left to onResume: when a redirect reaches this activity through
                // RedirectActivity, bringing it back closes the Auth Tab, whose
                // cancellation is delivered before the redirect's new intent.
                AuthTabIntent.RESULT_CANCELED -> return
                AuthTabIntent.RESULT_VERIFICATION_FAILED -> AuthOutcome.Failed("the browser could not verify the redirect")
                AuthTabIntent.RESULT_VERIFICATION_TIMED_OUT -> AuthOutcome.Failed("verifying the redirect timed out")
                else -> AuthOutcome.Failed("the Auth Tab ended with code ${result.resultCode}")
            },
        )
    }

    private fun finishWith(outcome: AuthOutcome) {
        if (done) return
        done = true
        AuthFlows.complete(flowId, outcome)
        finish()
    }

    internal companion object {
        private const val EXTRA_FLOW = "com.pontive.android.FLOW"
        private const val EXTRA_URL = "com.pontive.android.URL"
        private const val EXTRA_REDIRECT = "com.pontive.android.REDIRECT"
        private const val EXTRA_EPHEMERAL = "com.pontive.android.EPHEMERAL"
        private const val STATE_LAUNCHED = "com.pontive.android.LAUNCHED"

        fun startIntent(context: Context, flow: String, url: String, redirect: String, ephemeral: Boolean): Intent =
            Intent(context, AuthenticationActivity::class.java)
                .putExtra(EXTRA_FLOW, flow)
                .putExtra(EXTRA_URL, url)
                .putExtra(EXTRA_REDIRECT, redirect)
                .putExtra(EXTRA_EPHEMERAL, ephemeral)
    }
}

/**
 * Receives the redirect from a Custom Tab, `<package name>://auth` by the
 * library's own intent filter, and hands it to [AuthenticationActivity], which
 * is brought back to the top with the browser above it cleared.
 */
public class RedirectActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        startActivity(
            Intent(this, AuthenticationActivity::class.java)
                .setData(intent?.data)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
        )
        finish()
    }
}
