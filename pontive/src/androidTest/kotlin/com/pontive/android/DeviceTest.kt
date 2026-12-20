package com.pontive.android

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import com.pontive.android.internal.BrowserWebAuthProvider
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.time.Instant

/** An app's activity, to sign in from. */
class HostActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
    }
}

/** What runs only on a device: the Keystore store and the browser round trip (pontive-spec 64 §7.7). */
@RunWith(AndroidJUnit4::class)
class DeviceTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val credentials = Credentials("at_1", "Bearer", "id_1", "rt_1", Instant.ofEpochMilli(1_800_000_000_000), listOf("openid", "offline_access"))

    @Test fun keystoreStoreKeepsCredentialsAndDeletesThem() {
        val store = KeystoreCredentialsStore(context, "device-test-${System.nanoTime()}")
        assertNull(store.load())
        store.save(credentials)
        assertEquals(credentials, store.load())
        store.save(credentials.copy(accessToken = "at_2"))
        assertEquals("at_2", store.load()?.accessToken)
        store.delete()
        assertNull(store.load())
    }

    @Test fun keystoreStoreKeepsTheRecordEncryptedAndOutOfBackup() {
        val tag = "device-test-${System.nanoTime()}"
        val store = KeystoreCredentialsStore(context, tag)
        store.save(credentials)
        val files = File(context.noBackupFilesDir, "pontive").listFiles().orEmpty()
        assertTrue("the record is in noBackupFilesDir", files.isNotEmpty())
        val bytes = files.flatMap { it.readBytes().toList() }.toByteArray()
        assertTrue("no token in the clear", !String(bytes, Charsets.ISO_8859_1).contains("rt_1"))
        assertEquals(credentials, KeystoreCredentialsStore(context, tag).load())
        assertNull(KeystoreCredentialsStore(context, "$tag-other").load())
        store.delete()
    }

    @Test fun keystoreStoreReadsARecordItCannotDecryptAsSignedOut() {
        val tag = "device-test-${System.nanoTime()}"
        val store = KeystoreCredentialsStore(context, tag)
        store.save(credentials)
        File(context.noBackupFilesDir, "pontive").listFiles().orEmpty().forEach { it.writeBytes(ByteArray(64) { 7 }) }
        assertNull(store.load())
        assertTrue(File(context.noBackupFilesDir, "pontive").listFiles().orEmpty().isEmpty())
    }

    private val redirect get() = "${context.packageName}://auth"

    @Test fun theRedirectReachesTheSignInThatOpenedTheBrowser() = runBlocking<Unit> {
        ActivityScenario.launch(HostActivity::class.java).use { scenario ->
            lateinit var host: Activity
            scenario.onActivity { host = it }
            val result = async {
                BrowserWebAuthProvider.authenticate(host, "https://example.com/?flow=test", redirect, ephemeral = false)
            }
            // Let the browser open, then come back the way the hosted page does.
            awaitBrowser()
            context.startActivity(
                Intent(Intent.ACTION_VIEW, Uri.parse("$redirect?code=c_1&state=s_1"))
                    .addCategory(Intent.CATEGORY_BROWSABLE)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
            assertEquals("$redirect?code=c_1&state=s_1", withTimeout(15_000) { result.await() })
            awaitInFront(host)
        }
    }

    /**
     * The browser itself comes back: a page answers with a 302 to the app's
     * redirect URI, as the hosted page does. Auth Tab returns it as its result;
     * a Custom Tab hands it to RedirectActivity. Needs scripts/redirect-server.py
     * on the host, named by the `redirectServer` instrumentation argument.
     */
    @Test fun theBrowserReturnsTheRedirectItFollows() = runBlocking<Unit> {
        val server = InstrumentationRegistry.getArguments().getString("redirectServer")
        assumeTrue("no redirect server", server != null)
        ActivityScenario.launch(HostActivity::class.java).use { scenario ->
            lateinit var host: Activity
            scenario.onActivity { host = it }
            val target = "$redirect?code=c_2&state=s_2"
            val url = "$server/redirect?to=${Uri.encode(target)}"
            val result = withTimeout(30_000) {
                BrowserWebAuthProvider.authenticate(host, url, redirect, ephemeral = false)
            }
            assertEquals(target, result)
            awaitInFront(host)
        }
    }

    /**
     * Waits until the app's activity is resumed again once the browser has
     * gone, so the scenario closes it from a known state: on a slow emulator
     * the browser's tab can still be leaving when the sign-in has returned.
     */
    private suspend fun awaitInFront(host: Activity) {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        var stage: Stage? = null
        val resumed = withTimeoutOrNull(15_000) {
            while (true) {
                instrumentation.runOnMainSync { stage = ActivityLifecycleMonitorRegistry.getInstance().getLifecycleStageOf(host) }
                if (stage == Stage.RESUMED) break
                delay(200)
            }
        }
        assertTrue("the app's activity stayed $stage after the browser closed", resumed != null)
    }

    /**
     * Waits until the browser is in front, as a fixed wait was too short on a
     * slow emulator, then lets its page settle. Suspends, so the sign-in's own
     * coroutine on this runBlocking loop keeps running meanwhile.
     */
    private suspend fun awaitBrowser() {
        val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
        withTimeout(30_000) {
            while (!device.hasObject(By.pkg("com.android.chrome"))) delay(250)
        }
        delay(1_500)
    }

    /**
     * A new emulator's Chrome opens its first-run screen in place of the page.
     * Chrome reads /data/local/tmp/chrome-command-line (written by CI, with
     * --disable-fre) only while it is the debug app, which installing the
     * tests clears: set it again, and restart Chrome so it reads the file.
     */
    @Before fun skipChromeFirstRun() {
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        for (command in listOf("am set-debug-app --persistent com.android.chrome", "am force-stop com.android.chrome")) {
            automation.executeShellCommand(command).close()
        }
        Thread.sleep(500)
    }

    @Test fun closingTheBrowserIsUserCancelled() = runBlocking<Unit> {
        ActivityScenario.launch(HostActivity::class.java).use { scenario ->
            lateinit var host: Activity
            scenario.onActivity { host = it }
            val result = async {
                runCatching { BrowserWebAuthProvider.authenticate(host, "https://example.com/?flow=cancel", redirect, ephemeral = false) }
            }
            awaitBrowser()
            // Back until the page closes: one press can land while Chrome is still busy.
            val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
            val outcome = withTimeout(30_000) {
                while (!result.isCompleted) {
                    device.pressBack()
                    delay(2_000)
                }
                result.await()
            }
            assertTrue("got ${outcome.exceptionOrNull()}", outcome.exceptionOrNull() is WebAuthException.UserCancelled)
            awaitInFront(host)
        }
    }

    @Test fun aRedirectNothingInTheAppOpensIsRefusedBeforeTheBrowserOpens() = runBlocking<Unit> {
        ActivityScenario.launch(HostActivity::class.java).use { scenario ->
            lateinit var host: Activity
            scenario.onActivity { host = it }
            val e = assertThrows(ConfigurationException::class.java) {
                runBlocking { BrowserWebAuthProvider.authenticate(host, "https://example.com/", "com.someone.else://auth", false) }
            }
            assertTrue(e.message!!.contains("${context.packageName.lowercase()}://auth"))
        }
    }
}
