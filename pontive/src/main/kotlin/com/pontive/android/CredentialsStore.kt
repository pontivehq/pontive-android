package com.pontive.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import com.pontive.android.internal.CredentialsJson
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Where the signed-in user's credentials are kept. The default is [KeystoreCredentialsStore]. */
public interface CredentialsStore {
    /** The stored credentials, or null when there are none. */
    public fun load(): Credentials?

    public fun save(credentials: Credentials)

    public fun delete()
}

/**
 * Credentials encrypted with an AES-256-GCM key held in the Android Keystore,
 * in one file in the app's `noBackupFilesDir` (pontive-spec 64 §7.5).
 *
 * Not `EncryptedSharedPreferences` or `security-crypto`, both deprecated in
 * favour of the Keystore used directly. The file is kept out of Auto Backup: a
 * copy restored on another device could not be decrypted without this
 * device's key. A file that cannot be decrypted is deleted and read as no one
 * signed in.
 */
public class KeystoreCredentialsStore(context: Context, name: String) : CredentialsStore {
    private val alias = "com.pontive.credentials.${digest(name)}"
    private val file = AtomicFile(File(File(context.noBackupFilesDir, "pontive"), "${digest(name)}.bin"))

    @Synchronized
    override fun load(): Credentials? {
        val bytes = try {
            file.readFully()
        } catch (_: FileNotFoundException) {
            return null
        }
        return try {
            val iv = bytes.copyOfRange(0, IV_BYTES)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, existingKey() ?: throw IllegalStateException("no key"), GCMParameterSpec(TAG_BITS, iv))
            CredentialsJson.decode(String(cipher.doFinal(bytes, IV_BYTES, bytes.size - IV_BYTES), Charsets.UTF_8))
        } catch (_: Exception) {
            // Restored from another device, or the key was removed: nothing usable.
            file.delete()
            null
        }
    }

    @Synchronized
    override fun save(credentials: Credentials) {
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, existingKey() ?: newKey())
            val sealed = cipher.iv + cipher.doFinal(CredentialsJson.encode(credentials).toByteArray(Charsets.UTF_8))
            file.baseFile.parentFile?.mkdirs()
            val out = file.startWrite()
            try {
                out.write(sealed)
                file.finishWrite(out)
            } catch (e: Exception) {
                file.failWrite(out)
                throw e
            }
        } catch (e: Exception) {
            throw CredentialsException.Storage(e.message ?: e.javaClass.simpleName, e)
        }
    }

    @Synchronized
    override fun delete() {
        file.delete()
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun existingKey(): SecretKey? = keyStore().getKey(alias, null) as? SecretKey

    private fun newKey(): SecretKey = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).run {
        init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        generateKey()
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BITS = 128

        fun digest(name: String): String =
            MessageDigest.getInstance("SHA-256").digest(name.toByteArray()).joinToString("") { "%02x".format(it) }.take(32)
    }
}
