package gr.digitalvault.app

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Optional biometric wrapping of the vault master key using Android Keystore. */
class BiometricVault(private val context: Context) {
    private val alias = "digital_vault_biometric_master_v1"
    private val envelope = File(context.filesDir, "vault.biometric")
    private var pendingMaster: ByteArray? = null

    fun isAvailable(): Boolean = BiometricManager.from(context)
        .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    fun isEnabled(): Boolean = envelope.exists() && isAvailable()

    fun beginEnrollment(master: ByteArray): Cipher {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }
        generator.init(builder.build())
        generator.generateKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getKey())
        cipher.updateAAD("digital-vault-master-v1".toByteArray())
        pendingMaster = master.copyOf()
        return cipher
    }

    fun finishEnrollment(cipher: Cipher) {
        val master = pendingMaster ?: throw IllegalStateException("Δεν υπάρχει κλειδί προς αποθήκευση.")
        try {
            val encrypted = cipher.doFinal(master)
            val iv = cipher.iv
            envelope.writeBytes(byteArrayOf(iv.size.toByte()) + iv + encrypted)
        } finally {
            master.fill(0)
            pendingMaster = null
        }
    }

    fun beginUnlock(): Cipher {
        val bytes = envelope.readBytes()
        require(bytes.size > 13) { "Δεν υπάρχει βιομετρικό κλειδί." }
        val ivLength = bytes[0].toInt() and 0xff
        require(ivLength in 12..16 && bytes.size > 1 + ivLength) { "Μη έγκυρο βιομετρικό αρχείο." }
        val iv = bytes.copyOfRange(1, 1 + ivLength)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getKey(), GCMParameterSpec(128, iv))
        cipher.updateAAD("digital-vault-master-v1".toByteArray())
        return cipher
    }

    fun finishUnlock(cipher: Cipher): ByteArray {
        val bytes = envelope.readBytes()
        val ivLength = bytes[0].toInt() and 0xff
        return cipher.doFinal(bytes.copyOfRange(1 + ivLength, bytes.size))
    }

    fun disable() {
        envelope.delete()
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
        pendingMaster?.fill(0)
        pendingMaster = null
    }

    private fun getKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return keyStore.getKey(alias, null) as? SecretKey
            ?: throw IllegalStateException("Το βιομετρικό κλειδί δεν είναι διαθέσιμο.")
    }
}

fun showBiometricPrompt(
    activity: FragmentActivity,
    cipher: Cipher,
    title: String,
    subtitle: String,
    onSuccess: (Cipher) -> Unit,
    onError: (String) -> Unit
) {
    val prompt = BiometricPrompt(
        activity,
        ContextCompat.getMainExecutor(activity),
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                result.cryptoObject?.cipher?.let(onSuccess)
                    ?: onError("Αποτυχία βιομετρικής ταυτοποίησης.")
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onError(errString.toString())
            }
        }
    )
    prompt.authenticate(
        BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("Χρήση PIN")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build(),
        BiometricPrompt.CryptoObject(cipher)
    )
}