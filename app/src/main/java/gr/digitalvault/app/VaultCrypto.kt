package gr.digitalvault.app

import android.content.Context
import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/** Cryptographic envelope for the local vault. All sensitive records are encrypted with AES-256-GCM. */
class VaultCrypto(private val context: Context) {
    private val random = SecureRandom()
    private val metaFile = File(context.filesDir, "vault.meta")
    private val dataFile = File(context.filesDir, "vault.data")
    private val iterations = 600_000

    data class SetupResult(val recoveryKey: String)

    fun exists(): Boolean = metaFile.exists() && dataFile.exists()

    fun create(pin: String): SetupResult {
        require(pin.length >= 6 && pin.all(Char::isDigit)) { "Το PIN πρέπει να έχει τουλάχιστον 6 ψηφία." }
        check(!exists()) { "Το χρηματοκιβώτιο έχει ήδη δημιουργηθεί." }
        val master = ByteArray(32).also(random::nextBytes)
        val recovery = ByteArray(32).also(random::nextBytes).joinToString("") { "%02X".format(it) }
        val pinSalt = ByteArray(16).also(random::nextBytes)
        val recoverySalt = ByteArray(16).also(random::nextBytes)
        val pinWrapped = encrypt(derive(pin, pinSalt), master)
        val recoveryWrapped = encrypt(derive(recovery, recoverySalt), master)
        val meta = JSONObject()
            .put("version", 1)
            .put("iterations", iterations)
            .put("pinSalt", encode(pinSalt))
            .put("pinNonce", encode(pinWrapped.first))
            .put("pinWrapped", encode(pinWrapped.second))
            .put("recoverySalt", encode(recoverySalt))
            .put("recoveryNonce", encode(recoveryWrapped.first))
            .put("recoveryWrapped", encode(recoveryWrapped.second))
        writeAtomic(metaFile, meta.toString().toByteArray(Charsets.UTF_8))
        saveEmpty(master)
        master.fill(0)
        return SetupResult(recovery)
    }

    fun unlockWithPin(pin: String): ByteArray = unlock(pin, "pin")
    fun unlockWithRecovery(recovery: String): ByteArray = unlock(recovery.trim().replace(" ", "").uppercase(), "recovery")

    private fun unlock(secret: String, mode: String): ByteArray {
        val meta = JSONObject(metaFile.readText(Charsets.UTF_8))
        val salt = decode(meta.getString(if (mode == "pin") "pinSalt" else "recoverySalt"))
        val nonce = decode(meta.getString(if (mode == "pin") "pinNonce" else "recoveryNonce"))
        val wrapped = decode(meta.getString(if (mode == "pin") "pinWrapped" else "recoveryWrapped"))
        return decrypt(derive(secret, salt), nonce, wrapped)
    }

    fun changePinWithRecovery(recovery: String, newPin: String) {
        require(newPin.length >= 6 && newPin.all(Char::isDigit)) { "Το PIN πρέπει να έχει τουλάχιστον 6 ψηφία." }
        val master = unlockWithRecovery(recovery)
        try {
            val meta = JSONObject(metaFile.readText(Charsets.UTF_8))
            val salt = ByteArray(16).also(random::nextBytes)
            val wrapped = encrypt(derive(newPin, salt), master)
            meta.put("pinSalt", encode(salt))
                .put("pinNonce", encode(wrapped.first))
                .put("pinWrapped", encode(wrapped.second))
            writeAtomic(metaFile, meta.toString().toByteArray(Charsets.UTF_8))
        } finally { master.fill(0) }
    }

    fun load(master: ByteArray): String {
        if (!dataFile.exists()) return "[]"
        val bytes = dataFile.readBytes()
        require(bytes.size > 12) { "Το αρχείο δεδομένων δεν είναι έγκυρο." }
        return String(decrypt(master, bytes.copyOfRange(0, 12), bytes.copyOfRange(12, bytes.size)), Charsets.UTF_8)
    }

    fun save(master: ByteArray, json: String) {
        val encrypted = encrypt(master, json.toByteArray(Charsets.UTF_8))
        writeAtomic(dataFile, encrypted.first + encrypted.second)
    }

    fun exportEncryptedBackup(): ByteArray {
        val meta = metaFile.readBytes()
        val data = dataFile.readBytes()
        val metaLength = meta.size
        return byteArrayOf('D'.code.toByte(), 'V'.code.toByte(), 'B'.code.toByte(), '1'.code.toByte()) +
            byteArrayOf((metaLength ushr 24).toByte(), (metaLength ushr 16).toByte(), (metaLength ushr 8).toByte(), metaLength.toByte()) + meta + data
    }

    fun importEncryptedBackup(bytes: ByteArray) {
        require(bytes.size > 8 && String(bytes.copyOfRange(0, 4), Charsets.US_ASCII) == "DVB1") { "Μη έγκυρο αρχείο αντιγράφου ασφαλείας." }
        val length = ((bytes[4].toInt() and 255) shl 24) or ((bytes[5].toInt() and 255) shl 16) or ((bytes[6].toInt() and 255) shl 8) or (bytes[7].toInt() and 255)
        require(length > 0 && 8 + length < bytes.size) { "Κατεστραμμένο αντίγραφο ασφαλείας." }
        val newMeta = bytes.copyOfRange(8, 8 + length)
        val newData = bytes.copyOfRange(8 + length, bytes.size)
        JSONObject(String(newMeta, Charsets.UTF_8))
        require(newData.size > 12) { "Λείπουν τα κρυπτογραφημένα δεδομένα." }
        writeAtomic(metaFile, newMeta)
        writeAtomic(dataFile, newData)
    }

    private fun saveEmpty(master: ByteArray) = save(master, "[]")

    private fun derive(secret: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(secret.toCharArray(), salt, iterations, 256)
        return try { SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded }
        finally { spec.clearPassword() }
    }

    private fun encrypt(key: ByteArray, plain: ByteArray): Pair<ByteArray, ByteArray> {
        val nonce = ByteArray(12).also(random::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        return nonce to cipher.doFinal(plain)
    }

    private fun decrypt(key: ByteArray, nonce: ByteArray, encrypted: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        return try { cipher.doFinal(encrypted) }
        catch (error: AEADBadTagException) { throw SecurityException("Λανθασμένο PIN/κλειδί ή αλλοιωμένα δεδομένα.", error) }
    }

    private fun encode(bytes: ByteArray) = Base64.encodeToString(bytes, Base64.NO_WRAP)
    private fun decode(value: String) = Base64.decode(value, Base64.NO_WRAP)
    private fun writeAtomic(file: File, bytes: ByteArray) {
        val temp = File(file.parentFile, file.name + ".tmp")
        temp.writeBytes(bytes)
        if (!temp.renameTo(file)) { file.writeBytes(bytes); temp.delete() }
    }
}