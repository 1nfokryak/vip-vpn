package com.mistmanager.vipvpn.core

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.annotation.RequiresApi
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object AesGcmCipher {
    const val IV_SIZE = 12
    const val TAG_BITS = 128
    const val KEY_BITS = 256
    private const val TRANSFORMATION = "AES/GCM/NoPadding"

    fun encrypt(plaintext: ByteArray, key: SecretKey): ByteArray {
        // AndroidKeyStore with randomizedEncryptionRequired forbids caller-provided IVs.
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
            ?: throw IllegalStateException("Шифр не вернул вектор инициализации (IV).")
        require(iv.size == IV_SIZE) { "Неверная длина IV: ${iv.size}." }
        val ciphertext = cipher.doFinal(plaintext)
        val out = ByteArray(IV_SIZE + ciphertext.size)
        System.arraycopy(iv, 0, out, 0, IV_SIZE)
        System.arraycopy(ciphertext, 0, out, IV_SIZE, ciphertext.size)
        return out
    }

    fun decrypt(sealed: ByteArray, key: SecretKey): ByteArray {
        val minSize = IV_SIZE + (TAG_BITS / 8)
        require(sealed.size >= minSize) { "Зашифрованный файл повреждён." }
        val iv = sealed.copyOfRange(0, IV_SIZE)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        return cipher.doFinal(sealed, IV_SIZE, sealed.size - IV_SIZE)
    }
}

/**
 * Хранилище профилей и настроек под AES-256-GCM (Android Keystore).
 * Запись выполняется атомарно через временный файл и fsync.
 * Для JVM-тестов ключ можно передать через [keyProvider].
 */
class EncryptedStore(
    private val directory: File,
    private val fileName: String = DEFAULT_FILE_NAME,
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
    private val keyProvider: () -> SecretKey = { getOrCreateKeystoreKey(keyAlias) },
) {
    private val targetFile: File get() = File(directory, fileName)
    private val tempFile: File get() = File(directory, "$fileName.tmp")
    private val backupFile: File get() = File(directory, "$fileName.bak")
    private val backupTempFile: File get() = File(directory, "$fileName.bak.tmp")

    private fun writeAtomically(dest: File, tmp: File, bytes: ByteArray) {
        try {
            FileOutputStream(tmp).use { out ->
                out.write(bytes)
                out.flush()
                out.fd.sync()
            }
            // На Android 7 доступен POSIX rename, а на Windows JVM renameTo
            // не заменяет существующий файл. Не удаляем предыдущий файл при сбое.
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                moveReplacing(tmp, dest)
            } else if (File.separatorChar == '\\') {
                // Только локальные тесты JVM на Windows. На Android разделитель всегда '/'.
                @Suppress("NewApi")
                moveReplacing(tmp, dest)
            } else if (!tmp.renameTo(dest)) {
                throw IOException("Не удалось сохранить файл профилей.")
            }
        } finally {
            tmp.delete()
        }
    }

    private fun decryptFile(file: File, key: SecretKey): ByteArray {
        require(file.length() in 1 until MAX_FILE_BYTES.toLong()) {
            "Неверный размер файла профилей."
        }
        val sealed = file.readBytes()
        return AesGcmCipher.decrypt(sealed, key)
    }

    @Synchronized
    fun saveBytes(plaintext: ByteArray) {
        require(plaintext.size < MAX_FILE_BYTES) { "Слишком большой файл профилей." }
        if (!directory.exists() && !directory.mkdirs()) {
            throw IOException("Не удалось создать папку данных приложения.")
        }
        val key = keyProvider()
        val sealed = AesGcmCipher.encrypt(plaintext, key)
        require(sealed.size < MAX_FILE_BYTES) { "Слишком большой файл профилей." }
        val target = targetFile
        if (target.exists() && target.length() in 1 until MAX_FILE_BYTES.toLong()) {
            val previousSealed = runCatching {
                val bytes = target.readBytes()
                val checkPlain = AesGcmCipher.decrypt(bytes, key)
                Arrays.fill(checkPlain, 0.toByte())
                bytes
            }.getOrNull()
            // Обновляем резервную копию только если текущий основной файл целый.
            if (previousSealed != null) {
                writeAtomically(backupFile, backupTempFile, previousSealed)
            }
        }
        writeAtomically(target, tempFile, sealed)
    }

    @Synchronized
    fun loadBytes(): ByteArray? {
        val target = targetFile
        val backup = backupFile
        val key = keyProvider()
        if (!target.exists()) {
            if (!backup.exists()) return null
            return decryptFile(backup, key)
        }
        return try {
            decryptFile(target, key)
        } catch (primaryError: Exception) {
            if (backup.exists()) {
                runCatching { decryptFile(backup, key) }.getOrNull()?.let { return it }
            }
            throw primaryError
        }
    }

    @Synchronized
    private fun loadBackupBytesOrNull(): ByteArray? {
        val backup = backupFile
        if (!backup.exists()) return null
        return runCatching { decryptFile(backup, keyProvider()) }.getOrNull()
    }

    fun saveState(state: AppState) {
        state.validate()
        val encoded = BundleCodec.encodeState(state).toByteArray(Charsets.UTF_8)
        try {
            saveBytes(encoded)
        } finally {
            Arrays.fill(encoded, 0.toByte())
        }
    }

    @Synchronized
    fun loadState(): AppState {
        val plain = loadBytes() ?: return AppState()
        return try {
            BundleCodec.decodeState(String(plain, Charsets.UTF_8))
        } catch (decodeError: Exception) {
            val backupPlain = loadBackupBytesOrNull() ?: throw decodeError
            try {
                BundleCodec.decodeState(String(backupPlain, Charsets.UTF_8))
            } finally {
                Arrays.fill(backupPlain, 0.toByte())
            }
        } finally {
            Arrays.fill(plain, 0.toByte())
        }
    }

    @Synchronized
    fun delete(): Boolean {
        tempFile.delete()
        backupTempFile.delete()
        val backupDeleted = !backupFile.exists() || backupFile.delete()
        val targetDeleted = !targetFile.exists() || targetFile.delete()
        return targetDeleted && backupDeleted
    }

    companion object {
        const val DEFAULT_FILE_NAME = "profiles.enc"
        const val DEFAULT_KEY_ALIAS = "vip_vpn_state_key"
        const val MAX_FILE_BYTES = 16 * 1024 * 1024
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"

        @RequiresApi(Build.VERSION_CODES.O)
        private fun moveReplacing(source: File, target: File) {
            try {
                Files.move(
                    source.toPath(),
                    target.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    source.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
        }

        @Synchronized
        fun getOrCreateKeystoreKey(alias: String = DEFAULT_KEY_ALIAS): SecretKey {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val existing = ks.getKey(alias, null) as? SecretKey
            if (existing != null) return existing
            val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val spec = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(AesGcmCipher.KEY_BITS)
                .setRandomizedEncryptionRequired(true)
                .build()
            gen.init(spec)
            return gen.generateKey()
        }
    }
}
