package com.mistmanager.vipvpn.core

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection

/**
 * Проверка и загрузка обновлений Android APK с GitHub Releases.
 * Модель безопасности совпадает с Windows-модулем `src/update.rs`:
 * - только HTTPS и только доверенные хосты GitHub;
 * - ручная проверка всех перенаправлений;
 * - обязательная сверка SHA-256 перед сохранением APK.
 */
object UpdateManager {
    const val REPO = "1nfokryak/vip-vpn"
    const val UPDATE_DIR_NAME = "updates"
    const val UPDATE_APK_NAME = "vip-vpn-update.apk"
    const val UPDATE_TMP_NAME = "vip-vpn-update.apk.tmp"

    private const val COPY_BUF_SIZE = 32 * 1024
    private const val MAX_REDIRECTS = 5
    private const val MAX_API_BYTES = 512L * 1024L
    private const val MAX_SHA_BYTES = 4096L
    private const val MIN_APK_BYTES = 10L * 1024L * 1024L
    private const val MAX_APK_BYTES = 400L * 1024L * 1024L

    private const val API_TIMEOUT_MS = 20_000
    private const val SHA_TIMEOUT_MS = 20_000
    private const val APK_CONNECT_TIMEOUT_MS = 25_000
    private const val APK_READ_TIMEOUT_MS = 300_000

    private val TRUSTED_HOSTS = setOf(
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    )

    private val json = Json { ignoreUnknownKeys = true }

    data class UpdateRelease(
        val version: String,
        val apkName: String,
        val apkUrl: String,
        val shaUrl: String,
        val sizeBytes: Long = 0L,
    )

    sealed interface UpdateCheckResult {
        data class UpToDate(val latestVersion: String) : UpdateCheckResult
        data class Available(val release: UpdateRelease) : UpdateCheckResult
    }

    @Serializable
    internal data class ReleasePayload(
        @SerialName("tag_name") val tagName: String,
        val assets: List<AssetPayload> = emptyList(),
    )

    @Serializable
    internal data class AssetPayload(
        val name: String,
        @SerialName("browser_download_url") val browserDownloadUrl: String,
        val size: Long = 0L,
    )

    private fun stripLeadingV(tag: String): String =
        when {
            tag.startsWith('v') || tag.startsWith('V') -> tag.substring(1)
            else -> tag
        }

    fun parseVersion(tag: String): Triple<Int, Int, Int>? {
        val core = stripLeadingV(tag)
        val parts = core.split('.')
        if (parts.size != 3) return null
        val nums = parts.map { seg ->
            if (seg.isEmpty() || !seg.all { it in '0'..'9' }) return null
            seg.toIntOrNull() ?: return null
        }
        return Triple(nums[0], nums[1], nums[2])
    }

    fun isNewer(remote: String, current: String): Boolean {
        val r = parseVersion(remote) ?: return false
        val c = parseVersion(current) ?: return false
        if (r.first != c.first) return r.first > c.first
        if (r.second != c.second) return r.second > c.second
        return r.third > c.third
    }

    fun isTrustedUrl(raw: String): Boolean {
        val uri = try {
            URI(raw)
        } catch (_: Exception) {
            return false
        }
        val scheme = uri.scheme?.lowercase() ?: return false
        if (scheme != "https") return false
        if (uri.rawUserInfo != null) return false
        if (uri.port != -1) return false
        val host = uri.host?.lowercase() ?: return false
        return host in TRUSTED_HOSTS
    }

    fun parseSha256(text: String): String {
        val line = text.lineSequence()
            .map { it.trimStart('\uFEFF').trim() }
            .firstOrNull { it.isNotEmpty() }
            ?: throw IllegalArgumentException("Файл контрольной суммы пуст.")
        val token = line.split(Regex("\\s+")).firstOrNull()
            ?: throw IllegalArgumentException("В файле контрольной суммы не найден хеш.")
        require(token.length == 64 && token.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            "Некорректный формат SHA-256 в файле контрольной суммы."
        }
        return token.lowercase()
    }

    internal fun selectAndroidRelease(
        payload: ReleasePayload,
        currentVersion: String,
    ): UpdateCheckResult {
        require(parseVersion(payload.tagName) != null) {
            "Некорректный формат версии релиза: ${payload.tagName}"
        }
        val version = stripLeadingV(payload.tagName)
        if (!isNewer(payload.tagName, currentVersion)) {
            return UpdateCheckResult.UpToDate(version)
        }

        val candidates = payload.assets.filter { a ->
            val lower = a.name.lowercase()
            lower.endsWith(".apk") && (lower.contains("android") || lower.contains("vip"))
        }
        val exactName = "vip-vpn-android-$version.apk"
        val apkAsset = candidates.firstOrNull { it.name.equals(exactName, ignoreCase = true) }
            ?: candidates.firstOrNull { it.name.equals("vip-vpn-android.apk", ignoreCase = true) }
            ?: candidates.firstOrNull { it.name.lowercase().contains("android") }
            ?: candidates.firstOrNull()
            ?: throw IllegalStateException("В релизе $version пока нет Android APK.")

        val shaName = "${apkAsset.name}.sha256"
        val shaAsset = payload.assets.firstOrNull { it.name.equals(shaName, ignoreCase = true) }
            ?: throw IllegalStateException("В релизе $version отсутствует файл контрольной суммы $shaName.")

        require(isTrustedUrl(apkAsset.browserDownloadUrl)) {
            "Ссылка на файл обновления ведёт на недоверенный адрес."
        }
        require(isTrustedUrl(shaAsset.browserDownloadUrl)) {
            "Ссылка на файл SHA-256 ведёт на недоверенный адрес."
        }

        return UpdateCheckResult.Available(
            UpdateRelease(
                version = version,
                apkName = apkAsset.name,
                apkUrl = apkAsset.browserDownloadUrl,
                shaUrl = shaAsset.browserDownloadUrl,
                sizeBytes = apkAsset.size,
            ),
        )
    }

    fun cleanupOldUpdates(cacheDir: File) {
        val dir = File(cacheDir, UPDATE_DIR_NAME)
        if (!dir.exists()) return
        dir.listFiles()?.forEach { runCatching { it.delete() } }
    }

    fun check(currentVersion: String, proxyPort: Int? = null): UpdateCheckResult {
        val apiUrl = "https://api.github.com/repos/$REPO/releases/latest"
        val out = ByteArrayOutputStream()
        getChecked(
            url = apiUrl,
            userAgent = "VIP-VPN-Android/$currentVersion",
            proxyPort = proxyPort,
            maxBytes = MAX_API_BYTES,
            connectTimeoutMs = API_TIMEOUT_MS,
            readTimeoutMs = API_TIMEOUT_MS,
            out = out,
        )
        val payload = try {
            json.decodeFromString<ReleasePayload>(out.toString(Charsets.UTF_8.name()))
        } catch (_: Exception) {
            throw IllegalStateException("Не удалось разобрать ответ GitHub о релизе.")
        }
        return selectAndroidRelease(payload, currentVersion)
    }

    fun downloadVerified(
        release: UpdateRelease,
        cacheDir: File,
        currentVersion: String,
        proxyPort: Int? = null,
        minApkBytes: Long = MIN_APK_BYTES,
        onProgress: (downloaded: Long, total: Long) -> Unit = { _, _ -> },
        isCancelled: () -> Boolean = { false },
    ): File {
        require(isTrustedUrl(release.apkUrl)) {
            "Ссылка на APK ведёт на недоверенный адрес."
        }
        require(isTrustedUrl(release.shaUrl)) {
            "Ссылка на SHA-256 ведёт на недоверенный адрес."
        }

        val shaBuf = ByteArrayOutputStream()
        getChecked(
            url = release.shaUrl,
            userAgent = "VIP-VPN-Android/$currentVersion",
            proxyPort = proxyPort,
            maxBytes = MAX_SHA_BYTES,
            connectTimeoutMs = SHA_TIMEOUT_MS,
            readTimeoutMs = SHA_TIMEOUT_MS,
            out = shaBuf,
            isCancelled = isCancelled,
        )
        val expectedSha = parseSha256(shaBuf.toString(Charsets.UTF_8.name()))

        val updatesDir = File(cacheDir, UPDATE_DIR_NAME)
        if (!updatesDir.exists() && !updatesDir.mkdirs()) {
            throw IOException("Не удалось создать временную папку обновлений.")
        }
        val tmpFile = File(updatesDir, UPDATE_TMP_NAME)
        val finalFile = File(updatesDir, UPDATE_APK_NAME)
        tmpFile.delete()
        finalFile.delete()

        val digest = MessageDigest.getInstance("SHA-256")
        try {
            val written = FileOutputStream(tmpFile).use { fos ->
                val count = getChecked(
                    url = release.apkUrl,
                    userAgent = "VIP-VPN-Android/$currentVersion",
                    proxyPort = proxyPort,
                    maxBytes = MAX_APK_BYTES,
                    connectTimeoutMs = APK_CONNECT_TIMEOUT_MS,
                    readTimeoutMs = APK_READ_TIMEOUT_MS,
                    out = fos,
                    digest = digest,
                    expectedTotal = release.sizeBytes,
                    onProgress = onProgress,
                    isCancelled = isCancelled,
                )
                fos.flush()
                fos.fd.sync()
                count
            }
            if (written < minApkBytes) {
                throw IllegalStateException("Загруженный APK слишком мал ($written байт).")
            }
            val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
            if (actualSha != expectedSha) {
                throw SecurityException("Контрольная сумма SHA-256 загруженного APK не совпадает.")
            }
            if (!tmpFile.renameTo(finalFile)) {
                throw IOException("Не удалось подготовить файл обновления к установке.")
            }
            return finalFile
        } catch (e: Exception) {
            tmpFile.delete()
            finalFile.delete()
            throw e
        }
    }

    internal fun verifyStreamSha256(
        actualBytes: ByteArray,
        shaText: String,
    ): Boolean {
        val expected = parseSha256(shaText)
        val actual = MessageDigest.getInstance("SHA-256")
            .digest(actualBytes)
            .joinToString("") { "%02x".format(it) }
        return actual == expected
    }

    private fun getChecked(
        url: String,
        userAgent: String,
        proxyPort: Int?,
        maxBytes: Long,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
        out: OutputStream,
        digest: MessageDigest? = null,
        expectedTotal: Long = 0L,
        onProgress: (Long, Long) -> Unit = { _, _ -> },
        isCancelled: () -> Boolean = { false },
    ): Long {
        require(isTrustedUrl(url)) { "Недоверенный адрес сервера обновлений." }
        val proxy = proxyPort?.takeIf { it in 1..65535 }?.let {
            Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", it))
        } ?: Proxy.NO_PROXY

        var currentUrl = url
        for (hop in 0..MAX_REDIRECTS) {
            if (isCancelled()) throw IllegalStateException("Загрузка отменена.")
            val parsed = URI(currentUrl)
            val conn = (URL(currentUrl).openConnection(proxy) as HttpURLConnection).apply {
                instanceFollowRedirects = false
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                requestMethod = "GET"
                setRequestProperty("User-Agent", userAgent)
                val accept = if (parsed.host?.equals("api.github.com", ignoreCase = true) == true) {
                    "application/vnd.github+json"
                } else {
                    "*/*"
                }
                setRequestProperty("Accept", accept)
                if (this is HttpsURLConnection) {
                    sslSocketFactory = SubscriptionClient.tlsFactory
                }
            }
            try {
                val status = conn.responseCode
                if (status in listOf(301, 302, 303, 307, 308)) {
                    if (hop == MAX_REDIRECTS) {
                        throw IOException("Слишком много перенаправлений при загрузке обновления.")
                    }
                    val location = conn.getHeaderField("Location")
                        ?: throw IOException("Перенаправление без адреса Location.")
                    val next = parsed.resolve(location).toString()
                    if (!isTrustedUrl(next)) {
                        throw SecurityException("Перенаправление обновления на недоверенный адрес отклонено.")
                    }
                    currentUrl = next
                    continue
                }
                if (status != 200) {
                    throw IOException("Сервер обновлений вернул HTTP $status.")
                }
                val totalHint = conn.contentLengthLong.takeIf { it > 0L } ?: expectedTotal
                var total = 0L
                val buf = ByteArray(COPY_BUF_SIZE)
                conn.inputStream.use { input ->
                    while (true) {
                        if (isCancelled()) throw IllegalStateException("Загрузка отменена.")
                        val n = input.read(buf)
                        if (n <= 0) break
                        total += n
                        if (total > maxBytes) {
                            throw IOException("Ответ сервера обновлений превышает допустимый размер.")
                        }
                        out.write(buf, 0, n)
                        digest?.update(buf, 0, n)
                        onProgress(total, totalHint)
                    }
                }
                return total
            } finally {
                conn.disconnect()
            }
        }
        throw IOException("Слишком много перенаправлений при загрузке обновления.")
    }
}
