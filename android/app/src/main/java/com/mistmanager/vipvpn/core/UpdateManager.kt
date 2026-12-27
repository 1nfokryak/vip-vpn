package com.mistmanager.vipvpn.core

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.mistmanager.vipvpn.BuildConfig
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStream
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection

/**
 * Проверка и загрузка обновлений Android APK с GitHub Releases.
 * Модель безопасности совпадает с Windows-модулем `src/update.rs`:
 * - только HTTPS и только доверенные хосты GitHub;
 * - ручная проверка всех перенаправлений;
 * - обязательная сверка SHA-256 и подписи/пакета/версии перед сохранением и установкой APK.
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
        val apiSha256: String? = null,
        val tag: String = "v$version",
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
        val digest: String? = null,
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

        val exactName = "VIP-VPN-Android-$version.apk"
        val apkAsset = payload.assets.singleOrNull { it.name == exactName }
            ?: throw IllegalStateException("В релизе $version пока нет Android APK.")

        val shaName = "${apkAsset.name}.sha256"
        val shaAsset = payload.assets.singleOrNull { it.name == shaName }
            ?: throw IllegalStateException("В релизе $version отсутствует файл контрольной суммы $shaName.")

        val apiSha = apkAsset.digest?.let { digest ->
            require(Regex("sha256:[a-fA-F0-9]{64}").matches(digest)) {
                "GitHub передал некорректный SHA-256 для APK."
            }
            digest.substringAfter(':').lowercase()
        }

        return UpdateCheckResult.Available(
            UpdateRelease(
                version = version,
                apkName = apkAsset.name,
                apkUrl = apkAsset.browserDownloadUrl,
                shaUrl = shaAsset.browserDownloadUrl,
                sizeBytes = apkAsset.size,
                apiSha256 = apiSha,
                tag = payload.tagName,
            ).also(::validateRelease),
        )
    }

    private fun validateRelease(release: UpdateRelease) {
        require(parseVersion(release.tag) != null && stripLeadingV(release.tag) == release.version)
        val expected = "VIP-VPN-Android-${release.version}.apk"
        val url = "https://github.com/$REPO/releases/download/${release.tag}/$expected"
        require(release.apkName == expected && release.apkUrl == url && release.shaUrl == "$url.sha256") {
            "Ссылки на APK и SHA-256 не совпадают с адресами этого релиза VIP VPN."
        }
        require(release.sizeBytes in 0..MAX_APK_BYTES) { "Недопустимый размер обновления." }
    }

    internal fun expectedChecksum(release: UpdateRelease, shaText: String): String {
        val expected = parseSha256(shaText)
        if (release.apiSha256 != null && expected != release.apiSha256) {
            throw SecurityException("Контрольная сумма из GitHub API не совпадает с файлом SHA-256.")
        }
        return expected
    }

    internal fun verifyApkCanonicalPath(apkFile: File, cacheDir: File): File {
        val updatesCanonical = File(cacheDir, UPDATE_DIR_NAME).canonicalPath
        val apkCanonical = apkFile.canonicalPath
        val prefix = if (updatesCanonical.endsWith(File.separator)) updatesCanonical else "$updatesCanonical${File.separator}"
        if (!apkCanonical.startsWith(prefix)) {
            throw SecurityException("Файл обновления находится вне разрешённой папки кэша.")
        }
        return File(apkCanonical)
    }

    internal fun verifyApkMetadata(
        expectedPackage: String,
        archivePackage: String?,
        installedVersionCode: Long,
        archiveVersionCode: Long,
        installedCertDigests: Set<String>,
        archiveCertDigests: Set<String>,
    ) {
        if (archivePackage != expectedPackage) {
            throw SecurityException("Имя пакета APK не совпадает с VIP VPN.")
        }
        if (archiveVersionCode <= installedVersionCode) {
            throw SecurityException("Версия загруженного APK не новее установленной.")
        }
        if (installedCertDigests.isEmpty() || archiveCertDigests.isEmpty() || installedCertDigests != archiveCertDigests) {
            throw SecurityException("Подпись загруженного APK не совпадает с подписью установленного VIP VPN.")
        }
    }

    fun verifyApkSignatureAndMeta(context: Context, apkFile: File): File {
        val canonical = verifyApkCanonicalPath(apkFile, context.cacheDir)
        if (!canonical.isFile) {
            throw IOException("Файл обновления не найден.")
        }
        val pm = context.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_SIGNATURES
        }
        val archiveInfo = getPackageArchiveInfoCompat(pm, canonical.absolutePath, flags)
            ?: throw SecurityException("Не удалось проверить пакет и подпись APK.")
        val installedInfo = getInstalledPackageInfoCompat(pm, context.packageName, flags)
            ?: throw SecurityException("Не удалось прочитать подпись установленного приложения.")

        val archiveVersionCode = versionCodeCompat(archiveInfo)
        val installedVersionCode = maxOf(
            BuildConfig.VERSION_CODE.toLong(),
            versionCodeCompat(installedInfo),
        )
        val archiveDigests = signerSha256Set(archiveInfo)
        val installedDigests = signerSha256Set(installedInfo)

        verifyApkMetadata(
            expectedPackage = context.packageName,
            archivePackage = archiveInfo.packageName,
            installedVersionCode = installedVersionCode,
            archiveVersionCode = archiveVersionCode,
            installedCertDigests = installedDigests,
            archiveCertDigests = archiveDigests,
        )
        return canonical
    }

    private fun getPackageArchiveInfoCompat(
        pm: PackageManager,
        path: String,
        flags: Int,
    ): PackageInfo? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        pm.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(flags.toLong()))
    } else {
        @Suppress("DEPRECATION")
        pm.getPackageArchiveInfo(path, flags)
    }

    private fun getInstalledPackageInfoCompat(
        pm: PackageManager,
        packageName: String,
        flags: Int,
    ): PackageInfo? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags.toLong()))
    } else {
        @Suppress("DEPRECATION")
        pm.getPackageInfo(packageName, flags)
    }

    private fun versionCodeCompat(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            info.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            info.versionCode.toLong()
        }

    private fun signerSha256Set(info: PackageInfo): Set<String> {
        val rawCerts = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = info.signingInfo ?: return emptySet()
            if (signingInfo.hasMultipleSigners()) {
                signingInfo.apkContentsSigners
            } else {
                signingInfo.signingCertificateHistory
            }
        } else {
            @Suppress("DEPRECATION")
            info.signatures
        } ?: return emptySet()

        val md = MessageDigest.getInstance("SHA-256")
        return rawCerts.mapNotNull { sig ->
            val bytes = sig?.toByteArray() ?: return@mapNotNull null
            md.reset()
            md.digest(bytes).joinToString("") { "%02x".format(it) }
        }.toSet()
    }

    fun cleanupOldUpdates(cacheDir: File) {
        val dir = File(cacheDir, UPDATE_DIR_NAME)
        if (!dir.exists()) return
        dir.listFiles()?.forEach { runCatching { it.delete() } }
    }

    fun check(
        currentVersion: String,
        proxyPort: Int? = null,
        proxyToken: String? = null,
        activeConnection: AtomicReference<HttpsURLConnection?>? = null,
        isCancelled: () -> Boolean = { false },
    ): UpdateCheckResult {
        val apiUrl = "https://api.github.com/repos/$REPO/releases/latest"
        val out = ByteArrayOutputStream()
        getChecked(
            url = apiUrl,
            userAgent = "VIP-VPN-Android/$currentVersion",
            proxyPort = proxyPort,
            proxyToken = proxyToken,
            maxBytes = MAX_API_BYTES,
            connectTimeoutMs = API_TIMEOUT_MS,
            readTimeoutMs = API_TIMEOUT_MS,
            out = out,
            activeConnection = activeConnection,
            isCancelled = isCancelled,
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
        proxyToken: String? = null,
        minApkBytes: Long = MIN_APK_BYTES,
        activeConnection: AtomicReference<HttpsURLConnection?>? = null,
        apkVerifier: ((File) -> Unit)? = null,
        onProgress: (downloaded: Long, total: Long) -> Unit = { _, _ -> },
        isCancelled: () -> Boolean = { false },
    ): File {
        validateRelease(release)
        require(isNewer(release.version, currentVersion)) { "Нужна более новая версия VIP VPN." }

        val shaBuf = ByteArrayOutputStream()
        getChecked(
            url = release.shaUrl,
            userAgent = "VIP-VPN-Android/$currentVersion",
            proxyPort = proxyPort,
            proxyToken = proxyToken,
            maxBytes = MAX_SHA_BYTES,
            connectTimeoutMs = SHA_TIMEOUT_MS,
            readTimeoutMs = SHA_TIMEOUT_MS,
            out = shaBuf,
            activeConnection = activeConnection,
            isCancelled = isCancelled,
        )
        val expectedSha = expectedChecksum(release, shaBuf.toString(Charsets.UTF_8.name()))

        val updatesDir = File(cacheDir, UPDATE_DIR_NAME)
        if (!updatesDir.exists() && !updatesDir.mkdirs()) {
            throw IOException("Не удалось создать временную папку обновлений.")
        }
        val tmpFile = verifyApkCanonicalPath(File(updatesDir, UPDATE_TMP_NAME), cacheDir)
        val finalFile = verifyApkCanonicalPath(File(updatesDir, UPDATE_APK_NAME), cacheDir)
        tmpFile.delete()
        finalFile.delete()

        val digest = MessageDigest.getInstance("SHA-256")
        try {
            val written = FileOutputStream(tmpFile).use { fos ->
                val count = getChecked(
                    url = release.apkUrl,
                    userAgent = "VIP-VPN-Android/$currentVersion",
                    proxyPort = proxyPort,
                    proxyToken = proxyToken,
                    maxBytes = MAX_APK_BYTES,
                    connectTimeoutMs = APK_CONNECT_TIMEOUT_MS,
                    readTimeoutMs = APK_READ_TIMEOUT_MS,
                    out = fos,
                    digest = digest,
                    expectedTotal = release.sizeBytes,
                    activeConnection = activeConnection,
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
            if (release.sizeBytes > 0 && written != release.sizeBytes) {
                throw IllegalStateException("Размер APK не совпадает с данными релиза.")
            }
            val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
            if (actualSha != expectedSha) {
                throw SecurityException("Контрольная сумма SHA-256 загруженного APK не совпадает.")
            }
            if (!tmpFile.renameTo(finalFile)) {
                throw IOException("Не удалось подготовить файл обновления к установке.")
            }
            val verified = verifyApkCanonicalPath(finalFile, cacheDir)
            apkVerifier?.invoke(verified)
            return verified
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
        proxyToken: String? = null,
        maxBytes: Long,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
        out: OutputStream,
        digest: MessageDigest? = null,
        expectedTotal: Long = 0L,
        activeConnection: AtomicReference<HttpsURLConnection?>? = null,
        onProgress: (Long, Long) -> Unit = { _, _ -> },
        isCancelled: () -> Boolean = { false },
    ): Long {
        require(isTrustedUrl(url)) { "Недоверенный адрес сервера обновлений." }
        val proxy = requestProxy(proxyPort)
        return AppProxyAuth.withProxyAuth(proxyPort, proxyToken) {
            getCheckedWithProxy(
                url = url,
                userAgent = userAgent,
                proxy = proxy,
                maxBytes = maxBytes,
                connectTimeoutMs = connectTimeoutMs,
                readTimeoutMs = readTimeoutMs,
                out = out,
                digest = digest,
                expectedTotal = expectedTotal,
                activeConnection = activeConnection,
                onProgress = onProgress,
                isCancelled = isCancelled,
            )
        }
    }

    private fun getCheckedWithProxy(
        url: String,
        userAgent: String,
        proxy: java.net.Proxy,
        maxBytes: Long,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
        out: OutputStream,
        digest: MessageDigest? = null,
        expectedTotal: Long = 0L,
        activeConnection: AtomicReference<HttpsURLConnection?>? = null,
        onProgress: (Long, Long) -> Unit = { _, _ -> },
        isCancelled: () -> Boolean = { false },
    ): Long {

        var currentUrl = url
        for (hop in 0..MAX_REDIRECTS) {
            if (isCancelled()) throw IllegalStateException("Загрузка отменена.")
            val parsed = URI(currentUrl)
            val conn = (URL(currentUrl).openConnection(proxy) as? HttpsURLConnection)
                ?: throw SecurityException("Обновление требует HTTPS.")
            conn.apply {
                instanceFollowRedirects = false
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                requestMethod = "GET"
                sslSocketFactory = SubscriptionClient.tlsFactory
                setRequestProperty("User-Agent", userAgent)
                val accept = if (parsed.host?.equals("api.github.com", ignoreCase = true) == true) {
                    "application/vnd.github+json"
                } else {
                    "*/*"
                }
                setRequestProperty("Accept", accept)
            }
            activeConnection?.set(conn)
            try {
                if (isCancelled()) throw IllegalStateException("Загрузка отменена.")
                val status = try {
                    conn.responseCode
                } catch (e: IOException) {
                    if (isCancelled()) throw IllegalStateException("Загрузка отменена.")
                    throw e
                }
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
                try {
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
                } catch (e: IOException) {
                    if (isCancelled()) throw IllegalStateException("Загрузка отменена.")
                    throw e
                }
                return total
            } finally {
                activeConnection?.compareAndSet(conn, null)
                conn.disconnect()
            }
        }
        throw IOException("Слишком много перенаправлений при загрузке обновления.")
    }
}
