package com.mistmanager.vipvpn.core

import com.mistmanager.vipvpn.ui.VpnStatus
import com.mistmanager.vipvpn.ui.isPrefillableVpnText
import com.mistmanager.vipvpn.ui.requestProxyAuth
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.FutureTask
import javax.crypto.KeyGenerator
import kotlin.concurrent.thread

class SecurityRegressionTest {
    @Test
    fun removingPausedAppOrPermissionRestoresVpnOnce() {
        val sm = AutoPauseStateMachine()
        val apps = setOf("ru.example.app", "ru.example.bank")
        for (replacement in listOf(emptySet(), apps - "ru.example.bank")) {
            sm.onVpnConnected()
            sm.onForegroundPackage("ru.example.app", apps, 10)
            sm.onForegroundPackage("ru.example.bank", apps, 20)
            assertEquals(AutoPauseDecision.None, sm.onPackagesChanged(apps))
            assertEquals(AutoPauseDecision.Resume, sm.onPackagesChanged(replacement))
            assertEquals(AutoPauseDecision.None, sm.onPackagesChanged(emptySet()))
            assertEquals(AutoPauseMode.ActiveVpn, sm.mode)
            assertNull(sm.pausedByPackage)
        }
        sm.onManualStop()
        assertEquals(AutoPauseDecision.None, sm.onPackagesChanged(emptySet()))
        assertEquals(AutoPauseMode.Inactive, sm.mode)
    }

    @Test
    fun previewDoesNotApplySettingsOrRevealKeys() {
        val key = "hy2://example-credential@example.org:443#Profile"
        val profile = ProfileParser.createProfile(key)
        val input = BundleCodec.exportBundle(
            Settings(strict = false, autoPause = true, routes = RoutingPolicy(default = RoutePath.Direct)),
            listOf(profile),
        )
        val old = AppState(settings = Settings(networkLock = true))
        val preview = IncomingImport.preview(input, old.settings.strict)
        assertEquals(1, preview.count)
        assertTrue(preview.summary.contains("напрямую"))
        assertTrue(preview.summary.contains("отключает строгую проверку"))
        assertTrue(preview.summary.contains("автопауза"))
        assertTrue(preview.summary.contains("Profile"))
        assertTrue(preview.summary.contains("example.org:443"))
        assertTrue(preview.summary.contains("Режим:"))
        assertTrue(preview.summary.contains("DNS:"))
        assertTrue(preview.summary.contains("Проверка:"))
        assertTrue(preview.summary.contains("Блокировка сети"))
        assertTrue(preview.summary.contains("напрямую: 0"))
        assertFalse(preview.summary.contains("example-credential"))
        assertFalse(preview.toString().contains("example-credential"))
        assertTrue(old.settings.strict)
        assertTrue(old.profiles.isEmpty())
        val confirmed = old.applyBundle(BundleCodec.parse(preview.text)).first
        assertEquals(RoutePath.Direct, confirmed.settings.routes.default)
        assertEquals(profile.key, confirmed.current()?.key)
        assertTrue(confirmed.settings.strict)
        assertTrue(confirmed.settings.secureDns)
        assertTrue(confirmed.settings.networkLock)
        assertTrue(confirmed.settings.autoPause)
    }

    @Test
    fun rejectsUnsafeExternalProfileEvenBeforeConfirming() {
        assertThrows(IllegalArgumentException::class.java) {
            IncomingImport.preview("socks5://example.org:1080", strict = true)
        }
        val preview = IncomingImport.preview("hy2://example-credential@example.org:443#Demo", strict = true)
        assertEquals(1, preview.count)
        assertFalse(preview.summary.contains("example-credential"))
    }

    @Test
    fun onlyExplicitlyDisconnectedClientCanOmitProxy() {
        val connected = VpnStatus.Connected(
            pingMs = 20,
            localPort = 39275,
            profileIndex = 0,
            appProxyPort = 41234,
            appProxyToken = "tok",
        )
        assertEquals(41234 to "tok", connected.requestProxyAuth())
        val degradedWithApp = VpnStatus.Degraded("offline", appProxyPort = 41235, appProxyToken = "tok2")
        assertEquals(41235 to "tok2", degradedWithApp.requestProxyAuth())
        assertNull(VpnStatus.Disconnected.requestProxyAuth())
        assertEquals(Proxy.NO_PROXY, requestProxy(null))
        val unavailable = listOf(
            VpnStatus.Paused("ru.example", "App"),
            VpnStatus.Degraded("offline"),
            VpnStatus.Connecting("wait"),
            VpnStatus.Error("error"),
            connected.copy(appProxyPort = 0),
            connected.copy(appProxyToken = ""),
        )
        for (status in unavailable) assertThrows(IllegalStateException::class.java) { status.requestProxyAuth() }
        assertThrows(IllegalArgumentException::class.java) { requestProxy(0) }
        assertThrows(IllegalStateException::class.java) {
            SubscriptionClient.fetch("https://example.invalid/list", 39275) { true }
        }
        assertThrows(IllegalStateException::class.java) { UpdateManager.check("1.3.4", 39275) { true } }
    }

    @Test
    fun subscriptionSendsConnectOnlyToConfiguredLoopbackProxy() {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 2_500
            val firstRequest = FutureTask {
                server.accept().use { socket ->
                    socket.soTimeout = 2_500
                    val reader = socket.getInputStream().bufferedReader()
                    val request = reader.readLine()
                    while (!reader.readLine().isNullOrEmpty()) Unit
                    socket.getOutputStream().write(
                        "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".toByteArray(),
                    )
                    request
                }
            }
            thread(isDaemon = true) { firstRequest.run() }
            assertThrows(IllegalStateException::class.java) {
                SubscriptionClient.fetch("https://example.invalid/private-path", server.localPort)
            }
            assertTrue(firstRequest.get().startsWith("CONNECT example.invalid:443 "))
        }
    }

    @Test
    fun validatesGithubDigestPathAndVersion() {
        val name = "VIP-VPN-Android-1.3.4.apk"
        val url = "https://github.com/${UpdateManager.REPO}/releases/download/v1.3.4/$name"
        val sha = "a".repeat(64)
        val apk = UpdateManager.AssetPayload(name, url, 20_000_000, "sha256:$sha")
        val checksum = UpdateManager.AssetPayload("$name.sha256", "$url.sha256", 90)
        fun select(first: UpdateManager.AssetPayload = apk, second: UpdateManager.AssetPayload = checksum) =
            (UpdateManager.selectAndroidRelease(
                UpdateManager.ReleasePayload("v1.3.4", listOf(first, second)),
                "1.3.3",
            ) as UpdateManager.UpdateCheckResult.Available).release
        val release = select()
        assertEquals(sha, UpdateManager.expectedChecksum(release, "$sha  $name"))
        assertThrows(SecurityException::class.java) { UpdateManager.expectedChecksum(release, "b".repeat(64)) }
        assertThrows(IllegalArgumentException::class.java) { select(apk.copy(digest = "sha256:bad")) }
        assertThrows(IllegalArgumentException::class.java) { select(apk.copy(browserDownloadUrl = url + "?x=y")) }
        assertThrows(IllegalArgumentException::class.java) {
            select(apk.copy(browserDownloadUrl = url.replace("v1.3.4/", "v1.3.3/")))
        }
        assertThrows(IllegalArgumentException::class.java) {
            select(second = checksum.copy(browserDownloadUrl = url.replace(UpdateManager.REPO, "other/repo") + ".sha256"))
        }
        assertThrows(IllegalStateException::class.java) { select(apk.copy(name = "vip-random.apk")) }
    }

    @Test
    fun failedSaveLeavesLastEncryptedStateReadable() {
        val temp = Files.createTempDirectory("vip-android-regression").toFile()
        try {
            val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            val store = EncryptedStore(directory = temp, keyProvider = { key })
            val first = AppState(settings = Settings(mtu = 1370))
            val second = AppState(settings = Settings(mtu = 1440))
            store.saveState(first)
            store.saveState(second)
            assertEquals(second, store.loadState())
            assertTrue(temp.resolve("${EncryptedStore.DEFAULT_FILE_NAME}.tmp").mkdir())
            assertThrows(IOException::class.java) { store.saveState(first) }
            assertEquals(second, store.loadState())
        } finally {
            temp.deleteRecursively()
        }
    }

    @Test
    fun clipboardPrefillOnlyMatchesVpnPayloads() {
        assertTrue(isPrefillableVpnText("vless://uuid@example.org:443#Test"))
        assertTrue(isPrefillableVpnText("  HY2://pass@example.org:443"))
        assertTrue(isPrefillableVpnText("[Interface]\nPrivateKey = abc"))
        assertTrue(isPrefillableVpnText("""{"format":"vip-vpn-config","version":1}"""))
        assertFalse(isPrefillableVpnText(""))
        assertFalse(isPrefillableVpnText("my secret password"))
        assertFalse(isPrefillableVpnText("https://example.org/notes"))
    }
}
