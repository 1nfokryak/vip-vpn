package com.mistmanager.vipvpn.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.Authenticator
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.URL
import java.nio.file.Files
import java.security.MessageDigest
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

class UpdateManagerTest {
    @Test
    fun versionCompare() {
        assertEquals(Triple(1, 2, 1), UpdateManager.parseVersion("1.2.1"))
        assertEquals(Triple(1, 3, 0), UpdateManager.parseVersion("v1.3.0"))
        assertEquals(Triple(2, 0, 10), UpdateManager.parseVersion("V2.0.10"))

        assertTrue(UpdateManager.isNewer("v1.3.1", "1.3.0"))
        assertTrue(UpdateManager.isNewer("1.4.0", "v1.3.0"))
        assertFalse(UpdateManager.isNewer("1.3.0", "1.3.0"))
        assertFalse(UpdateManager.isNewer("v1.3.0", "1.3.0"))
        assertFalse(UpdateManager.isNewer("1.2.9", "1.3.0"))
        assertFalse(UpdateManager.isNewer("1.3.1-rc1", "1.3.0"))

        for (bad in listOf("", "1.2", "1.2.3.4", "1.2.3-rc1", "vv1.2.3", "v1..2", "1. 2.3", "v")) {
            assertNull("Expected null for $bad", UpdateManager.parseVersion(bad))
        }
    }

    @Test
    fun trustedUrls() {
        for (ok in listOf(
            "https://api.github.com/repos/1nfokryak/vip-vpn/releases/latest",
            "https://github.com/1nfokryak/vip-vpn/releases/download/v1.3.1/VIP-VPN-Android-1.3.1.apk",
            "https://OBJECTS.GITHUBUSERCONTENT.COM/path/to/asset",
            "https://release-assets.githubusercontent.com/file.apk",
        )) {
            assertTrue("Expected trusted: $ok", UpdateManager.isTrustedUrl(ok))
        }

        for (bad in listOf(
            "http://github.com/1nfokryak/vip-vpn",
            "https://user@github.com/1nfokryak/vip-vpn",
            "https://user:pass@api.github.com/repos/1nfokryak/vip-vpn",
            "https://github.com.evil.org/file.apk",
            "https://raw.githubusercontent.com/1nfokryak/vip-vpn/main/a",
            "https://127.0.0.1/file.apk",
            "https://github.com:8443/file.apk",
            "file:///sdcard/app.apk",
            "not a url",
        )) {
            assertFalse("Expected rejected: $bad", UpdateManager.isTrustedUrl(bad))
        }
    }

    @Test
    fun sha256ParsingAndVerification() {
        val lower = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val upper = lower.uppercase()
        assertEquals(lower, UpdateManager.parseSha256(lower))
        assertEquals(lower, UpdateManager.parseSha256("\uFEFF  $upper  VIP-VPN-Android-1.3.1.apk\r\n"))

        val bytes = "test-apk-payload".toByteArray(Charsets.UTF_8)
        val realHash = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        assertTrue(UpdateManager.verifyStreamSha256(bytes, "$realHash  VIP-VPN-Android-1.3.1.apk"))
        assertFalse(UpdateManager.verifyStreamSha256(bytes, lower))
    }

    @Test
    fun assetSelection() {
        val base = "https://github.com/1nfokryak/vip-vpn/releases/download/v1.4.0"
        val payload = UpdateManager.ReleasePayload(
            tagName = "v1.4.0",
            assets = listOf(
                UpdateManager.AssetPayload("VIP.VPN.by.mistmanager.exe", "$base/VIP.VPN.by.mistmanager.exe", 100),
                UpdateManager.AssetPayload("VIP-VPN-Android-1.4.0.apk", "$base/VIP-VPN-Android-1.4.0.apk", 250_000_000),
                UpdateManager.AssetPayload("VIP-VPN-Android-1.4.0.apk.sha256", "$base/VIP-VPN-Android-1.4.0.apk.sha256", 90),
            ),
        )
        val res = UpdateManager.selectAndroidRelease(payload, "1.3.0")
        assertTrue(res is UpdateManager.UpdateCheckResult.Available)
        val rel = (res as UpdateManager.UpdateCheckResult.Available).release
        assertEquals("1.4.0", rel.version)
        assertEquals("VIP-VPN-Android-1.4.0.apk", rel.apkName)

        val upToDate = UpdateManager.selectAndroidRelease(payload, "1.4.0")
        assertTrue(upToDate is UpdateManager.UpdateCheckResult.UpToDate)
    }

    @Test(expected = IllegalStateException::class)
    fun rejectsReleaseWithoutAndroidApk() {
        val base = "https://github.com/1nfokryak/vip-vpn/releases/download/v1.4.0"
        val payload = UpdateManager.ReleasePayload(
            tagName = "v1.4.0",
            assets = listOf(
                UpdateManager.AssetPayload("VIP.VPN.by.mistmanager.exe", "$base/VIP.VPN.by.mistmanager.exe", 100),
                UpdateManager.AssetPayload("VIP.VPN.by.mistmanager.exe.sha256", "$base/VIP.VPN.by.mistmanager.exe.sha256", 90),
            ),
        )
        UpdateManager.selectAndroidRelease(payload, "1.3.0")
    }

    @Test
    fun canonicalPathAndMetadataVerification() {
        val cacheDir = Files.createTempDirectory("vip-upd-path-test").toFile()
        try {
            val updatesDir = File(cacheDir, UpdateManager.UPDATE_DIR_NAME).apply { mkdirs() }
            val validApk = File(updatesDir, UpdateManager.UPDATE_APK_NAME)
            val checked = UpdateManager.verifyApkCanonicalPath(validApk, cacheDir)
            assertEquals(validApk.canonicalPath, checked.canonicalPath)

            val outside = File(cacheDir, "evil.apk")
            assertThrows(SecurityException::class.java) {
                UpdateManager.verifyApkCanonicalPath(outside, cacheDir)
            }
            val traversal = File(updatesDir, "../evil.apk")
            assertThrows(SecurityException::class.java) {
                UpdateManager.verifyApkCanonicalPath(traversal, cacheDir)
            }
        } finally {
            cacheDir.deleteRecursively()
        }

        val cert = setOf("a".repeat(64))
        UpdateManager.verifyApkMetadata(
            expectedPackage = "com.mistmanager.vipvpn",
            archivePackage = "com.mistmanager.vipvpn",
            installedVersionCode = 10L,
            archiveVersionCode = 11L,
            installedCertDigests = cert,
            archiveCertDigests = cert,
        )
        assertThrows(SecurityException::class.java) {
            UpdateManager.verifyApkMetadata("com.mistmanager.vipvpn", "com.evil.app", 10L, 11L, cert, cert)
        }
        assertThrows(SecurityException::class.java) {
            UpdateManager.verifyApkMetadata("com.mistmanager.vipvpn", "com.mistmanager.vipvpn", 10L, 10L, cert, cert)
        }
        assertThrows(SecurityException::class.java) {
            UpdateManager.verifyApkMetadata("com.mistmanager.vipvpn", "com.mistmanager.vipvpn", 10L, 11L, cert, setOf("b".repeat(64)))
        }
        assertThrows(SecurityException::class.java) {
            UpdateManager.verifyApkMetadata("com.mistmanager.vipvpn", "com.mistmanager.vipvpn", 10L, 11L, emptySet(), emptySet())
        }
    }

    @Test
    fun appProxyAuthHandles407AndScopesCredentialsToLoopbackProxyPort() {
        val token = "unit-test-probe-token"
        val expectedHeader = "Basic " + Base64Codec.encodeStandard("app:$token".toByteArray(Charsets.UTF_8))
        val receivedAuth = CopyOnWriteArrayList<String>()
        val requests = AtomicInteger(0)

        ServerSocket(0, 8, InetAddress.getByName("127.0.0.1")).use { server ->
            val port = server.localPort
            server.soTimeout = 5_000
            val proxyThread = thread(isDaemon = true) {
                repeat(2) {
                    val sock = try {
                        server.accept()
                    } catch (_: Exception) {
                        return@thread
                    }
                    sock.use { s ->
                        s.soTimeout = 3_000
                        val reader = BufferedReader(InputStreamReader(s.getInputStream(), Charsets.US_ASCII))
                        val reqLine = reader.readLine() ?: return@use
                        var auth = ""
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            if (line.startsWith("Proxy-Authorization:", ignoreCase = true)) {
                                auth = line.substringAfter(':').trim()
                            }
                        }
                        requests.incrementAndGet()
                        receivedAuth.add(auth)
                        val resp = if (auth.isEmpty()) {
                            "HTTP/1.1 407 Proxy Authentication Required\r\n" +
                                "Proxy-Authenticate: Basic realm=\"VIP\"\r\n" +
                                "Content-Length: 0\r\nConnection: close\r\n\r\n"
                        } else {
                            val body = "ok:$reqLine"
                            "HTTP/1.1 200 OK\r\n" +
                                "Content-Length: ${body.length}\r\nConnection: close\r\n\r\n$body"
                        }
                        s.getOutputStream().write(resp.toByteArray(Charsets.US_ASCII))
                        s.getOutputStream().flush()
                    }
                }
            }

            try {
                AppProxyAuth.withProxyAuth(port, token) {
                    // Scoping checks: exact loopback proxy matches, other host/port/type do not
                    val matched = Authenticator.requestPasswordAuthentication(
                        "127.0.0.1",
                        InetAddress.getByName("127.0.0.1"),
                        port,
                        "http",
                        "VIP",
                        "Basic",
                        null,
                        Authenticator.RequestorType.PROXY,
                    )
                    assertEquals("app", matched?.userName)
                    assertEquals(token, matched?.password?.concatToString())

                    assertNull(
                        Authenticator.requestPasswordAuthentication(
                            "127.0.0.1",
                            InetAddress.getByName("127.0.0.1"),
                            port + 1,
                            "http",
                            "VIP",
                            "Basic",
                            null,
                            Authenticator.RequestorType.PROXY,
                        ),
                    )
                    assertNull(
                        Authenticator.requestPasswordAuthentication(
                            "192.0.2.1",
                            InetAddress.getByName("192.0.2.1"),
                            port,
                            "http",
                            "VIP",
                            "Basic",
                            null,
                            Authenticator.RequestorType.PROXY,
                        ),
                    )
                    assertNull(
                        Authenticator.requestPasswordAuthentication(
                            "127.0.0.1",
                            InetAddress.getByName("127.0.0.1"),
                            port,
                            "http",
                            "VIP",
                            "Basic",
                            null,
                            Authenticator.RequestorType.SERVER,
                        ),
                    )

                    val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port))
                    val conn = URL("http://example.invalid/test").openConnection(proxy) as HttpURLConnection
                    conn.connectTimeout = 3_000
                    conn.readTimeout = 3_000
                    try {
                        assertEquals(200, conn.responseCode)
                        val body = conn.inputStream.bufferedReader(Charsets.US_ASCII).readText()
                        assertTrue(body.startsWith("ok:GET http://example.invalid/test"))
                    } finally {
                        conn.disconnect()
                    }
                }
            } finally {
                proxyThread.join(3_000)
            }
        }

        assertEquals(2, requests.get())
        assertEquals("", receivedAuth[0])
        assertEquals(expectedHeader, receivedAuth[1])
    }

    @Test
    fun subscriptionRejectsLoopbackAndPrivateHosts() {
        for (bad in listOf(
            "https://127.0.0.1/sub",
            "https://localhost/sub",
            "https://192.168.1.1/sub",
        )) {
            assertThrows("Expected rejection for $bad", IllegalArgumentException::class.java) {
                SubscriptionClient.validateHttpsUrl(bad)
            }
        }
    }
}
