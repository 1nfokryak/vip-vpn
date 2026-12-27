package com.mistmanager.vipvpn.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files
import java.security.GeneralSecurityException
import javax.crypto.KeyGenerator

class BundleCodecTest {
    @Test
    fun verifySettingsValidation() {
        assertThrows(IllegalArgumentException::class.java) {
            Settings(probe = "http://example.org/").validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(probe = "https://example.org/", mtu = 256).validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(probe = "https://example.org/", mtu = 1400, port = 0).validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(probe = "https://example.org/", mtu = 1400, port = 4000, dns = "127.0.0.1").validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(probe = "https://example.org/check\nline").validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(probe = "https://example.org/check path").validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(probe = "https://example.org:0/generate_204").validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(autoPausePackages = List(513) { "com.example.app$it" }).validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(autoPausePackages = listOf("com.example.bad\nname")).validate()
        }
        Settings(probe = "https://example.org/", mtu = 1400, port = 4000, dns = "9.9.9.9").validate()
    }

    @Test
    fun duplicatesMerge() {
        val p = ProfileParser.createProfile("hy2://pass@example.org", "")
        val (merged, added) = AppState().merge(listOf(p, p.copy()))
        assertEquals(1, added)
        assertEquals(1, merged.profiles.size)
        assertEquals(0, merged.selected)
    }

    @Test
    fun bundleRoundTripAndExportStripsKeys() {
        val routes = RoutingPolicy().insert("example.org", RoutePath.Vpn).first
        val settings = Settings(
            networkLock = true,
            reserve = List(32) { 7 },
            routes = routes,
            mode = VpnMode.System,
        )
        assertEquals(VpnMode.Tun, settings.mode.effectiveAndroidMode())

        val exported = BundleCodec.exportSettings(settings)
        assertTrue(BundleCodec.isBundleText(exported))
        assertTrue(exported.contains(""""network_lock": true"""))
        assertTrue(exported.contains(""""secure_dns": true"""))
        assertTrue(exported.contains(""""tls_retry": true"""))
        assertTrue(exported.contains(""""mode": "System""""))

        val parsed = BundleCodec.parse(exported)
        assertEquals(BUNDLE_FORMAT, parsed.format)
        assertEquals(BUNDLE_VERSION, parsed.version)
        assertTrue(parsed.profiles.isEmpty())
        assertTrue(parsed.settings.networkLock)
        assertNull(parsed.settings.reserve)
        assertEquals(1, parsed.settings.routes.rules.size)

        val (applied, added) = AppState().applyBundle(parsed)
        assertEquals(0, added)
        assertTrue(applied.settings.networkLock)
        assertEquals(1, applied.settings.routes.rules.size)
    }

    @Test
    fun bundleParseClearsReserveAndApplyPreservesLocalReserve() {
        val p1 = ProfileParser.createProfile("hy2://secret1@one.example.org:443#One", "")
        val p2 = ProfileParser.createProfile("hy2://secret2@two.example.org:443#Two", "")
        val reserve = p2.identity().map { it.toInt() and 0xFF }
        val settings = Settings(reserve = reserve)
        val exported = BundleCodec.exportBundle(settings, listOf(p1, p2))
        val parsed = BundleCodec.parse(exported)
        assertEquals(2, parsed.profiles.size)
        assertNull(parsed.settings.reserve)

        val (emptyApplied, added) = AppState().applyBundle(parsed)
        assertEquals(2, added)
        assertNull(emptyApplied.reserveProfile())

        val initial = AppState(
            profiles = listOf(p1, p2),
            selected = 0,
            settings = Settings(reserve = reserve),
        )
        val (kept, _) = initial.applyBundle(parsed)
        assertEquals(reserve, kept.settings.reserve)
        assertEquals("Two", kept.reserveProfile()?.name)
    }

    @Test
    fun bundleParseSanitizesProfileNames() {
        val raw = """
            {
              "format": "vip-vpn-config",
              "version": 1,
              "settings": {"strict": true},
              "profiles": [
                {"name": "  Bad\n\r\u0007Name\t  ", "key": "hy2://secret@example.org:443#orig"}
              ]
            }
        """.trimIndent()
        val parsed = BundleCodec.parse(raw)
        assertEquals(1, parsed.profiles.size)
        val sanitized = parsed.profiles[0].name
        assertTrue(sanitized.isNotBlank())
        assertEquals(sanitized.trim(), sanitized)
        assertTrue(sanitized.none { it.isISOControl() })
        assertFalse(sanitized.contains('\n'))
        assertFalse(sanitized.contains('\r'))
    }

    @Test
    fun applyBundlePreservesSecurityFlagsAndLocalAutoPauseWhenOmitted() {
        val old = AppState(
            settings = Settings(
                strict = true,
                secureDns = true,
                networkLock = true,
                autoPause = true,
                autoPausePackages = listOf("ru.example.bank"),
            ),
        )
        val raw = """
            {
              "format": "vip-vpn-config",
              "version": 1,
              "settings": {
                "strict": false,
                "secure_dns": false,
                "network_lock": false,
                "dns": "1.1.1.1"
              },
              "profiles": []
            }
        """.trimIndent()
        val parsed = BundleCodec.parse(raw)
        val (applied, _) = old.applyBundle(parsed)
        assertEquals("1.1.1.1", applied.settings.dns)
        assertTrue(applied.settings.strict)
        assertTrue(applied.settings.secureDns)
        assertTrue(applied.settings.networkLock)
        assertTrue(applied.settings.autoPause)
        assertEquals(listOf("ru.example.bank"), applied.settings.autoPausePackages)
    }

    @Test
    fun bundleRejectsBadVersionAndInsecureKey() {
        val badVer = """{"format":"vip-vpn-config","version":99,"settings":{},"profiles":[]}"""
        assertThrows(IllegalArgumentException::class.java) { BundleCodec.parse(badVer) }

        val badFmt = """{"format":"other","version":1,"settings":{},"profiles":[]}"""
        assertThrows(IllegalArgumentException::class.java) { BundleCodec.parse(badFmt) }

        val insecure = """{"format":"vip-vpn-config","version":1,"settings":{"strict":true},"profiles":[{"name":"bad","key":"http://user:pass@example.org:8080"}]}"""
        assertThrows(IllegalArgumentException::class.java) { BundleCodec.parse(insecure) }

        val withOk = """{"format":"vip-vpn-config","version":1,"settings":{"strict":true},"profiles":[{"name":"ok","key":"hy2://secret@example.org:443#ok"}]}"""
        val b = BundleCodec.parse(withOk)
        val (state, added) = AppState().applyBundle(b)
        assertEquals(1, added)
        assertEquals(1, state.profiles.size)
        assertEquals("ok", state.profiles[0].name)
    }

    @Test
    fun windowsSerdeJsonCompatibility() {
        val windowsJson = """
            {
              "format": "vip-vpn-config",
              "version": 1,
              "settings": {
                "mode": "System",
                "port": 20808,
                "mtu": 1400,
                "dns": "1.1.1.1",
                "probe": "https://www.gstatic.com/generate_204",
                "tray": true,
                "retry": true,
                "auto": true,
                "routes": {
                  "default": "Vpn",
                  "rules": [
                    {"target": {"Domain": "example.org"}, "path": "Direct"},
                    {"target": {"Program": "chrome.exe"}, "path": "Vpn"},
                    {"target": {"File": "C:\\Tools\\app.exe"}, "path": "Direct"},
                    {"target": {"Network": ["10.0.0.0", 8]}, "path": "Direct"}
                  ]
                },
                "secure_dns": true,
                "strict": true,
                "tls_retry": false,
                "network_lock": true,
                "reserve": null
              },
              "profiles": []
            }
        """.trimIndent()
        val parsed = BundleCodec.parse(windowsJson)
        assertEquals(VpnMode.System, parsed.settings.mode)
        assertEquals(VpnMode.Tun, parsed.settings.mode.effectiveAndroidMode())
        assertEquals("1.1.1.1", parsed.settings.dns)
        assertFalse(parsed.settings.tlsRetry)
        assertTrue(parsed.settings.networkLock)
        assertEquals(4, parsed.settings.routes.rules.size)
        assertNull(parsed.settings.reserve)
    }

    @Test
    fun aesGcmRoundTripAndTamperDetectionAndStore() {
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val raw = "unique-private-test-credential".toByteArray(Charsets.UTF_8)
        val sealed = AesGcmCipher.encrypt(raw, key)

        assertFalse(String(sealed, Charsets.ISO_8859_1).contains("unique-private-test-credential"))
        assertArrayEquals(raw, AesGcmCipher.decrypt(sealed, key))

        val tampered = sealed.copyOf()
        tampered[tampered.size / 2] = (tampered[tampered.size / 2].toInt() xor 42).toByte()
        assertThrows(GeneralSecurityException::class.java) {
            AesGcmCipher.decrypt(tampered, key)
        }

        val tempDir = Files.createTempDirectory("vip-vpn-store-test").toFile()
        try {
            val store = EncryptedStore(directory = tempDir, keyProvider = { key })
            val profile = ProfileParser.createProfile("hy2://secret@example.org:443#Demo", "")
            val state = AppState(
                profiles = listOf(profile),
                selected = 0,
                settings = Settings(networkLock = true),
            )
            store.saveState(state)
            val loaded = store.loadState()
            assertEquals(1, loaded.profiles.size)
            assertEquals("Demo", loaded.profiles[0].name)
            assertTrue(loaded.settings.networkLock)
            assertNotNull(loaded.current())
            assertTrue(store.delete())
            assertTrue(store.loadState().profiles.isEmpty())
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun blockQuicBundleRoundTripAndPreview() {
        val defaultSettings = Settings()
        assertTrue(defaultSettings.blockQuic)

        val disabled = Settings(blockQuic = false)
        val exported = BundleCodec.exportSettings(disabled)
        assertTrue(exported.contains(""""block_quic": false"""))

        val parsed = BundleCodec.parse(exported)
        assertFalse(parsed.settings.blockQuic)

        val (applied, _) = AppState().applyBundle(parsed)
        assertFalse(applied.settings.blockQuic)

        val previewDisabled = IncomingImport.preview(exported, strict = true).summary
        assertTrue(previewDisabled.contains("Блокировка QUIC (UDP/443): выкл"))

        val exportedEnabled = BundleCodec.exportSettings(defaultSettings)
        assertTrue(exportedEnabled.contains(""""block_quic": true"""))
        val previewEnabled = IncomingImport.preview(exportedEnabled, strict = true).summary
        assertFalse(previewEnabled.contains("Блокировка QUIC"))

        // Старый bundle без поля block_quic получает значение по умолчанию true.
        val legacyJson = """{"format":"vip-vpn-config","version":1,"settings":{},"profiles":[]}"""
        val legacyParsed = BundleCodec.parse(legacyJson)
        assertTrue(legacyParsed.settings.blockQuic)
    }
}
