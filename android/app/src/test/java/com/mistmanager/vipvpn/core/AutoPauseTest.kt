package com.mistmanager.vipvpn.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoPauseTest {
    @Test
    fun russianAppsPresetMatchesExpectedApps() {
        val expectedRussian = listOf(
            "ru.sberbankmobile",
            "ru.gosuslugi.pos",
            "ru.ozon.app.android",
            "ru.pyaterochka.app.browser",
            "ru.yandex.taxi",
            "com.idamob.tinkoff.android",
            "com.tinkoff.mvno",
            "com.tbank.app",
            "ru.ozon.fintech.finance",
            "com.ozon.fintech.finance",
            "logo.com.mbanking",
            "com.openbank",
            "com.sberbank.sberbankid",
            "com.sberbank.online",
            "com.alfabank.app",
            "com.alfabank.mobile.android",
            "com.vtb.mobilebank",
            "com.vtb.invest",
            "com.gazprombank.android",
            "com.gazprombank.mobile",
            "com.sovcombank.halva",
            "com.raiffeisen.mobile",
            "com.pochtabank.mobile",
            "com.gosuslugi.culture",
            "com.ozon.app",
            "com.wildberries.ru",
            "com.wildberries.seller",
            "com.yandex.bank",
            "com.yandex.lavka",
            "com.yandex.yamb",
            "com.yandex.bluecollars",
            "com.yandex.go",
            "com.yandex.searchapp",
            "com.yandex.pay",
            "com.yandex.eda",
            "com.yandex.market",
            "com.yandex.music",
            "com.vkontakte.android",
            "com.vk.im",
            "com.vk.clips",
            "com.vk.vkvideo",
            "com.vk.music",
            "com.avito.android",
            "com.deliveryclub",
            "com.apegroup.mcdonaldsrussia",
            "com.gnivts.selfemployed",
            "com.programmisty.emiasapp",
            "com.punicapp.whoosh",
            "com.icemobile.lenta.prod",
            "com.lentaskidok2.com",
            "com.ru.verniy",
            "biz.growapp.winline",
            "online.apibank.winwork",
            "  RU.NSPK.MirPay  ",
        )
        for (pkg in expectedRussian) {
            assertTrue("Expected Russian app: $pkg", RussianAppsPreset.isRussianApp(pkg))
        }
    }

    @Test
    fun russianAppsPresetRejectsNonRussianBrowsersSystemAndVpns() {
        val expectedRejected = listOf(
            "",
            "   ",
            "android",
            "com.android.systemui",
            "com.android.settings",
            "com.android.chrome",
            "com.google.android.youtube",
            "com.google.android.gm",
            "com.yandex.browser",
            "com.yandex.browser.alpha",
            "com.yandex.browser.lite",
            "com.yandex.android.keyboard",
            "org.mozilla.firefox",
            "org.mozilla.focus",
            "com.opera.browser",
            "com.opera.mini.native",
            "com.microsoft.emmx",
            "com.brave.browser",
            "com.discord",
            "org.telegram.messenger",
            "com.mistmanager.vipvpn",
            "dev.hexasoftware.v2box",
            "su.happ.proxy",
            "com.v2raytun.android",
            "com.vanyavpn.app",
            "com.windscribe.vpn",
            "com.wireguard.android",
            "com.zaneschepke.wireguardautotunnel",
        )
        for (pkg in expectedRejected) {
            assertFalse("Expected rejected app: $pkg", RussianAppsPreset.isRussianApp(pkg))
        }
    }

    @Test
    fun detectInstalledRussianAppsFiltersDeduplicatesAndSorts() {
        val installed = listOf(
            "com.yandex.browser",
            "ru.sberbankmobile",
            "com.discord",
            "com.ozon.app",
            "ru.sberbankmobile",
            "com.mistmanager.vipvpn",
            "com.avito.android",
            "ru.pyaterochka.app.browser",
        )
        assertEquals(
            listOf(
                "com.avito.android",
                "com.ozon.app",
                "ru.pyaterochka.app.browser",
                "ru.sberbankmobile",
            ),
            RussianAppsPreset.detectInstalledRussianApps(installed),
        )
    }

    @Test
    fun settingsValidationChecksAutoPausePackages() {
        Settings(autoPause = true, autoPausePackages = List(512) { "ru.app.$it" }).validate()

        assertThrows(IllegalArgumentException::class.java) {
            Settings(autoPausePackages = List(513) { "ru.app.$it" }).validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(autoPausePackages = listOf("")).validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(autoPausePackages = listOf("   ")).validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(autoPausePackages = listOf(" ru.sberbankmobile")).validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(autoPausePackages = listOf("ru.sberbankmobile ")).validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(autoPausePackages = listOf("a".repeat(256))).validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(autoPausePackages = listOf("ru.app\nname")).validate()
        }
        assertThrows(IllegalArgumentException::class.java) {
            Settings(autoPausePackages = listOf("ru.app\u0000name")).validate()
        }
    }

    @Test
    fun bundleCodecRoundTripsAutoPauseAndLoadsLegacyJson() {
        val settings = Settings(
            autoPause = true,
            autoPausePackages = listOf("ru.sberbankmobile", "com.ozon.app"),
            reserve = List(32) { 5 },
        )
        val exported = BundleCodec.exportSettings(settings)
        assertTrue(exported.contains(""""auto_pause": true"""))
        assertTrue(exported.contains(""""auto_pause_packages":"""))
        assertTrue(exported.contains(""""ru.sberbankmobile""""))
        assertTrue(exported.contains(""""com.ozon.app""""))

        val parsed = BundleCodec.parse(exported)
        assertTrue(parsed.settings.autoPause)
        assertEquals(listOf("ru.sberbankmobile", "com.ozon.app"), parsed.settings.autoPausePackages)
        assertNull(parsed.settings.reserve)
        assertTrue(parsed.profiles.isEmpty())

        val legacyJson = """
            {
              "format": "vip-vpn-config",
              "version": 1,
              "settings": {
                "mode": "Tun",
                "port": 20808,
                "mtu": 1400,
                "dns": "9.9.9.9",
                "probe": "https://www.gstatic.com/generate_204",
                "tray": true,
                "retry": true,
                "auto": false,
                "routes": {"default": "Vpn", "rules": []},
                "secure_dns": true,
                "strict": true,
                "tls_retry": true,
                "network_lock": false,
                "reserve": null
              },
              "profiles": []
            }
        """.trimIndent()
        val legacyParsed = BundleCodec.parse(legacyJson)
        assertFalse(legacyParsed.settings.autoPause)
        assertTrue(legacyParsed.settings.autoPausePackages.isEmpty())
    }

    @Test
    fun stateMachinePausesInstantlyIgnoresTransientOverlaysAndHandlesSwitching() {
        val sm = AutoPauseStateMachine(resumeDebounceMs = 1_200L)
        val paused = setOf("ru.sberbankmobile", "com.ozon.app")

        assertEquals(AutoPauseMode.Inactive, sm.mode)
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("ru.sberbankmobile", paused, 0L))
        assertEquals(AutoPauseMode.Inactive, sm.mode)

        sm.onVpnConnected()
        assertEquals(AutoPauseMode.ActiveVpn, sm.mode)
        assertNull(sm.pausedByPackage)

        // Blank and transient overlays are ignored before pause
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("", paused, 50L))
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("com.android.systemui", paused, 60L))

        // Instant pause on Russian app
        assertEquals(
            AutoPauseDecision.Pause("ru.sberbankmobile"),
            sm.onForegroundPackage("ru.sberbankmobile", paused, 100L),
        )
        assertEquals(AutoPauseMode.AutoPaused, sm.mode)
        assertEquals("ru.sberbankmobile", sm.pausedByPackage)

        // Transient overlays (keyboard, SystemUI, self, permission controller, IME) do not trigger resume
        val overlays = listOf(
            "com.android.systemui",
            "android",
            "com.mistmanager.vipvpn",
            "com.google.android.inputmethod.latin",
            "com.samsung.android.honeyboard",
            "com.touchtype.swiftkey",
            "com.yandex.android.keyboard",
            "com.emoji.coolkeyboard",
            "com.chinese.keyboard.for.android",
            "com.google.android.permissioncontroller",
            "com.android.permissioncontroller",
            "com.google.android.packageinstaller",
            "com.android.packageinstaller",
            "com.miui.aod",
            "com.samsung.android.app.aodservice",
            "com.oneplus.aod",
            "com.oplus.aod",
            "com.transsion.aod",
            "com.android.inputmethod.latin",
            "com.custom.mykeyboard.app",
            "com.vendor.ime.service",
            "ime.helper",
            "com.vendor.ime",
        )
        for ((index, overlay) in overlays.withIndex()) {
            assertTrue("Expected transient overlay: $overlay", sm.isTransientOverlay(overlay))
            assertEquals(AutoPauseDecision.None, sm.onForegroundPackage(overlay, paused, 200L + index * 500L))
        }
        assertFalse(sm.isTransientOverlay("com.crime.app"))
        assertFalse(sm.isTransientOverlay("com.timer.app"))
        assertEquals(AutoPauseMode.AutoPaused, sm.mode)
        assertEquals(AutoPauseDecision.None, sm.onTick(50_000L))

        // Switching between two Russian apps keeps VPN paused and updates pausedByPackage
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("com.ozon.app", paused, 51_000L))
        assertEquals(AutoPauseMode.AutoPaused, sm.mode)
        assertEquals("com.ozon.app", sm.pausedByPackage)
    }

    @Test
    fun stateMachineFlickerCancelsResumeTimerAndOnTickResumesAfterDebounce() {
        val sm = AutoPauseStateMachine(resumeDebounceMs = 1_200L)
        val paused = setOf("ru.sberbankmobile")

        sm.onVpnConnected()
        assertEquals(
            AutoPauseDecision.Pause("ru.sberbankmobile"),
            sm.onForegroundPackage("ru.sberbankmobile", paused, 1_000L),
        )

        // Leave to launcher at t=2000
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("com.android.launcher3", paused, 2_000L))
        assertEquals(AutoPauseDecision.None, sm.onTick(3_199L))

        // Flicker back into Russian app cancels resume timer
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("ru.sberbankmobile", paused, 3_000L))
        assertEquals(AutoPauseDecision.None, sm.onTick(10_000L))
        assertEquals(AutoPauseMode.AutoPaused, sm.mode)

        // Leave again to launcher at t=11000, wait 1200ms -> onTick resumes
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("com.android.launcher3", paused, 11_000L))
        assertEquals(AutoPauseDecision.None, sm.onTick(12_199L))
        assertEquals(AutoPauseDecision.Resume, sm.onTick(12_200L))
        assertEquals(AutoPauseMode.ActiveVpn, sm.mode)
        assertNull(sm.pausedByPackage)
    }

    @Test
    fun stateMachineManualStopPreventsAutoResumeAndManualResumeRestoresActive() {
        val sm = AutoPauseStateMachine(resumeDebounceMs = 1_200L)
        val paused = setOf("ru.sberbankmobile")

        sm.onVpnConnected()
        assertEquals(
            AutoPauseDecision.Pause("ru.sberbankmobile"),
            sm.onForegroundPackage("ru.sberbankmobile", paused, 100L),
        )
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("com.launcher", paused, 200L))

        sm.onManualStop()
        assertEquals(AutoPauseMode.Inactive, sm.mode)
        assertNull(sm.pausedByPackage)
        assertEquals(AutoPauseDecision.None, sm.onTick(10_000L))
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("com.discord", paused, 10_500L))
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("ru.sberbankmobile", paused, 11_000L))
        assertEquals(AutoPauseMode.Inactive, sm.mode)

        sm.onVpnConnected()
        assertEquals(
            AutoPauseDecision.Pause("ru.sberbankmobile"),
            sm.onForegroundPackage("ru.sberbankmobile", paused, 12_000L),
        )
        sm.onManualResume()
        assertEquals(AutoPauseMode.ActiveVpn, sm.mode)
        assertNull(sm.pausedByPackage)
        assertEquals(AutoPauseDecision.None, sm.onTick(20_000L))
    }

    @Test
    fun stateMachineResumesViaForegroundAfterDebounce() {
        val sm = AutoPauseStateMachine(resumeDebounceMs = 1_200L)
        val paused = setOf("ru.sberbankmobile")

        sm.onVpnConnected()
        sm.onForegroundPackage("ru.sberbankmobile", paused, 100L)
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("com.discord", paused, 1_000L))
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("com.discord", paused, 2_199L))
        assertEquals(AutoPauseDecision.Resume, sm.onForegroundPackage("com.discord", paused, 2_200L))
        assertEquals(AutoPauseMode.ActiveVpn, sm.mode)
        assertNull(sm.pausedByPackage)
    }

    @Test
    fun stateMachineDefaultDebounceIs600MsAndLowercasesPackages() {
        val sm = AutoPauseStateMachine()
        assertEquals(600L, sm.resumeDebounceMs)
        val pausedMixed = setOf("RU.SberbankMobile")

        sm.onVpnConnected()
        assertEquals(
            AutoPauseDecision.Pause("ru.sberbankmobile"),
            sm.onForegroundPackage("Ru.SberbankMobile", pausedMixed, 100L),
        )
        assertEquals("ru.sberbankmobile", sm.pausedByPackage)
        // Still paused if same app stays in mixed-case list
        assertEquals(AutoPauseDecision.None, sm.onPackagesChanged(setOf("RU.SBERBANKMOBILE")))
        // Leaves to launcher at t=200 -> 599ms later still paused, 600ms resumes
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("com.launcher", pausedMixed, 200L))
        assertEquals(AutoPauseDecision.None, sm.onTick(799L))
        assertEquals(AutoPauseDecision.Resume, sm.onTick(800L))
        assertEquals(AutoPauseMode.ActiveVpn, sm.mode)
    }

    @Test
    fun stateMachineScreenOffResumesAfter15SecondsAndCancelsOnUnlock() {
        val sm = AutoPauseStateMachine()
        assertEquals(15_000L, sm.screenOffResumeDelayMs)
        val paused = setOf("ru.sberbankmobile")

        // В неактивном состоянии и при активном VPN выключение экрана игнорируется.
        sm.onScreenOff(1_000L)
        assertEquals(AutoPauseDecision.None, sm.onTick(20_000L))
        sm.onVpnConnected()
        sm.onScreenOff(2_000L)
        assertEquals(AutoPauseMode.ActiveVpn, sm.mode)

        // Пауза в русском приложении -> экран погас в t=10000.
        assertEquals(
            AutoPauseDecision.Pause("ru.sberbankmobile"),
            sm.onForegroundPackage("ru.sberbankmobile", paused, 5_000L),
        )
        sm.onScreenOff(10_000L)
        // Повторное событие выключения экрана не должно сдвигать исходный таймер.
        sm.onScreenOff(14_000L)
        assertEquals(AutoPauseDecision.None, sm.onTick(24_999L))
        assertEquals(AutoPauseMode.AutoPaused, sm.mode)
        assertEquals(AutoPauseDecision.Resume, sm.onTick(25_000L))
        assertEquals(AutoPauseMode.ActiveVpn, sm.mode)
        assertNull(sm.pausedByPackage)

        // Разблокировка до истечения 15 секунд отменяет автовозобновление.
        assertEquals(
            AutoPauseDecision.Pause("ru.sberbankmobile"),
            sm.onForegroundPackage("ru.sberbankmobile", paused, 30_000L),
        )
        sm.onScreenOff(31_000L)
        assertEquals(AutoPauseDecision.None, sm.onTick(45_999L))
        sm.onScreenUnlocked()
        assertEquals(AutoPauseDecision.None, sm.onTick(46_000L))
        assertEquals(AutoPauseDecision.None, sm.onTick(100_000L))
        assertEquals(AutoPauseMode.AutoPaused, sm.mode)
    }

    @Test
    fun stateMachineManualResumeSuppressesSamePackageUntilLeftOrCleared() {
        val sm = AutoPauseStateMachine()
        val paused = setOf("ru.sberbankmobile", "com.ozon.app")

        sm.onVpnConnected()
        assertEquals(
            AutoPauseDecision.Pause("ru.sberbankmobile"),
            sm.onForegroundPackage("ru.sberbankmobile", paused, 1_000L),
        )

        // Ручное возобновление подавляет повторную паузу для текущего русского приложения.
        sm.onManualResume()
        assertEquals(AutoPauseMode.ActiveVpn, sm.mode)
        assertNull(sm.pausedByPackage)
        assertEquals("ru.sberbankmobile", sm.suppressedPackage)

        // Повторное onVpnConnected() сохраняет suppressedPackage.
        sm.onVpnConnected()
        assertEquals("ru.sberbankmobile", sm.suppressedPackage)

        // Повторные события того же приложения и системные оверлеи не ставят VPN снова на паузу.
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("ru.sberbankmobile", paused, 2_000L))
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("com.miui.aod", paused, 2_500L))
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("ru.sberbankmobile", paused, 3_000L))
        assertEquals(AutoPauseMode.ActiveVpn, sm.mode)
        assertEquals("ru.sberbankmobile", sm.suppressedPackage)

        // Переход в другое приложение (не из списка) сбрасывает подавление, и возврат снова включает автопаузу.
        assertEquals(AutoPauseDecision.None, sm.onForegroundPackage("com.discord", paused, 4_000L))
        assertNull(sm.suppressedPackage)
        assertEquals(
            AutoPauseDecision.Pause("ru.sberbankmobile"),
            sm.onForegroundPackage("ru.sberbankmobile", paused, 5_000L),
        )
        assertEquals(AutoPauseMode.AutoPaused, sm.mode)

        // Переход на другое русское приложение при активном подавлении тоже снимает подавление и ставит паузу.
        sm.onManualResume()
        sm.onVpnConnected()
        assertEquals("ru.sberbankmobile", sm.suppressedPackage)
        assertEquals(
            AutoPauseDecision.Pause("com.ozon.app"),
            sm.onForegroundPackage("com.ozon.app", paused, 6_000L),
        )
        assertNull(sm.suppressedPackage)

        // Удаление подавленного пакета из списка и ручная остановка сбрасывают suppressedPackage.
        sm.onManualResume()
        assertEquals("com.ozon.app", sm.suppressedPackage)
        sm.onPackagesChanged(setOf("ru.sberbankmobile"))
        assertNull(sm.suppressedPackage)

        assertEquals(
            AutoPauseDecision.Pause("ru.sberbankmobile"),
            sm.onForegroundPackage("ru.sberbankmobile", setOf("ru.sberbankmobile"), 7_000L),
        )
        sm.onManualResume()
        assertEquals("ru.sberbankmobile", sm.suppressedPackage)
        sm.onManualStop()
        assertNull(sm.suppressedPackage)
    }

    @Test
    fun russianAppsPresetExcludesYandexKeyboardAndIncludesNewServices() {
        val requiredIncluded = listOf(
            "com.idamob.tinkoff.android",
            "com.tbank.app",
            "ru.ozon.fintech.finance",
            "com.ozon.fintech.finance",
            "com.yandex.go",
            "com.yandex.searchapp",
            "com.yandex.bank",
            "com.yandex.pay",
            "logo.com.mbanking",
            "com.openbank",
        )
        for (pkg in requiredIncluded) {
            assertTrue("Ожидалось русское приложение: $pkg", RussianAppsPreset.isRussianApp(pkg))
        }

        val requiredExcluded = listOf(
            "com.yandex.browser",
            "com.yandex.browser.alpha",
            "com.yandex.browser.lite",
            "com.yandex.android.keyboard",
        )
        for (pkg in requiredExcluded) {
            assertFalse("Ожидалось исключение приложения: $pkg", RussianAppsPreset.isRussianApp(pkg))
        }
    }
}
