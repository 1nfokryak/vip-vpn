package com.mistmanager.vipvpn.core

object RussianAppsPreset {
    private val excludedSystemPrefixes = listOf(
        "com.android.",
        "com.google.",
    )

    private val excludedBrowsers = setOf(
        "com.yandex.browser",
        "com.android.chrome",
        "org.mozilla.firefox",
        "org.mozilla.focus",
        "com.opera.browser",
        "com.opera.mini.native",
        "com.microsoft.emmx",
        "com.brave.browser",
    )

    private val excludedBrowserPrefixes = listOf(
        "com.yandex.browser.",
    )

    private val excludedKeyboards = setOf(
        "com.yandex.android.keyboard",
    )

    private val excludedVpnApps = setOf(
        "com.mistmanager.vipvpn",
        "dev.hexasoftware.v2box",
    )

    private val excludedVpnPrefixes = listOf(
        "su.happ.",
        "com.v2raytun.",
        "com.vanyavpn.",
        "com.windscribe.",
        "com.wireguard.",
        "com.zaneschepke.",
    )

    private val knownRussianApps = setOf(
        "com.idamob.tinkoff.android",
        "com.yandex.bank",
        "com.yandex.lavka",
        "com.yandex.yamb",
        "com.yandex.bluecollars",
        "com.yandex.go",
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
        "com.wildberries.ru",
        "com.ozon.app",
        "com.sberbank.sberbankid",
        "com.alfabank.app",
        "com.vtb.mobilebank",
        "com.gazprombank.android",
        "com.sovcombank.halva",
        "com.raiffeisen.mobile",
        "com.pochtabank.mobile",
        "logo.com.mbanking",
        "com.openbank",
    )

    private val knownRussianPrefixes = listOf(
        "com.sberbank.",
        "com.sber.",
        "com.sberdevices.",
        "com.sbermarket.",
        "com.tinkoff.",
        "com.idamob.tinkoff.",
        "com.tbank.",
        "com.alfabank.",
        "com.vtb.",
        "com.gazprombank.",
        "com.wildberries.",
        "com.gosuslugi.",
        "com.ozon.",
        "com.yandex.",
        "com.vk.",
        "com.vkontakte.",
        "com.raiffeisen.",
        "com.sovcombank.",
        "com.pochtabank.",
        "com.psbank.",
        "com.mtsbank.",
        "com.mts.",
        "com.rshb.",
        "com.mkb.",
        "com.akbars.",
        "com.uralsib.",
        "com.homecredit.",
        "com.rencredit.",
        "com.bspb.",
        "com.ubrr.",
        "com.yoomoney.",
        "com.magnit.",
        "com.samokat.",
        "com.dodopizza.",
        "com.lamoda.",
        "com.mvideo.",
        "com.eldorado.",
        "com.citilink.",
        "com.cdek.",
        "com.kinopoisk.",
        "com.okko.",
        "com.wink.",
        "com.ivi.",
        "com.kion.",
        "com.premier.",
        "com.rutube.",
        "com.dublgis.",
    )

    fun isRussianApp(packageName: String): Boolean {
        val pkg = packageName.trim().lowercase()
        if (pkg.isEmpty() || pkg == "android") return false
        if (excludedSystemPrefixes.any { pkg.startsWith(it) }) return false
        if (pkg in excludedBrowsers) return false
        if (excludedBrowserPrefixes.any { pkg.startsWith(it) }) return false
        if (pkg in excludedKeyboards) return false
        if (pkg in excludedVpnApps) return false
        if (excludedVpnPrefixes.any { pkg.startsWith(it) }) return false
        if (pkg.startsWith("ru.")) return true
        if (pkg in knownRussianApps) return true
        return knownRussianPrefixes.any { pkg.startsWith(it) }
    }

    fun detectInstalledRussianApps(installedPackages: Collection<String>): List<String> =
        installedPackages
            .map { it.trim() }
            .filter { isRussianApp(it) }
            .distinct()
            .sorted()
}
