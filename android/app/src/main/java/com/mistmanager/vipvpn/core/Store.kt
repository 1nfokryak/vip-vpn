package com.mistmanager.vipvpn.core

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

const val BUNDLE_FORMAT = "vip-vpn-config"
const val BUNDLE_VERSION = 1

@Serializable
enum class VpnMode {
    @SerialName("Tun")
    Tun,

    @SerialName("System")
    System,

    @SerialName("Local")
    Local;

    val label: String
        get() = when (this) {
            Tun -> "VPN (TUN)"
            System -> "Прокси Windows"
            Local -> "Локальный прокси"
        }

    fun effectiveAndroidMode(): VpnMode = if (this == System) Tun else this
}

@Serializable
data class Settings(
    val mode: VpnMode = VpnMode.Tun,
    val port: Int = 20808,
    val mtu: Int = 1400,
    val dns: String = "9.9.9.9",
    val probe: String = "https://www.gstatic.com/generate_204",
    val tray: Boolean = true,
    val retry: Boolean = true,
    val auto: Boolean = false,
    val routes: RoutingPolicy = RoutingPolicy(),
    @SerialName("secure_dns")
    val secureDns: Boolean = true,
    val strict: Boolean = true,
    @SerialName("tls_retry")
    val tlsRetry: Boolean = true,
    @SerialName("network_lock")
    val networkLock: Boolean = false,
    val reserve: List<Int>? = null,
    val bridge: String? = null,
    @SerialName("auto_pause")
    val autoPause: Boolean = false,
    @SerialName("auto_pause_packages")
    val autoPausePackages: List<String> = emptyList(),
    @SerialName("block_quic")
    val blockQuic: Boolean = true,
) {
    fun validate() {
        routes.validate()
        require(port in 1024..65535) { "Укажите порт от 1024 до 65535." }
        require(mtu in 1280..1500) { "Допустимый MTU от 1280 до 1500." }
        val ip = IpLiteral.parse(dns)
            ?: throw IllegalArgumentException("Укажите IP-адрес DNS-сервера.")
        require(ip.isV4) { "Укажите IPv4-адрес DNS-сервера." }
        require(!ip.isLoopback && !ip.isUnspecified && !ip.isMulticast) {
            "Укажите внешний DNS-сервер."
        }
        require(probe.isNotEmpty() && !probe.hasControlChars() && probe.none { it.isWhitespace() }) {
            "Введите HTTPS-адрес для проверки без пробелов и управляющих символов."
        }
        val url = parseUrl(probe)
            ?: throw IllegalArgumentException("Введите HTTPS-адрес для проверки.")
        require(
            url.scheme == "https" &&
                url.host.isNotEmpty() &&
                url.username.isEmpty() &&
                url.password == null &&
                (url.port == null || url.port in 1..65535)
        ) { "Нужен адрес HTTPS без логина и пароля и с допустимым портом." }
        require(isPublicProbeHost(url.host)) {
            "Адрес проверки HTTPS не должен вести на локальную или частную сеть."
        }
        reserve?.let { id ->
            require(id.size == 32 && id.all { it in 0..255 }) {
                "Неверный формат резервного ключа."
            }
        }
        bridge?.let { id ->
            require(id.isNotBlank() && id.length <= 255 && !id.hasControlChars()) {
                "Неверный формат идентификатора промежуточного узла (bridge)."
            }
        }
        require(autoPausePackages.size <= 512) {
            "Допускается до 512 приложений для автопаузы."
        }
        for (pkg in autoPausePackages) {
            require(
                pkg.isNotBlank() &&
                    pkg.trim() == pkg &&
                    pkg.length <= 255 &&
                    pkg.none { ch -> ch.isISOControl() }
            ) {
                "Укажите корректное имя пакета для автопаузы."
            }
        }
    }

    internal fun reserveBytes(): ByteArray? =
        reserve?.takeIf { it.size == 32 && it.all { b -> b in 0..255 } }
            ?.let { list -> ByteArray(32) { i -> list[i].toByte() } }

    companion object {
        fun isPublicProbeHost(host: String): Boolean {
            val cleaned = host.trim().trimEnd('.').removePrefix("[").removeSuffix("]")
            if (cleaned.isEmpty()) return false
            val ip = IpLiteral.parse(cleaned)
            if (ip != null) {
                return if (ip.isV4) {
                    isPublicV4(ip.bytes)
                } else {
                    isPublicV6(ip.bytes)
                }
            }
            val lc = cleaned.lowercase(java.util.Locale.ROOT)
            return lc != "localhost" &&
                !lc.endsWith(".localhost") &&
                !lc.endsWith(".local") &&
                !lc.endsWith(".internal")
        }

        private fun isPublicV4(bytes: ByteArray): Boolean {
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            val isUnspecified = b0 == 0
            val isLoopback = b0 == 127
            val isPrivate = b0 == 10 || (b0 == 172 && b1 in 16..31) || (b0 == 192 && b1 == 168)
            val isLinkLocal = b0 == 169 && b1 == 254
            val isCgnat = b0 == 100 && b1 in 64..127
            val isMulticastOrReserved = b0 >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
            return !isUnspecified && !isLoopback && !isPrivate && !isLinkLocal && !isCgnat && !isMulticastOrReserved
        }

        private fun isPublicV6(bytes: ByteArray): Boolean {
            val isUnspecified = bytes.all { it == 0.toByte() }
            val isLoopback = (0..14).all { bytes[it] == 0.toByte() } && bytes[15] == 1.toByte()
            if (isUnspecified || isLoopback) return false
            // IPv4-mapped IPv6 (::ffff:x.x.x.x) проверяем по правилам IPv4.
            val isV4Mapped = (0..9).all { bytes[it] == 0.toByte() } &&
                bytes[10] == 0xFF.toByte() &&
                bytes[11] == 0xFF.toByte()
            if (isV4Mapped) {
                return isPublicV4(bytes.copyOfRange(12, 16))
            }
            val b0 = bytes[0].toInt() and 0xFF
            val b1 = bytes[1].toInt() and 0xFF
            val isMulticast = b0 == 0xFF
            val isUla = (b0 and 0xFE) == 0xFC
            val isLinkLocal = b0 == 0xFE && (b1 and 0xC0) == 0x80
            return !isMulticast && !isUla && !isLinkLocal
        }
    }
}

@Serializable
data class AppState(
    val profiles: List<Profile> = emptyList(),
    val selected: Int = 0,
    val settings: Settings = Settings(),
) {
    fun reserveIndex(): Int? {
        val target = settings.reserveBytes() ?: return null
        return profiles.indexOfFirst { it.identity().contentEquals(target) }
            .takeIf { it >= 0 }
    }

    fun reserveProfile(): Profile? = reserveIndex()?.let { profiles.getOrNull(it) }

    fun bridgeIndex(): Int? {
        val target = settings.bridge ?: return null
        return profiles.indexOfFirst { it.identityHex().equals(target, ignoreCase = true) }
            .takeIf { it >= 0 }
    }

    fun current(): Profile? = profiles.getOrNull(selected)

    fun validate() {
        settings.validate()
        require(profiles.size <= MAX_PROFILES) { "Допускается до $MAX_PROFILES профилей." }
        for (p in profiles) {
            ProfileParser.parse(p.key)
        }
    }

    fun merge(incoming: List<Profile>): Pair<AppState, Int> {
        val nextProfiles = ArrayList(profiles)
        var nextSelected = selected
        var added = 0
        for ((i, p) in incoming.withIndex()) {
            val existing = nextProfiles.indexOfFirst { it.key == p.key }
            val idx = if (existing >= 0) {
                existing
            } else {
                nextProfiles.add(p)
                added++
                nextProfiles.lastIndex
            }
            if (i == 0) {
                nextSelected = idx
            }
        }
        val next = copy(profiles = nextProfiles, selected = nextSelected)
        next.validate()
        return next to added
    }

    fun applyBundle(bundle: ConfigBundle): Pair<AppState, Int> {
        bundle.settings.validate()
        // Выбор доверенного резерва принадлежит владельцу устройства.
        // Импортируемый файл не может назначить свой ключ или снять ранее включённую защиту.
        val keepLocalAutoPause = !bundle.settings.autoPause && bundle.settings.autoPausePackages.isEmpty()
        val nextNetworkLock = settings.networkLock || bundle.settings.networkLock
        val nextMode = if (nextNetworkLock && settings.mode == VpnMode.Tun) {
            VpnMode.Tun
        } else {
            bundle.settings.mode
        }
        val nextSettings = bundle.settings.copy(
            mode = nextMode,
            strict = settings.strict || bundle.settings.strict,
            secureDns = settings.secureDns || bundle.settings.secureDns,
            networkLock = nextNetworkLock,
            reserve = settings.reserve,
            bridge = settings.bridge,
            autoPause = if (keepLocalAutoPause) settings.autoPause else bundle.settings.autoPause,
            autoPausePackages = if (keepLocalAutoPause) {
                settings.autoPausePackages
            } else {
                bundle.settings.autoPausePackages
            },
            blockQuic = bundle.settings.blockQuic,
        )
        for (p in bundle.profiles) {
            ProfileParser.parse(p.key).checkSecurity(nextSettings.strict)
        }
        var next = copy(settings = nextSettings)
        val added = if (bundle.profiles.isEmpty()) {
            0
        } else {
            val (merged, count) = next.merge(bundle.profiles)
            next = merged
            count
        }
        if (next.reserveIndex() == null) {
            next = next.copy(settings = next.settings.copy(reserve = null))
        }
        if (next.settings.bridge != null && next.bridgeIndex() == null) {
            next = next.copy(settings = next.settings.copy(bridge = null))
        }
        next.validate()
        return next to added
    }

    fun normalizedSelection(): AppState {
        val clamped = if (profiles.isEmpty()) 0 else selected.coerceIn(0, profiles.lastIndex)
        return if (clamped == selected) this else copy(selected = clamped)
    }
}

@Serializable
data class ConfigBundle(
    val format: String = BUNDLE_FORMAT,
    val version: Int = BUNDLE_VERSION,
    val settings: Settings = Settings(),
    val profiles: List<Profile> = emptyList(),
)

// Не data class: текст с ключами не должен попадать в toString и в состояние UI.
internal class IncomingImport private constructor(val text: String, val count: Int, val summary: String) {
    companion object {
        fun preview(raw: String, strict: Boolean): IncomingImport {
            val text = raw.trim()
            val bundle = if (BundleCodec.isBundleText(text)) BundleCodec.parse(text) else null
            val profiles = bundle?.profiles ?: ProfileParser.parseList(text).also { list ->
                list.forEach { ProfileParser.parse(it.key).checkSecurity(strict) }
            }
            val parsedProfiles = profiles.map { p -> p to ProfileParser.parse(p.key) }
            val summary = buildString {
                append("Разрешить импорт из другого приложения?")
                if (parsedProfiles.isNotEmpty()) {
                    append("\nИзменится выбранный сервер.")
                    append("\n\nПрофили (${parsedProfiles.size}):")
                    parsedProfiles.take(10).forEach { (p, ep) ->
                        append("\n• ${p.name} — ${ep.protocol} (${ep.server}:${ep.port})")
                        ep.warning?.let { w -> append("\n  ! $w") }
                    }
                    if (parsedProfiles.size > 10) {
                        append("\n… и ещё ${parsedProfiles.size - 10}")
                    }
                }
                bundle?.settings?.let { settings ->
                    val routes = settings.routes
                    val directCount = routes.rules.count { it.path == RoutePath.Direct }
                    append("\n\nНастройки из конфигурации:")
                    append("\n• Режим: ${settings.mode.label}")
                    append("\n• DNS: ${settings.dns} (DoH: ${if (settings.secureDns) "вкл" else "выкл"})")
                    append("\n• Проверка: ${settings.probe}")
                    append("\n• Блокировка сети (ПК): ${if (settings.networkLock) "вкл" else "выкл"}")
                    append("\n• Строгая проверка: ${if (settings.strict) "вкл" else "выкл"}")
                    append("\n• Автопауза: ${if (settings.autoPause) "вкл" else "выкл"}")
                    if (!settings.blockQuic) {
                        append("\n• Блокировка QUIC (UDP/443): выкл")
                    }
                    append("\n• Маршрутов: ${routes.rules.size} (напрямую: $directCount)")
                    append(if (routes.default == RoutePath.Vpn) "\nПо умолчанию через VPN." else "\nПо умолчанию напрямую.")
                    if (!settings.strict) {
                        append(
                            if (strict) "\n! Внимание: конфигурация отключает строгую проверку защиты."
                            else "\nСтрогая проверка выключена.",
                        )
                    }
                    val strictViolations = parsedProfiles.count { (_, ep) -> ep.warning != null }
                    if (strict && strictViolations > 0) {
                        append("\n! Внимание: профилей с предупреждениями безопасности (нарушают текущую строгую проверку): $strictViolations.")
                    }
                    if (!settings.secureDns) append("\nШифрование DNS выключено.")
                    if (settings.autoPause) append("\nВключится автопауза всего телефона.")
                }
            }
            return IncomingImport(text, profiles.size, summary)
        }
    }
}

object BundleCodec {
    internal val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        prettyPrint = true
    }

    internal val compactJson = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    fun isBundleText(raw: String): Boolean {
        val trimmed = raw.trimStart('\uFEFF').trimStart()
        return trimmed.startsWith('{') && trimmed.contains(BUNDLE_FORMAT)
    }

    fun exportSettings(settings: Settings): String {
        val clean = settings.copy(reserve = null, bridge = null)
        clean.validate()
        val bundle = ConfigBundle(
            format = BUNDLE_FORMAT,
            version = BUNDLE_VERSION,
            settings = clean,
            profiles = emptyList(),
        )
        return json.encodeToString(bundle)
    }

    fun exportBundle(settings: Settings, profiles: List<Profile>): String {
        settings.validate()
        require(profiles.size <= MAX_PROFILES) { "Допускается до $MAX_PROFILES профилей." }
        for (p in profiles) {
            ProfileParser.parse(p.key)
        }
        val target = settings.reserveBytes()
        val keepReserve = target != null && profiles.any { it.identity().contentEquals(target) }
        val keepBridge = settings.bridge != null && profiles.any {
            it.identityHex().equals(settings.bridge, ignoreCase = true)
        }
        val cleanSettings = settings.copy(
            reserve = if (keepReserve) settings.reserve else null,
            bridge = if (keepBridge) settings.bridge else null,
        )
        val bundle = ConfigBundle(
            format = BUNDLE_FORMAT,
            version = BUNDLE_VERSION,
            settings = cleanSettings,
            profiles = profiles,
        )
        return json.encodeToString(bundle)
    }

    fun parse(raw: String): ConfigBundle {
        val cleaned = raw.trimStart('\uFEFF')
        require(cleaned.length <= 1024 * 1024) { "Файл конфигурации слишком большой." }
        val bundle = try {
            json.decodeFromString<ConfigBundle>(cleaned)
        } catch (_: Exception) {
            throw IllegalArgumentException("Неверный формат файла конфигурации VIP VPN.")
        }
        require(bundle.format == BUNDLE_FORMAT) { "Этот файл не является конфигурацией VIP VPN." }
        require(bundle.version == BUNDLE_VERSION) {
            "Неподдерживаемая версия файла конфигурации (${bundle.version})."
        }
        bundle.settings.validate()
        require(bundle.profiles.size <= MAX_PROFILES) { "Допускается до $MAX_PROFILES профилей." }
        val sanitizedProfiles = bundle.profiles.map { p ->
            val sanitized = ProfileParser.createProfile(p.key, p.name)
            ProfileParser.parse(sanitized.key).checkSecurity(bundle.settings.strict)
            sanitized
        }
        return bundle.copy(
            settings = bundle.settings.copy(reserve = null, bridge = null),
            profiles = sanitizedProfiles,
        )
    }

    fun encodeState(state: AppState): String = compactJson.encodeToString(state)

    fun decodeState(raw: String): AppState {
        val state = try {
            compactJson.decodeFromString<AppState>(raw)
        } catch (_: Exception) {
            throw IllegalArgumentException("Проверьте файл настроек. Содержимое не распознано.")
        }
        state.validate()
        return state.normalizedSelection()
    }
}
