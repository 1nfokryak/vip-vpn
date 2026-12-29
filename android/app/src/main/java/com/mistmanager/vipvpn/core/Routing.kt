package com.mistmanager.vipvpn.core

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.buildClassSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonDecoder
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonEncoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import java.math.BigInteger
import java.net.IDN
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.Locale

@Serializable
enum class RoutePath {
    @SerialName("Vpn")
    Vpn,

    @SerialName("Direct")
    Direct;

    val label: String
        get() = when (this) {
            Vpn -> "Через VPN"
            Direct -> "Напрямую"
        }

    val tag: String
        get() = when (this) {
            Vpn -> "vip"
            Direct -> "direct"
        }
}

/**
 * Сериализуется в формате внешне помеченного enum Rust serde:
 * `{"Domain":"example.org"}`, `{"Exact":"foo.org"}`, `{"Network":["10.0.0.0",8]}`,
 * `{"Program":"a.exe"}`, `{"File":"C:\\a.exe"}`, `{"App":"com.example"}`.
 */
@Serializable(with = RouteTargetSerializer::class)
sealed class RouteTarget {
    abstract val label: String
    abstract val display: String

    data class Domain(val value: String) : RouteTarget() {
        override val label: String get() = "Сайт"
        override val display: String get() = value
    }

    data class Exact(val value: String) : RouteTarget() {
        override val label: String get() = "Точно"
        override val display: String get() = "=$value"
    }

    data class Network(val ip: String, val prefix: Int) : RouteTarget() {
        override val label: String get() = "IP / сеть"
        override val display: String get() = "$ip/$prefix"
    }

    data class App(val packageName: String) : RouteTarget() {
        override val label: String get() = "Приложение"
        override val display: String get() = "app:$packageName"
    }

    data class Program(val value: String) : RouteTarget() {
        override val label: String get() = "Процесс"
        override val display: String get() = value
    }

    data class File(val value: String) : RouteTarget() {
        override val label: String get() = "Файл"
        override val display: String get() = value
    }

    internal data class GroupInfo(val priority: Int, val depth: Int, val field: String)

    // Сначала точный хост и самые узкие домены, затем самые узкие сети,
    // затем приложения (Windows Program/File пропускаются при компиляции на Android).
    internal fun groupForAndroid(): GroupInfo? = when (this) {
        is Exact -> GroupInfo(0, 0, "domain")
        is Domain -> GroupInfo(1, 255 - value.count { it == '.' }, "domain_suffix")
        is Network -> GroupInfo(2, 128 - prefix, "ip_cidr")
        is App -> GroupInfo(3, 0, "package_name")
        is Program, is File -> null
    }

    companion object {
        private val APP_INVALID = charArrayOf(' ', '\t', '\r', '\n', '/', '\\', ':', '*', '?', '<', '>', '|', '"')

        fun parse(raw: String): RouteTarget {
            val s = raw.trim().trim('"').trim()
            require(s.isNotEmpty() && s.length <= 2048 && !s.hasControlChars()) {
                "Введите сайт, IP, сеть или приложение."
            }

            // Android package rule: app:com.example.app
            if (s.length > 4 && s.substring(0, 4).lowercase(Locale.ROOT) == "app:") {
                val pkg = s.substring(4).trim()
                require(isValidAndroidPackage(pkg)) {
                    "Проверьте имя пакета Android, например com.example.app."
                }
                return App(pkg)
            }

            // Windows .exe rules preserved for cross-platform bundle compatibility
            if (!s.contains("://") && s.lowercase(Locale.ROOT).endsWith(".exe")) {
                val path = s.replace('/', '\\')
                val name = path.substringAfterLast('\\')
                require(
                    name.length > 4 &&
                        !path.any { it in charArrayOf('*', '?', '<', '>', '|', '"') }
                ) { "Проверьте имя приложения .exe." }
                if (path.contains('\\')) {
                    val rest = path.substring(3)
                    require(
                        path.length >= 3 &&
                            path[0].isAsciiAlpha() &&
                            path.substring(1, 3) == ":\\" &&
                            !path.substring(2).contains(':') &&
                            rest.split('\\').none { it.isEmpty() || it == "." || it == ".." }
                    ) { "Выберите локальный файл .exe или введите имя без пути." }
                    return File(path)
                }
                require(!path.contains(':')) { "Проверьте имя .exe." }
                return Program(path)
            }

            val exact = s.startsWith('=')
            val withoutExact = if (exact) s.substring(1) else s
            val body = if (withoutExact.startsWith("*.")) withoutExact.substring(2) else withoutExact
            require(!body.any { it == '\\' || it == '*' || it.isWhitespace() }) {
                "Укажите один адрес в строке. Для поддоменов достаточно основного домена."
            }

            IpLiteral.parse(body)?.let { return network(it, null) }

            val slashIdx = body.indexOf('/')
            if (slashIdx != -1) {
                val addr = body.substring(0, slashIdx)
                val prefixStr = body.substring(slashIdx + 1)
                val ip = IpLiteral.parse(addr)
                if (ip != null && prefixStr.isNotEmpty()) {
                    val prefix = if (prefixStr.all { it in '0'..'9' }) prefixStr.toIntOrNull() else null
                    val validPrefix = prefix?.takeIf { it in 0..255 }
                        ?: throw IllegalArgumentException("Проверьте длину маски CIDR.")
                    return network(ip, validPrefix)
                }
            }

            val withScheme = if (body.contains("://")) body else "https://$body"
            val url = parseUrl(withScheme)
                ?: throw IllegalArgumentException("Проверьте адрес сайта или IP.")
            require(
                (url.scheme == "http" || url.scheme == "https") &&
                    url.username.isEmpty() &&
                    url.password == null
            ) { "Укажите сайт без логина и пароля." }

            IpLiteral.parse(url.host)?.let { return network(it, null) }

            val asciiHost = try {
                IDN.toASCII(url.host, 0).lowercase(Locale.ROOT)
            } catch (_: IllegalArgumentException) {
                throw IllegalArgumentException("Введите полное имя сайта, например example.org.")
            }
            val name = asciiHost.removeSuffix(".")
            require(
                name.length <= 253 &&
                    name.contains('.') &&
                    name.split('.').all { label ->
                        label.length in 1..63 &&
                            !label.startsWith('-') &&
                            !label.endsWith('-') &&
                            label.all { it == '-' || it.isAsciiAlphaNumeric() }
                    }
            ) { "Введите полное имя сайта, например example.org." }

            return if (exact) Exact(name) else Domain(name)
        }

        private fun isValidAndroidPackage(pkg: String): Boolean {
            if (pkg.isEmpty() || pkg.length > 255) return false
            if (!pkg.contains('.')) return false
            if (pkg.any { it in APP_INVALID || it.isRustControl() }) return false
            return pkg.split('.').all { segment ->
                segment.length in 1..63 &&
                    segment[0].isAsciiAlpha() &&
                    segment.all { it.isAsciiAlphaNumeric() || it == '_' }
            }
        }

        private fun network(ip: ParsedIp, prefix: Int?): RouteTarget {
            val bits = ip.bits
            val trailing = ip.trailingZeroBits()
            val n = prefix ?: bits
            require(n in 1..bits && (bits - n) <= trailing) {
                "Проверьте маску и начальный адрес сети. Для всего трафика выберите маршрут по умолчанию."
            }
            val start = BigInteger(1, ip.bytes)
            val end = start.or(BigInteger.ONE.shiftLeft(bits - n).subtract(BigInteger.ONE))
            val forbidden = if (ip.isV4) {
                cidrOverlapsAny(start, end, FORBIDDEN_V4_RANGES)
            } else {
                cidrOverlapsAny(start, end, FORBIDDEN_V6_RANGES)
            }
            require(!ip.isLoopback && !ip.isUnspecified && !ip.isMulticast && !forbidden) {
                "Нельзя маршрутизировать служебный адрес (loopback, unspecified, multicast или пересекающийся с ними диапазон)."
            }
            return Network(ip.toCanonicalString(), n)
        }

        private fun cidrOverlapsAny(
            start: BigInteger,
            end: BigInteger,
            ranges: List<Pair<BigInteger, BigInteger>>,
        ): Boolean = ranges.any { (lo, hi) -> start <= hi && lo <= end }

        private val FORBIDDEN_V4_RANGES: List<Pair<BigInteger, BigInteger>> = listOf(
            // 0.0.0.0/8 (unspecified)
            BigInteger.valueOf(0x0000_0000L) to BigInteger.valueOf(0x00FF_FFFFL),
            // 127.0.0.0/8 (loopback)
            BigInteger.valueOf(0x7F00_0000L) to BigInteger.valueOf(0x7FFF_FFFFL),
            // 224.0.0.0/4 (multicast)
            BigInteger.valueOf(0xE000_0000L) to BigInteger.valueOf(0xEFFF_FFFFL),
            // 240.0.0.0/4 (reserved / broadcast)
            BigInteger.valueOf(0xF000_0000L) to BigInteger.valueOf(0xFFFF_FFFFL),
        )

        private val FORBIDDEN_V6_RANGES: List<Pair<BigInteger, BigInteger>> = listOf(
            // ::/128 (unspecified)
            BigInteger.ZERO to BigInteger.ZERO,
            // ::1/128 (loopback)
            BigInteger.ONE to BigInteger.ONE,
            // ff00::/8 (multicast)
            BigInteger(1, ByteArray(16) { i -> if (i == 0) 0xFF.toByte() else 0 }) to
                BigInteger(1, ByteArray(16) { 0xFF.toByte() }),
        )
    }
}

object RouteTargetSerializer : KSerializer<RouteTarget> {
    override val descriptor: SerialDescriptor = buildClassSerialDescriptor("RouteTarget")

    override fun serialize(encoder: Encoder, value: RouteTarget) {
        val jsonEncoder = encoder as? JsonEncoder
            ?: throw SerializationException("RouteTarget поддерживает только JSON.")
        val element: JsonObject = when (value) {
            is RouteTarget.Domain -> buildJsonObject { put("Domain", value.value) }
            is RouteTarget.Exact -> buildJsonObject { put("Exact", value.value) }
            is RouteTarget.Network -> buildJsonObject {
                put("Network", buildJsonArray {
                    add(JsonPrimitive(value.ip))
                    add(JsonPrimitive(value.prefix))
                })
            }
            is RouteTarget.App -> buildJsonObject { put("App", value.packageName) }
            is RouteTarget.Program -> buildJsonObject { put("Program", value.value) }
            is RouteTarget.File -> buildJsonObject { put("File", value.value) }
        }
        jsonEncoder.encodeJsonElement(element)
    }

    override fun deserialize(decoder: Decoder): RouteTarget {
        val jsonDecoder = decoder as? JsonDecoder
            ?: throw SerializationException("RouteTarget поддерживает только JSON.")
        val obj = jsonDecoder.decodeJsonElement() as? JsonObject
            ?: throw SerializationException("Ожидался объект правила маршрутизации.")
        if (obj.size != 1) {
            throw SerializationException("Неверный формат правила маршрутизации.")
        }
        val (key, el) = obj.entries.first()
        return when (key) {
            "Domain" -> RouteTarget.Domain(stringValue(el, key))
            "Exact" -> RouteTarget.Exact(stringValue(el, key))
            "App" -> RouteTarget.App(stringValue(el, key))
            "Program" -> RouteTarget.Program(stringValue(el, key))
            "File" -> RouteTarget.File(stringValue(el, key))
            "Network" -> {
                val arr = el as? JsonArray
                    ?: throw SerializationException("Ожидался массив [ip, prefix] для Network.")
                if (arr.size != 2) {
                    throw SerializationException("Для Network требуется 2 элемента: [ip, prefix].")
                }
                val ip = stringValue(arr[0], "Network.ip")
                val prefixPrim = arr[1] as? JsonPrimitive
                    ?: throw SerializationException("Неверная маска CIDR в Network.")
                val prefix = prefixPrim.intOrNull?.takeIf { it in 0..255 }
                    ?: throw SerializationException("Неверная маска CIDR в Network.")
                RouteTarget.Network(ip, prefix)
            }
            else -> throw SerializationException("Неизвестный тип правила: $key")
        }
    }

    private fun stringValue(el: JsonElement, key: String): String {
        val prim = el as? JsonPrimitive
        if (prim == null || !prim.isString) {
            throw SerializationException("Ожидалась строка для $key.")
        }
        return prim.content
    }
}

@Serializable
data class RouteRule(
    val target: RouteTarget,
    val path: RoutePath,
)

@Serializable
data class RoutingPolicy(
    val default: RoutePath = RoutePath.Vpn,
    val rules: List<RouteRule> = emptyList(),
) {
    fun validate() {
        require(rules.size <= MAX_RULES) { "Не более $MAX_RULES правил." }
        val seen = HashSet<String>(rules.size)
        for (r in rules) {
            val value = r.target.display
            require(
                RouteTarget.parse(value) == r.target &&
                    seen.add(value.lowercase(Locale.ROOT))
            ) { "В списке маршрутов есть неверное или повторяющееся правило." }
        }
    }

    fun insert(input: String, path: RoutePath): Pair<RoutingPolicy, Int> {
        val next = ArrayList(rules)
        val known = HashMap<String, Int>(next.size)
        next.forEachIndexed { idx, r ->
            known[r.target.display.lowercase(Locale.ROOT)] = idx
        }
        var last: Int? = null
        val lines = input.lines()
        for (i in lines.indices) {
            val line = lines[i]
            if (line.trim().isEmpty()) continue
            val target = try {
                RouteTarget.parse(line)
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("Строка ${i + 1}. ${e.message}", e)
            }
            val key = target.display.lowercase(Locale.ROOT)
            val existing = known[key]
            if (existing != null) {
                next[existing] = next[existing].copy(path = path)
                last = existing
            } else {
                require(next.size < MAX_RULES) { "Не более $MAX_RULES правил." }
                val index = next.size
                next.add(RouteRule(target = target, path = path))
                known[key] = index
                last = index
            }
        }
        val lastIdx = last ?: throw IllegalArgumentException("Введите адрес или выберите приложение.")
        return copy(rules = next) to lastIdx
    }

    private data class GroupKey(
        val priority: Int,
        val depth: Int,
        val field: String,
        val path: RoutePath,
    ) : Comparable<GroupKey> {
        override fun compareTo(other: GroupKey): Int {
            var c = priority.compareTo(other.priority)
            if (c != 0) return c
            c = depth.compareTo(other.depth)
            if (c != 0) return c
            c = field.compareTo(other.field)
            if (c != 0) return c
            return path.ordinal.compareTo(other.path.ordinal)
        }
    }

    fun compile(
        tun: Boolean,
        interactiveTag: String? = null,
        blockQuic: Boolean = true,
    ): List<JsonObject> {
        val privateIpGroups = java.util.TreeMap<GroupKey, MutableList<String>>()
        val publicV6IpGroups = java.util.TreeMap<GroupKey, MutableList<String>>()
        val publicV4IpGroups = java.util.TreeMap<GroupKey, MutableList<String>>()
        val domainGroups = java.util.TreeMap<GroupKey, MutableList<String>>()
        val appGroups = java.util.TreeMap<GroupKey, MutableList<String>>()
        var domains = false
        var hasDirectDomains = false
        for (r in rules) {
            val info = r.target.groupForAndroid() ?: continue
            val value = when (val t = r.target) {
                is RouteTarget.Exact -> t.value
                is RouteTarget.App -> t.packageName
                else -> t.display
            }
            val key = GroupKey(info.priority, info.depth, info.field, r.path)
            val targetGroups = when (val t = r.target) {
                is RouteTarget.Exact, is RouteTarget.Domain -> {
                    domains = true
                    if (r.path == RoutePath.Direct) {
                        hasDirectDomains = true
                    }
                    domainGroups
                }
                is RouteTarget.Network -> {
                    val parsed = IpLiteral.parse(t.ip)
                    val addr = parsed?.let { InetAddress.getByAddress(it.bytes) }
                    when {
                        addr != null && isPrivateCidr(addr, t.prefix) -> privateIpGroups
                        addr is Inet6Address -> publicV6IpGroups
                        else -> publicV4IpGroups
                    }
                }
                else -> appGroups
            }
            targetGroups.getOrPut(key) { ArrayList() }.add(value)
        }

        fun udpRule(tag: String, extraField: String? = null, extraValues: List<String>? = null): JsonObject =
            buildJsonObject {
                if (extraField != null && extraValues != null) {
                    put(extraField, buildJsonArray { extraValues.forEach { add(JsonPrimitive(it)) } })
                }
                put("network", "udp")
                put("port_range", buildJsonArray {
                    add(JsonPrimitive("1:442"))
                    add(JsonPrimitive("444:65535"))
                })
                put("action", "route")
                put("outbound", tag)
            }

        val out = ArrayList<JsonObject>()
        fun pushGroups(groups: Map<GroupKey, List<String>>) {
            for ((key, values) in groups) {
                if (blockQuic && key.path == RoutePath.Vpn) {
                    out.add(buildJsonObject {
                        put("network", "udp")
                        put("port", 443)
                        put(key.field, buildJsonArray { values.forEach { add(JsonPrimitive(it)) } })
                        put("action", "reject")
                        put("no_drop", true)
                    })
                }
                if (interactiveTag != null && key.path == RoutePath.Vpn) {
                    out.add(udpRule(interactiveTag, key.field, values))
                }
                out.add(buildJsonObject {
                    put(key.field, buildJsonArray { values.forEach { add(JsonPrimitive(it)) } })
                    put("action", "route")
                    put("outbound", key.path.tag)
                })
            }
        }

        if (tun) {
            out.add(buildJsonObject {
                put("inbound", "vpn-in")
                put("port", 53)
                put("action", "hijack-dns")
            })
            out.add(buildJsonObject {
                put("inbound", "vpn-in")
                put("port", 853)
                put("action", "route")
                put("outbound", "vip")
            })
            // Никогда не отправляем адрес собственного адаптера в direct.
            out.add(buildJsonObject {
                put("inbound", "vpn-in")
                put("ip_cidr", buildJsonArray {
                    add(JsonPrimitive("172.30.250.0/30"))
                    add(JsonPrimitive("fdfe:dcba:9876::/126"))
                })
                put("action", "reject")
                put("no_drop", true)
            })
        }
        // Явные пользовательские частные сети важнее автоправила ip_is_private.
        pushGroups(privateIpGroups)
        out.add(buildJsonObject {
            put("ip_is_private", true)
            put("action", "route")
            put("outbound", "direct")
        })
        if (tun) {
            // В TUN-режиме явные публичные IPv6-правила проверяются до блокировки ::/0.
            pushGroups(publicV6IpGroups)
            // Закрываем внешний IPv6 в TUN-режиме (::1 и явные правила выше сохраняются).
            out.add(buildJsonObject {
                put("ip_cidr", buildJsonArray { add(JsonPrimitive("::/0")) })
                put("action", "reject")
                put("no_drop", true)
            })
        }
        if (domains) {
            out.add(buildJsonObject {
                put("ip_cidr", buildJsonArray {
                    add(JsonPrimitive("0.0.0.0/0"))
                    if (!tun) add(JsonPrimitive("::/0"))
                })
                put("network", "tcp")
                put("port", buildJsonArray {
                    add(JsonPrimitive(80))
                    add(JsonPrimitive(443))
                    add(JsonPrimitive(8080))
                    add(JsonPrimitive(8443))
                })
                put("action", "sniff")
                put("sniffer", buildJsonArray {
                    add(JsonPrimitive("http"))
                    add(JsonPrimitive("tls"))
                })
                put("timeout", "150ms")
            })
            if (!(blockQuic && default == RoutePath.Vpn && !hasDirectDomains)) {
                out.add(buildJsonObject {
                    put("ip_cidr", buildJsonArray {
                        add(JsonPrimitive("0.0.0.0/0"))
                        if (!tun) add(JsonPrimitive("::/0"))
                    })
                    put("network", "udp")
                    put("port", 443)
                    put("action", "sniff")
                    put("sniffer", buildJsonArray { add(JsonPrimitive("quic")) })
                    put("timeout", "150ms")
                })
            }
        }
        // Сайт важнее публичного IP.
        pushGroups(domainGroups)
        pushGroups(publicV4IpGroups)
        if (!tun) {
            pushGroups(publicV6IpGroups)
        }
        pushGroups(appGroups)
        if (tun && default == RoutePath.Direct) {
            // После явных правил защищаем DoH по имени и IP, включая HTTP/3.
            // Скрытый за общим SNI сайт нельзя надёжно отнести к Direct.
            for ((field, values) in listOf("domain" to protectedNames(), "ip_cidr" to DOH_ADDRESSES)) {
                if (blockQuic) out.add(buildJsonObject {
                    put(field, buildJsonArray { values.forEach { add(JsonPrimitive(it)) } })
                    put("port", 443)
                    put("network", "udp")
                    put("action", "reject")
                    put("no_drop", true)
                })
                out.add(buildJsonObject {
                    put(field, buildJsonArray { values.forEach { add(JsonPrimitive(it)) } })
                    if (field == "ip_cidr") put("port", 443)
                    put("action", "route")
                    put("outbound", "vip")
                })
            }
        }
        if (default == RoutePath.Vpn) {
            if (blockQuic) {
                out.add(buildJsonObject {
                    put("network", "udp")
                    put("port", 443)
                    put("action", "reject")
                    put("no_drop", true)
                })
            }
            if (interactiveTag != null) {
                out.add(udpRule(interactiveTag))
            }
        }
        return out
    }

    internal fun protectDomainRules(): Boolean = default == RoutePath.Direct && rules.any {
        it.path == RoutePath.Vpn && (it.target is RouteTarget.Domain || it.target is RouteTarget.Exact)
    }

    internal fun protectedNames(): List<String> =
        if (protectDomainRules()) DOH_NAMES + "cloudflare-ech.com" else DOH_NAMES

    companion object {
        const val MAX_RULES = 4096
        private val DOH_NAMES = listOf(
            "dns.google", "cloudflare-dns.com", "dns.quad9.net", "mozilla.cloudflare-dns.com",
            "chrome.cloudflare-dns.com", "dns.cloudflare.com", "one.one.one.one",
        )
        private val DOH_ADDRESSES = listOf(
            "1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "149.112.112.112/32",
        )

        fun isPrivateCidr(ip: InetAddress, prefix: Int): Boolean {
            val bytes = ip.address
            return when (ip) {
                is Inet4Address -> {
                    val b0 = bytes[0].toInt() and 0xFF
                    val b1 = bytes[1].toInt() and 0xFF
                    when {
                        b0 == 10 && prefix in 8..32 -> true
                        b0 == 172 && b1 in 16..31 && prefix in 12..32 -> true
                        b0 == 192 && b1 == 168 && prefix in 16..32 -> true
                        b0 == 127 && prefix in 8..32 -> true
                        b0 == 169 && b1 == 254 && prefix in 16..32 -> true
                        b0 == 100 && b1 in 64..127 && prefix in 10..32 -> true
                        else -> false
                    }
                }
                is Inet6Address -> {
                    val b0 = bytes[0].toInt() and 0xFF
                    val b1 = bytes[1].toInt() and 0xFF
                    when {
                        (0..14).all { bytes[it] == 0.toByte() } && bytes[15] == 1.toByte() && prefix == 128 -> true
                        b0 == 0xFE && (b1 and 0xC0) == 0x80 && prefix in 10..128 -> true
                        (b0 and 0xFE) == 0xFC && prefix in 7..128 -> true
                        else -> false
                    }
                }
                else -> false
            }
        }
    }
}
