package com.mistmanager.vipvpn.core

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.net.IDN
import java.nio.charset.CharacterCodingException
import java.security.MessageDigest
import java.util.Arrays
import java.util.Locale

const val MAX_PROFILES = 512

val PROTOCOL_TYPES: List<String> = listOf(
    "VLESS",
    "Hysteria 2",
    "Trojan",
    "Shadowsocks",
    "SOCKS5",
    "HTTP",
    "HTTPS",
    "TUIC",
    "VMess",
)

private val HEX_LOWER = "0123456789abcdef".toCharArray()
private val HEX_UPPER = "0123456789ABCDEF".toCharArray()

internal fun ByteArray.toHexLower(): String {
    val out = CharArray(size * 2)
    for (i in indices) {
        val v = this[i].toInt() and 0xFF
        out[i * 2] = HEX_LOWER[v ushr 4]
        out[i * 2 + 1] = HEX_LOWER[v and 0x0F]
    }
    return String(out)
}

internal fun Char.isRustControl(): Boolean =
    Character.isISOControl(this)

internal fun String.hasControlChars(): Boolean = any { it.isRustControl() }

internal fun Char.isAsciiHexDigit(): Boolean =
    this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'

internal fun Char.isAsciiAlpha(): Boolean =
    this in 'a'..'z' || this in 'A'..'Z'

internal fun Char.isAsciiAlphaNumeric(): Boolean =
    isAsciiAlpha() || this in '0'..'9'

internal fun Char.hexValue(): Int = when (this) {
    in '0'..'9' -> this - '0'
    in 'a'..'f' -> this - 'a' + 10
    in 'A'..'F' -> this - 'A' + 10
    else -> -1
}

internal object Base64Codec {
    private val STD_TABLE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray()
    private val URL_TABLE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray()

    private fun decodeTable(urlSafe: Boolean): IntArray {
        val t = IntArray(128) { -1 }
        val chars = if (urlSafe) URL_TABLE else STD_TABLE
        for (i in chars.indices) {
            t[chars[i].code] = i
        }
        return t
    }

    private val STD_DECODE = decodeTable(false)
    private val URL_DECODE = decodeTable(true)

    fun decodeAny(input: String): ByteArray {
        return tryDecode(input, urlSafe = false, padded = true)
            ?: tryDecode(input, urlSafe = true, padded = true)
            ?: tryDecode(input, urlSafe = false, padded = false)
            ?: tryDecode(input, urlSafe = true, padded = false)
            ?: throw IllegalArgumentException("Неверная кодировка Base64.")
    }

    fun decodeText(input: String): String {
        val bytes = decodeAny(input)
        return try {
            val decoder = Charsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
            decoder.decode(java.nio.ByteBuffer.wrap(bytes)).toString()
        } catch (_: CharacterCodingException) {
            throw IllegalArgumentException("Ожидается текст UTF-8.")
        } finally {
            Arrays.fill(bytes, 0.toByte())
        }
    }

    fun encodeUrlSafeNoPad(bytes: ByteArray): String = encode(bytes, URL_TABLE, pad = false)

    fun encodeStandard(bytes: ByteArray): String = encode(bytes, STD_TABLE, pad = true)

    private fun encode(bytes: ByteArray, table: CharArray, pad: Boolean): String {
        if (bytes.isEmpty()) return ""
        val out = StringBuilder(((bytes.size + 2) / 3) * 4)
        var i = 0
        while (i < bytes.size) {
            val b0 = bytes[i].toInt() and 0xFF
            val hasB1 = i + 1 < bytes.size
            val hasB2 = i + 2 < bytes.size
            val b1 = if (hasB1) bytes[i + 1].toInt() and 0xFF else 0
            val b2 = if (hasB2) bytes[i + 2].toInt() and 0xFF else 0

            out.append(table[b0 ushr 2])
            out.append(table[((b0 and 0x03) shl 4) or (b1 ushr 4)])
            if (hasB1) {
                out.append(table[((b1 and 0x0F) shl 2) or (b2 ushr 6)])
            } else if (pad) {
                out.append('=')
            }
            if (hasB2) {
                out.append(table[b2 and 0x3F])
            } else if (pad) {
                out.append('=')
            }
            i += 3
        }
        return out.toString()
    }

    private fun tryDecode(input: String, urlSafe: Boolean, padded: Boolean): ByteArray? {
        if (input.isEmpty()) return ByteArray(0)
        val table = if (urlSafe) URL_DECODE else STD_DECODE

        val bodyEnd: Int
        if (padded) {
            if (input.length % 4 != 0) return null
            var padCount = 0
            if (input[input.length - 1] == '=') padCount++
            if (input.length >= 2 && input[input.length - 2] == '=') padCount++
            if (padCount > 2) return null
            bodyEnd = input.length - padCount
        } else {
            val rem = input.length % 4
            if (rem == 1) return null
            bodyEnd = input.length
        }

        val outLen = (bodyEnd / 4) * 3 + when (bodyEnd % 4) {
            0 -> 0
            2 -> 1
            3 -> 2
            else -> return null
        }
        val out = ByteArray(outLen)
        var i = 0
        var o = 0
        while (i + 4 <= bodyEnd) {
            val c0 = charVal(input[i], table) ?: return null
            val c1 = charVal(input[i + 1], table) ?: return null
            val c2 = charVal(input[i + 2], table) ?: return null
            val c3 = charVal(input[i + 3], table) ?: return null
            val v = (c0 shl 18) or (c1 shl 12) or (c2 shl 6) or c3
            out[o++] = (v ushr 16).toByte()
            out[o++] = (v ushr 8).toByte()
            out[o++] = v.toByte()
            i += 4
        }
        when (bodyEnd - i) {
            2 -> {
                val c0 = charVal(input[i], table) ?: return null
                val c1 = charVal(input[i + 1], table) ?: return null
                if ((c1 and 0x0F) != 0) return null
                val v = (c0 shl 18) or (c1 shl 12)
                out[o] = (v ushr 16).toByte()
            }
            3 -> {
                val c0 = charVal(input[i], table) ?: return null
                val c1 = charVal(input[i + 1], table) ?: return null
                val c2 = charVal(input[i + 2], table) ?: return null
                if ((c2 and 0x03) != 0) return null
                val v = (c0 shl 18) or (c1 shl 12) or (c2 shl 6)
                out[o++] = (v ushr 16).toByte()
                out[o] = (v ushr 8).toByte()
            }
        }
        return out
    }

    private fun charVal(ch: Char, table: IntArray): Int? {
        val code = ch.code
        if (code >= 128) return null
        val v = table[code]
        return if (v >= 0) v else null
    }
}

/**
 * Pure syntactic IPv4/IPv6 parser matching Rust `std::net::IpAddr` semantics.
 * Never performs DNS lookups.
 */
internal data class ParsedIp(val bytes: ByteArray) {
    val isV4: Boolean get() = bytes.size == 4
    val isV6: Boolean get() = bytes.size == 16
    val bits: Int get() = if (isV4) 32 else 128

    val isLoopback: Boolean
        get() = if (isV4) {
            (bytes[0].toInt() and 0xFF) == 127
        } else {
            (0..14).all { bytes[it] == 0.toByte() } && bytes[15] == 1.toByte()
        }

    val isUnspecified: Boolean
        get() = bytes.all { it == 0.toByte() }

    val isMulticast: Boolean
        get() = if (isV4) {
            (bytes[0].toInt() and 0xF0) == 0xE0
        } else {
            (bytes[0].toInt() and 0xFF) == 0xFF
        }

    fun trailingZeroBits(): Int {
        var count = 0
        for (i in bytes.size - 1 downTo 0) {
            val v = bytes[i].toInt() and 0xFF
            if (v == 0) {
                count += 8
            } else {
                count += Integer.numberOfTrailingZeros(v)
                break
            }
        }
        return count
    }

    fun toCanonicalString(): String {
        if (isV4) {
            return buildString {
                for (i in 0 until 4) {
                    if (i > 0) append('.')
                    append(bytes[i].toInt() and 0xFF)
                }
            }
        }
        // RFC 5952 canonical IPv6 representation matching Rust Display for Ipv6Addr.
        val segs = IntArray(8) { i ->
            ((bytes[i * 2].toInt() and 0xFF) shl 8) or (bytes[i * 2 + 1].toInt() and 0xFF)
        }
        // Special IPv4-compatible / IPv4-mapped formatting matching Rust:
        // ::ffff:a.b.c.d
        if (segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0xFFFF) {
            return "::ffff:${bytes[12].toInt() and 0xFF}.${bytes[13].toInt() and 0xFF}.${bytes[14].toInt() and 0xFF}.${bytes[15].toInt() and 0xFF}"
        }
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0
        for (i in 0 until 8) {
            if (segs[i] == 0) {
                if (curStart == -1) {
                    curStart = i
                    curLen = 1
                } else {
                    curLen++
                }
                if (curLen > bestLen) {
                    bestStart = curStart
                    bestLen = curLen
                }
            } else {
                curStart = -1
                curLen = 0
            }
        }
        if (bestLen < 2) bestStart = -1
        return buildString {
            var i = 0
            while (i < 8) {
                if (i == bestStart) {
                    append("::")
                    i += bestLen
                    continue
                }
                if (i > 0 && i != bestStart + bestLen) {
                    append(':')
                }
                append(segs[i].toString(16))
                i++
            }
        }
    }

    override fun equals(other: Any?): Boolean =
        other is ParsedIp && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()
}

internal object IpLiteral {
    fun parse(raw: String): ParsedIp? {
        if (raw.isEmpty()) return null
        return if (raw.contains(':')) parseV6(raw) else parseV4(raw)
    }

    fun parseV4(raw: String): ParsedIp? {
        val parts = raw.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val p = parts[i]
            if (p.isEmpty() || p.length > 3) return null
            if (p.length > 1 && p[0] == '0') return null
            var v = 0
            for (ch in p) {
                if (ch !in '0'..'9') return null
                v = v * 10 + (ch - '0')
            }
            if (v > 255) return null
            out[i] = v.toByte()
        }
        return ParsedIp(out)
    }

    fun parseV6(raw: String): ParsedIp? {
        if (raw.length < 2 || raw.length > 45) return null
        if (raw.contains(":::")) return null
        val doubleColonIdx = raw.indexOf("::")
        if (doubleColonIdx != -1 && raw.indexOf("::", doubleColonIdx + 2) != -1) return null

        val headStr: String
        val tailStr: String
        if (doubleColonIdx != -1) {
            headStr = raw.substring(0, doubleColonIdx)
            tailStr = raw.substring(doubleColonIdx + 2)
        } else {
            headStr = raw
            tailStr = ""
        }

        val head = parseV6Parts(headStr, allowV4AtEnd = doubleColonIdx == -1) ?: return null
        val tail = if (doubleColonIdx != -1) {
            parseV6Parts(tailStr, allowV4AtEnd = true) ?: return null
        } else {
            emptyList()
        }

        val total = head.size + tail.size
        if (doubleColonIdx != -1) {
            if (total >= 8) return null
        } else {
            if (total != 8) return null
        }

        val segs = IntArray(8)
        for (i in head.indices) segs[i] = head[i]
        val tailStart = 8 - tail.size
        for (i in tail.indices) segs[tailStart + i] = tail[i]

        val out = ByteArray(16)
        for (i in 0 until 8) {
            out[i * 2] = (segs[i] ushr 8).toByte()
            out[i * 2 + 1] = (segs[i] and 0xFF).toByte()
        }
        return ParsedIp(out)
    }

    private fun parseV6Parts(s: String, allowV4AtEnd: Boolean): List<Int>? {
        if (s.isEmpty()) return emptyList()
        val items = s.split(':')
        val result = ArrayList<Int>(items.size + 1)
        for (i in items.indices) {
            val part = items[i]
            if (part.isEmpty()) return null
            if (part.contains('.')) {
                if (!allowV4AtEnd || i != items.lastIndex) return null
                val v4 = parseV4(part) ?: return null
                result.add(((v4.bytes[0].toInt() and 0xFF) shl 8) or (v4.bytes[1].toInt() and 0xFF))
                result.add(((v4.bytes[2].toInt() and 0xFF) shl 8) or (v4.bytes[3].toInt() and 0xFF))
            } else {
                if (part.length > 4) return null
                var v = 0
                for (ch in part) {
                    val hv = ch.hexValue()
                    if (hv < 0) return null
                    v = (v shl 4) or hv
                }
                result.add(v)
            }
        }
        return result
    }
}

internal data class ParsedUrl(
    val scheme: String,
    val username: String,
    val password: String?,
    val host: String,
    val isIpv6: Boolean,
    val port: Int?,
    val path: String,
    val query: String?,
    val fragment: String?,
) {
    fun portOrKnownDefault(): Int? = port ?: when (scheme) {
        "http", "ws" -> 80
        "https", "wss" -> 443
        "ftp" -> 21
        else -> null
    }

    fun queryPairs(): List<Pair<String, String>> {
        if (query.isNullOrEmpty()) return emptyList()
        val out = ArrayList<Pair<String, String>>()
        for (part in query.split('&')) {
            if (part.isEmpty()) continue
            val eq = part.indexOf('=')
            val k = if (eq == -1) part else part.substring(0, eq)
            val v = if (eq == -1) "" else part.substring(eq + 1)
            out.add(decodeFormComponent(k) to decodeFormComponent(v))
        }
        return out
    }
}

internal fun decodeFormComponent(s: String): String {
    val decoded = percentDecodeBytes(s.replace('+', ' '))
    require(!decoded.hasControlChars()) { "В ключе есть управляющие символы." }
    return decoded
}

internal fun percentDecode(s: String): String {
    val bytes = percentDecodeToBytes(s)
    return try {
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
        decoder.decode(java.nio.ByteBuffer.wrap(bytes)).toString()
    } catch (_: CharacterCodingException) {
        throw IllegalArgumentException("Проверьте кодировку ключа.")
    }
}

private fun percentDecodeBytes(s: String): String {
    val bytes = percentDecodeToBytes(s)
    return String(bytes, Charsets.UTF_8)
}

private fun percentDecodeToBytes(s: String): ByteArray {
    val out = ByteArrayOutputStream(s.length)
    var i = 0
    while (i < s.length) {
        val ch = s[i]
        if (ch == '%' && i + 2 < s.length) {
            val h1 = s[i + 1].hexValue()
            val h2 = s[i + 2].hexValue()
            if (h1 >= 0 && h2 >= 0) {
                out.write((h1 shl 4) or h2)
                i += 3
                continue
            }
        }
        val bytes = ch.toString().toByteArray(Charsets.UTF_8)
        out.write(bytes)
        i++
    }
    return out.toByteArray()
}

internal fun percentEncodeNonAlphanumeric(s: String): String {
    val bytes = s.toByteArray(Charsets.UTF_8)
    val out = StringBuilder(bytes.size * 2)
    for (b in bytes) {
        val v = b.toInt() and 0xFF
        val ch = v.toChar()
        if (v < 128 && ch.isAsciiAlphaNumeric()) {
            out.append(ch)
        } else {
            out.append('%')
            out.append(HEX_UPPER[v ushr 4])
            out.append(HEX_UPPER[v and 0x0F])
        }
    }
    return out.toString()
}

internal fun parseUrl(raw: String): ParsedUrl? {
    val schemeSep = raw.indexOf("://")
    if (schemeSep <= 0) return null
    val scheme = raw.substring(0, schemeSep).lowercase(Locale.ROOT)
    if (!scheme[0].isAsciiAlpha() || !scheme.all { it.isAsciiAlphaNumeric() || it == '+' || it == '-' || it == '.' }) {
        return null
    }
    var rest = raw.substring(schemeSep + 3)

    val hashIdx = rest.indexOf('#')
    val fragment = if (hashIdx != -1) {
        val f = rest.substring(hashIdx + 1)
        rest = rest.substring(0, hashIdx)
        f
    } else null

    val queryIdx = rest.indexOf('?')
    val query = if (queryIdx != -1) {
        val q = rest.substring(queryIdx + 1)
        rest = rest.substring(0, queryIdx)
        q
    } else null

    val slashIdx = rest.indexOf('/')
    val path: String
    val authority: String
    if (slashIdx != -1) {
        authority = rest.substring(0, slashIdx)
        path = rest.substring(slashIdx)
    } else {
        authority = rest
        path = "/"
    }

    val atIdx = authority.lastIndexOf('@')
    val username: String
    val password: String?
    val hostPort: String
    if (atIdx != -1) {
        val userInfo = authority.substring(0, atIdx)
        hostPort = authority.substring(atIdx + 1)
        val colonIdx = userInfo.indexOf(':')
        if (colonIdx != -1) {
            username = userInfo.substring(0, colonIdx)
            password = userInfo.substring(colonIdx + 1)
        } else {
            username = userInfo
            password = null
        }
    } else {
        username = ""
        password = null
        hostPort = authority
    }

    if (hostPort.isEmpty()) return null
    val host: String
    val isIpv6: Boolean
    val portStr: String?
    if (hostPort.startsWith('[')) {
        val closeIdx = hostPort.indexOf(']')
        if (closeIdx == -1) return null
        val ipInside = hostPort.substring(1, closeIdx)
        val parsed = IpLiteral.parseV6(ipInside) ?: return null
        host = parsed.toCanonicalString()
        isIpv6 = true
        val after = hostPort.substring(closeIdx + 1)
        portStr = when {
            after.isEmpty() -> null
            after.startsWith(':') -> after.substring(1).ifEmpty { null }
            else -> return null
        }
    } else {
        val colonIdx = hostPort.lastIndexOf(':')
        if (colonIdx != -1) {
            if (hostPort.indexOf(':') != colonIdx) return null
            host = hostPort.substring(0, colonIdx)
            portStr = hostPort.substring(colonIdx + 1).ifEmpty { null }
        } else {
            host = hostPort
            portStr = null
        }
        isIpv6 = false
    }

    val port: Int? = if (portStr != null) {
        if (!portStr.all { it in '0'..'9' }) return null
        val n = portStr.toIntOrNull() ?: return null
        if (n !in 1..65535) return null
        n
    } else null

    if (path.hasControlChars() || query?.hasControlChars() == true) {
        return null
    }

    val normalizedHost = if (isIpv6) {
        host
    } else {
        normalizeHostForUrl(host) ?: return null
    }

    return ParsedUrl(
        scheme = scheme,
        username = username,
        password = password,
        host = normalizedHost,
        isIpv6 = isIpv6,
        port = port,
        path = path,
        query = query,
        fragment = fragment,
    )
}

internal fun normalizeHostForUrl(rawHost: String): String? {
    val trimmed = rawHost.trim()
    if (trimmed.isEmpty() || trimmed.length > 255) return null
    if (trimmed.any { it in charArrayOf(' ', '/', '\\', '@', '#', '?', '%') || it.isRustControl() }) {
        return null
    }
    IpLiteral.parseV4(trimmed)?.let { return it.toCanonicalString() }
    val ascii = try {
        IDN.toASCII(trimmed, 0)
    } catch (_: IllegalArgumentException) {
        return null
    }
    val lower = ascii.lowercase(Locale.ROOT)
    if (lower.isEmpty() || lower.length > 255) return null
    if (lower.any { it in charArrayOf(' ', '/', '\\', '@', '#', '?', '%', ':') || it.isRustControl() }) {
        return null
    }
    return lower
}

@Serializable
data class Profile(
    val name: String,
    val key: String,
) {
    /**
     * Привязываем доверие к самому ключу. Имя и позиция в списке могут меняться.
     */
    fun identity(): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(key.toByteArray(Charsets.UTF_8))

    fun identityHex(): String = identity().toHexLower()

    override fun toString(): String = "Profile(name=$name, key=[СКРЫТО])"
}

data class Endpoint(
    val title: String,
    val protocol: String,
    val server: String,
    val port: Int,
    val outbound: JsonObject,
    val warning: String? = null,
) {
    fun checkSecurity(strict: Boolean) {
        if (strict && warning != null) {
            throw IllegalArgumentException(
                "Защита отклонила профиль. $warning\n\nПроверьте параметры сервера. Для совместимости можно снять строгую проверку в настройках."
            )
        }
        if (strict && protocol == "VMess") {
            val aid = (outbound["alter_id"] as? JsonPrimitive)?.longOrNull ?: 0L
            if (aid > 0L) {
                throw IllegalArgumentException(
                    "Защита отклонила профиль. VMess с alter_id > 0 небезопасен. Используйте alter_id = 0 или снимите строгую проверку в настройках."
                )
            }
        }
    }

    fun address(): String = withPort(server, port)

    fun dpiWarnings(): List<String> {
        val warnings = ArrayList<String>()
        val tls = outbound["tls"] as? JsonObject
        val reality = tls?.get("reality") as? JsonObject
        val realityEnabled = (reality?.get("enabled") as? JsonPrimitive)?.contentOrNull == "true"
        val sni = (tls?.get("server_name") as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()

        if (protocol == "VLESS" && realityEnabled) {
            val transportType = ((outbound["transport"] as? JsonObject)?.get("type") as? JsonPrimitive)
                ?.contentOrNull.orEmpty()
            val isRawTcp = transportType in setOf("", "tcp", "raw")
            val flow = (outbound["flow"] as? JsonPrimitive)?.contentOrNull.orEmpty()
            if (isRawTcp && flow.isEmpty()) {
                warnings.add("VLESS + REALITY по TCP без xtls-rprx-vision легче распознаётся DPI.")
            }
        }
        if (realityEnabled) {
            val shortId = (reality?.get("short_id") as? JsonPrimitive)?.contentOrNull.orEmpty()
            if (shortId.isEmpty()) {
                warnings.add("REALITY без short_id снижает устойчивость к активному зондированию.")
            }
            val normSni = sni.trimEnd('.').lowercase(Locale.ROOT)
            if (normSni.isNotEmpty() && REALITY_BLOCKED_SNI_DOMAINS.any { d -> normSni == d || normSni.endsWith(".$d") }) {
                warnings.add("SNI REALITY указывает на популярный заблокированный ресурс — выберите нейтральный домен.")
            }
        } else if (tls != null && sni.isNotEmpty() && IpLiteral.parse(sni.removePrefix("[").removeSuffix("]")) != null) {
            warnings.add("В TLS указан IP-адрес вместо доменного имени server_name.")
        }
        if (protocol == "Hysteria 2") {
            val obfsType = ((outbound["obfs"] as? JsonObject)?.get("type") as? JsonPrimitive)?.contentOrNull
            if (obfsType != "salamander") {
                warnings.add("Hysteria 2 без маскировки obfs=salamander легче распознаётся DPI.")
            }
        }
        return warnings
    }

    override fun toString(): String =
        "Endpoint(title=$title, protocol=$protocol, server=$server, port=$port, warning=$warning)"
}

private fun withPort(host: String, port: Int): String =
    if (host.contains(':')) "[$host]:$port" else "$host:$port"

private fun unesc(s: String): String {
    val decoded = percentDecode(s)
    require(!decoded.hasControlChars()) { "В ключе есть управляющие символы." }
    return decoded
}

private fun checkHost(s: String): String {
    val trimmed = s.trim()
    require(
        trimmed.isNotEmpty() &&
            trimmed.length <= 255 &&
            !trimmed.any { it in charArrayOf(' ', '/', '\\', '@', '#', '?', '%') } &&
            !trimmed.hasControlChars()
    ) { "Укажите IP или доменное имя без пути и порта." }
    IpLiteral.parse(trimmed)?.let { return it.toCanonicalString() }
    return normalizeHostForUrl(trimmed)?.trim('[', ']')
        ?: throw IllegalArgumentException("Неверный адрес сервера.")
}

private fun nameFor(s: String, host: String): String {
    val sb = StringBuilder()
    var count = 0
    for (ch in s.trim()) {
        if (count >= 72) break
        if (ch.isRustControl() || ch in '\u202A'..'\u202E' || ch in '\u2066'..'\u2069') {
            continue
        }
        sb.append(ch)
        count++
    }
    return if (sb.isEmpty()) host else sb.toString()
}

private fun parseUuid(s: String): String {
    val raw = s.removePrefix("urn:uuid:").removePrefix("URN:UUID:")
    val stripped = if (raw.startsWith('{') && raw.endsWith('}') && raw.length >= 2) {
        raw.substring(1, raw.length - 1)
    } else raw

    val hex = when {
        stripped.length == 32 && stripped.all { it.isAsciiHexDigit() } ->
            stripped.lowercase(Locale.ROOT)
        stripped.length == 36 &&
            stripped[8] == '-' && stripped[13] == '-' && stripped[18] == '-' && stripped[23] == '-' -> {
            val clean = stripped.replace("-", "")
            if (clean.length != 32 || !clean.all { it.isAsciiHexDigit() }) {
                throw IllegalArgumentException("Неверный UUID. Проверьте идентификатор клиента.")
            }
            clean.lowercase(Locale.ROOT)
        }
        else -> throw IllegalArgumentException("Неверный UUID. Проверьте идентификатор клиента.")
    }
    return "${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20, 32)}"
}

private fun required(s: String): String {
    require(s.isNotEmpty()) { "Не указан пароль или ключ." }
    return s
}

private class Params(private val map: Map<String, String>) {
    fun get(key: String): String = map[key] ?: ""
    fun first(keys: Array<String>, default: String): String {
        for (k in keys) {
            val v = get(k)
            if (v.isNotEmpty()) return v
        }
        return default
    }
    fun enabled(key: String): Boolean = get(key) in setOf("true", "1", "yes")
}

private val SHADOWSOCKS_METHODS = setOf(
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
)

private val WIREGUARD_INTERFACE_KEYS = setOf(
    "privatekey",
    "address",
    "mtu",
    "dns",
)

private val WIREGUARD_PEER_KEYS = setOf(
    "endpoint",
    "publickey",
    "presharedkey",
    "allowedips",
    "persistentkeepalive",
)

private val UTLS_FINGERPRINTS = setOf(
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
)

private val TUIC_CONGESTION_CONTROLS = setOf("cubic", "new_reno", "bbr")
private val TUIC_UDP_RELAY_MODES = setOf("native", "quic")
private val HY2_BBR_PROFILES = setOf("conservative", "standard", "aggressive")
private val REALITY_BLOCKED_SNI_DOMAINS = setOf(
    "google.com",
    "youtube.com",
    "discord.com",
    "cloudflare.com",
    "instagram.com",
    "facebook.com",
)
private val GO_DURATION_REGEX = Regex("""^(?:\d+(?:ms|s|m|h))+$""")

private fun isValidDuration(raw: String): Boolean =
    raw.isNotEmpty() && raw.length <= 32 && GO_DURATION_REGEX.matches(raw)

private fun parsePortRanges(mport: String): List<String> {
    val parts = mport.split(',').map { it.trim() }.filter { it.isNotEmpty() }
    require(parts.isNotEmpty() && parts.size <= 64) {
        "Укажите корректные порты Hysteria 2 в mport."
    }
    val out = ArrayList<String>(parts.size)
    for (part in parts) {
        val sepIdx = part.indexOfFirst { it == '-' || it == ':' }
        if (sepIdx == -1) {
            val port = part.toIntOrNull()?.takeIf { it in 1..65535 }
                ?: throw IllegalArgumentException("Неверный порт Hysteria 2 в mport.")
            out.add("$port:$port")
        } else {
            val startStr = part.substring(0, sepIdx).trim()
            val endStr = part.substring(sepIdx + 1).trim()
            val start = startStr.toIntOrNull()?.takeIf { it in 1..65535 }
                ?: throw IllegalArgumentException("Неверный диапазон портов Hysteria 2 в mport.")
            val end = endStr.toIntOrNull()?.takeIf { it in 1..65535 && it >= start }
                ?: throw IllegalArgumentException("Неверный диапазон портов Hysteria 2 в mport.")
            out.add("$start:$end")
        }
    }
    return out
}

private fun parseMbps(raw: String, label: String): Int {
    val stripped = raw.trim().lowercase(Locale.ROOT).removeSuffix("mbps").trim()
    return stripped.toIntOrNull()?.takeIf { it in 1..10000 }
        ?: throw IllegalArgumentException("Параметр $label для Hysteria 2 должен быть от 1 до 10000.")
}

private fun checkWgCidr(s: String) {
    val slashIdx = s.indexOf('/')
    require(slashIdx != -1) { "Укажите адрес WireGuard с маской CIDR." }
    val addr = s.substring(0, slashIdx)
    val prefixStr = s.substring(slashIdx + 1)
    val ip = IpLiteral.parse(addr)
        ?: throw IllegalArgumentException("Неверный IP в конфигурации WireGuard.")
    val prefix = if (prefixStr.isNotEmpty() && prefixStr.all { it in '0'..'9' }) {
        prefixStr.toIntOrNull()
    } else {
        null
    }
    require(prefix != null && prefix in 0..ip.bits) {
        "Неверная маска CIDR в конфигурации WireGuard."
    }
}

private val PIN_KEYS = arrayOf(
    "pinsha256",
    "pinnedpeercertificatesha256",
    "pcs",
    "pin-sha256",
)

object ProfileParser {
    private val jsonParser = kotlinx.serialization.json.Json {
        ignoreUnknownKeys = true
    }

    fun parse(rawInput: String): Endpoint {
        val rawTrimmed = rawInput.trim()
        require(rawTrimmed.isNotEmpty()) { "Вставьте ключ подключения." }
        require(rawTrimmed.length <= 32768) { "Слишком длинный ключ." }
        if (rawTrimmed.lowercase(Locale.ROOT).startsWith("[interface]")) {
            return parseWireGuard(rawTrimmed)
        }
        require(!rawTrimmed.hasControlChars()) { "Вставьте один ключ без переносов строк." }
        val schemeSep = rawTrimmed.indexOf("://")
        require(schemeSep != -1) { "Вставьте полный ключ со схемой, например vless://…" }
        val scheme = rawTrimmed.substring(0, schemeSep).lowercase(Locale.ROOT)
        val rest = rawTrimmed.substring(schemeSep + 3)

        if (scheme == "vmess" && !rest.contains('@')) {
            return parseVmessBase64(rest)
        }

        val normalized: String = if (scheme == "ss") {
            val beforeQueryOrHash = rest.split('#', '?', limit = 2)[0]
            if (!beforeQueryOrHash.contains('@')) {
                val at = rest.indexOfFirst { it == '#' || it == '?' }.let { if (it == -1) rest.length else it }
                val full = Base64Codec.decodeText(rest.substring(0, at).trimEnd('/'))
                val rAt = full.lastIndexOf('@')
                require(rAt != -1) { "В ключе Shadowsocks нет адреса." }
                val creds = full.substring(0, rAt)
                val h = full.substring(rAt + 1)
                "ss://${Base64Codec.encodeUrlSafeNoPad(creds.toByteArray(Charsets.UTF_8))}@$h${rest.substring(at)}"
            } else {
                rawTrimmed
            }
        } else {
            rawTrimmed
        }

        val u = parseUrl(normalized)
            ?: throw IllegalArgumentException("Проверьте адрес, порт и формат ссылки.")

        if (scheme == "http" || scheme == "https") {
            val queryOk = u.query == null || u.query.split('&').all { field ->
                field.startsWith("security=") || field.startsWith("sni=")
            }
            require(u.path == "/" && queryOk) {
                "Это похоже на адрес подписки. Используйте кнопку «Подписка» для загрузки списка по HTTPS."
            }
        }

        val server = checkHost(u.host)
        val port = u.portOrKnownDefault() ?: when (scheme) {
            "hy2", "hysteria2", "trojan", "tuic", "anytls" -> 443
            else -> throw IllegalArgumentException("Укажите порт.")
        }
        require(port in 1..65535) { "Порт должен быть от 1 до 65535." }

        val paramMap = LinkedHashMap<String, String>()
        for ((k, v) in u.queryPairs()) {
            paramMap[k.lowercase(Locale.ROOT)] = v
        }
        val p = Params(paramMap)

        val title = nameFor(unesc(u.fragment ?: ""), server)
        val user = unesc(u.username)
        val pass = u.password?.let { unesc(it) }
        val auth = if (pass != null) "$user:$pass" else user
        var warning: String? = null

        val protocol: String
        val ob = LinkedHashMap<String, JsonElement>()

        when (scheme) {
            "vless" -> {
                val enc = p.get("encryption")
                require(enc.isEmpty() || enc == "none") {
                    "Этот вариант шифрования VLESS не поддерживается."
                }
                val flow = p.get("flow")
                require(flow in setOf("", "xtls-rprx-vision", "xtls-rprx-vision-udp443")) {
                    "Неизвестный параметр flow."
                }
                protocol = "VLESS"
                ob["type"] = JsonPrimitive("vless")
                ob["uuid"] = JsonPrimitive(parseUuid(user))
                ob["flow"] = JsonPrimitive(flow.removeSuffix("-udp443"))
                val packetEncoding = p.get("packetencoding").lowercase(Locale.ROOT)
                if (packetEncoding.isNotEmpty() && packetEncoding != "none") {
                    require(packetEncoding in setOf("packetaddr", "xudp")) {
                        "Неизвестное значение packetEncoding."
                    }
                    ob["packet_encoding"] = JsonPrimitive(packetEncoding)
                }
            }
            "vmess" -> {
                protocol = "VMess"
                ob["type"] = JsonPrimitive("vmess")
                ob["uuid"] = JsonPrimitive(parseUuid(user))
                ob["security"] = JsonPrimitive(p.first(arrayOf("scy"), "auto"))
                val aidRaw = p.get("aid")
                val aid = if (aidRaw.isEmpty()) {
                    0L
                } else {
                    aidRaw.toLongOrNull()?.takeIf { it in 0..UInt.MAX_VALUE.toLong() }
                        ?: throw IllegalArgumentException("Проверьте параметр aid VMess.")
                }
                if (aid > 0L) {
                    warning = "VMess с alter_id > 0 использует устаревший режим безопасности. Рекомендуется alter_id = 0."
                }
                ob["alter_id"] = JsonPrimitive(aid)
            }
            "trojan" -> {
                protocol = "Trojan"
                ob["type"] = JsonPrimitive("trojan")
                ob["password"] = JsonPrimitive(required(auth))
            }
            "anytls" -> {
                protocol = "AnyTLS"
                val idleCheck = p.first(
                    arrayOf("idle_session_check_interval", "idlecheck", "idle-session-check-interval", "idle_check"),
                    "30s",
                )
                val idleTimeout = p.first(
                    arrayOf("idle_session_timeout", "idletimeout", "idle-session-timeout", "idle_timeout"),
                    "45s",
                )
                require(isValidDuration(idleCheck)) { "Неверный параметр idleCheck для AnyTLS." }
                require(isValidDuration(idleTimeout)) { "Неверный параметр idleTimeout для AnyTLS." }
                val minIdleRaw = p.first(
                    arrayOf("min_idle_session", "minidle", "min-idle-session", "min_idle"),
                    "3",
                )
                val minIdle = minIdleRaw.toIntOrNull()?.takeIf { it in 1..16 }
                    ?: throw IllegalArgumentException("Параметр minIdle для AnyTLS должен быть от 1 до 16.")
                ob["type"] = JsonPrimitive("anytls")
                ob["password"] = JsonPrimitive(required(auth))
                ob["idle_session_check_interval"] = JsonPrimitive(idleCheck)
                ob["idle_session_timeout"] = JsonPrimitive(idleTimeout)
                ob["min_idle_session"] = JsonPrimitive(minIdle)
            }
            "hysteria2", "hy2" -> {
                protocol = "Hysteria 2"
                ob["type"] = JsonPrimitive("hysteria2")
                ob["password"] = JsonPrimitive(required(auth))
                if (p.get("obfs").isNotEmpty()) {
                    require(p.get("obfs") == "salamander") {
                        "Неизвестный тип маскировки Hysteria 2."
                    }
                    ob["obfs"] = buildJsonObject {
                        put("type", "salamander")
                        put("password", required(p.first(arrayOf("obfs-password", "obfspassword"), "")))
                    }
                }
                val mport = p.get("mport")
                if (mport.isNotEmpty()) {
                    val ranges = parsePortRanges(mport)
                    ob["server_ports"] = buildJsonArray { ranges.forEach { add(JsonPrimitive(it)) } }
                    val hopInterval = p.first(arrayOf("hop_interval", "hopinterval"), "25s")
                    val hopIntervalMax = p.first(arrayOf("hop_interval_max", "hopintervalmax"), "55s")
                    require(isValidDuration(hopInterval)) { "Неверный параметр hop_interval для Hysteria 2." }
                    require(isValidDuration(hopIntervalMax)) { "Неверный параметр hop_interval_max для Hysteria 2." }
                    ob["hop_interval"] = JsonPrimitive(hopInterval)
                    ob["hop_interval_max"] = JsonPrimitive(hopIntervalMax)
                }
                val upRaw = p.first(arrayOf("upmbps", "up_mbps", "up"), "")
                if (upRaw.isNotEmpty()) {
                    ob["up_mbps"] = JsonPrimitive(parseMbps(upRaw, "up_mbps"))
                }
                val downRaw = p.first(arrayOf("downmbps", "down_mbps", "down"), "")
                if (downRaw.isNotEmpty()) {
                    ob["down_mbps"] = JsonPrimitive(parseMbps(downRaw, "down_mbps"))
                }
                val bbr = p.first(arrayOf("bbr_profile", "bbr"), "").lowercase(Locale.ROOT)
                if (bbr.isNotEmpty()) {
                    require(bbr in HY2_BBR_PROFILES) {
                        "Неизвестный профиль bbr_profile для Hysteria 2."
                    }
                    ob["bbr_profile"] = JsonPrimitive(bbr)
                }
            }
            "tuic" -> {
                val cc = p.first(arrayOf("congestion_control", "congestion"), "cubic")
                require(cc in TUIC_CONGESTION_CONTROLS) {
                    "Неизвестный алгоритм congestion_control для TUIC."
                }
                val relayMode = p.first(arrayOf("udp_relay_mode"), "native")
                require(relayMode in TUIC_UDP_RELAY_MODES) {
                    "Неизвестный режим udp_relay_mode для TUIC."
                }
                protocol = "TUIC"
                ob["type"] = JsonPrimitive("tuic")
                ob["uuid"] = JsonPrimitive(parseUuid(user))
                ob["password"] = JsonPrimitive(required(pass ?: ""))
                ob["congestion_control"] = JsonPrimitive(cc)
                ob["udp_relay_mode"] = JsonPrimitive(relayMode)
            }
            "ss" -> {
                require(p.get("plugin").isEmpty()) { "Плагины Shadowsocks не поддерживаются." }
                val cred = if (auth.contains(':')) auth else Base64Codec.decodeText(auth)
                val colon = cred.indexOf(':')
                require(colon != -1) { "Укажите метод и пароль Shadowsocks." }
                val method = cred.substring(0, colon)
                val pw = cred.substring(colon + 1)
                require(method in SHADOWSOCKS_METHODS) {
                    "Неизвестный метод Shadowsocks. Используйте AEAD."
                }
                protocol = "Shadowsocks"
                ob["type"] = JsonPrimitive("shadowsocks")
                ob["method"] = JsonPrimitive(method)
                ob["password"] = JsonPrimitive(required(pw))
            }
            "socks5", "socks", "http", "https" -> {
                if (scheme != "https") {
                    warning = "У этого прокси нет шифрования канала до сервера. Используйте его только в доверенной сети."
                }
                protocol = when (scheme) {
                    "http" -> "HTTP"
                    "https" -> "HTTPS"
                    else -> "SOCKS5"
                }
                ob["type"] = JsonPrimitive(if (protocol == "SOCKS5") "socks" else "http")
                ob["username"] = JsonPrimitive(user)
                ob["password"] = JsonPrimitive(pass ?: "")
                if (protocol == "SOCKS5") {
                    ob["version"] = JsonPrimitive("5")
                }
            }
            else -> throw IllegalArgumentException("Неподдерживаемый тип ключа. Откройте справку для списка форматов.")
        }

        ob["server"] = JsonPrimitive(server)
        ob["server_port"] = JsonPrimitive(port)
        ob["tag"] = JsonPrimitive("vip")

        if (protocol in setOf("VLESS", "Trojan", "VMess")) {
            require(p.get("headertype") in setOf("", "none")) {
                "Заголовок TCP не поддерживается."
            }
            val path = p.first(arrayOf("path"), "/")
            val host = p.get("host")
            when (p.get("type")) {
                "", "tcp", "raw" -> {}
                "ws", "websocket" -> {
                    ob["transport"] = buildJsonObject {
                        put("type", "ws")
                        put("path", path)
                        if (host.isNotEmpty()) {
                            put("headers", buildJsonObject { put("Host", host) })
                        }
                    }
                }
                "grpc" -> {
                    val serviceName = p.first(arrayOf("servicename", "service_name", "path"), "").trimStart('/')
                    ob["transport"] = buildJsonObject {
                        put("type", "grpc")
                        put("service_name", serviceName)
                        // PING чаще пяти минут приводит к GOAWAY у Xray.
                        put("idle_timeout", "5m15s")
                        put("ping_timeout", "10s")
                        put("permit_without_stream", false)
                    }
                }
                "http", "h2" -> {
                    val hosts = host.split(',').filter { it.isNotEmpty() }
                    ob["transport"] = buildJsonObject {
                        put("type", "http")
                        put("host", buildJsonArray { hosts.forEach { add(JsonPrimitive(it)) } })
                        put("path", path)
                    }
                }
                "httpupgrade" -> {
                    ob["transport"] = buildJsonObject {
                        put("type", "httpupgrade")
                        put("host", host)
                        put("path", path)
                    }
                }
                else -> throw IllegalArgumentException(
                    "Транспорт не поддерживается. Доступны TCP, WS, gRPC, HTTP и HTTPUpgrade."
                )
            }
        }

        val defaultSec = when (protocol) {
            "VLESS", "VMess", "SOCKS5", "Shadowsocks", "HTTP" -> "none"
            else -> "tls"
        }
        val rawSec = p.first(arrayOf("security", "tls"), defaultSec)
        require(rawSec in setOf("tls", "reality", "none", "1")) { "Неизвестный режим TLS." }
        val sec = if (
            protocol == "AnyTLS" &&
            rawSec != "none" &&
            (p.get("pbk").isNotEmpty() || p.get("sid").isNotEmpty())
        ) {
            "reality"
        } else {
            rawSec
        }

        if (sec != "none") {
            require(protocol !in setOf("HTTP", "SOCKS5", "Shadowsocks")) {
                "Неверное сочетание протокола и TLS."
            }
            val explicitSni = p.first(arrayOf("sni", "servername", "peer"), "")
            val sni = explicitSni.ifEmpty { server }
            val tls = LinkedHashMap<String, JsonElement>()
            tls["enabled"] = JsonPrimitive(true)
            tls["server_name"] = JsonPrimitive(sni)
            val fp = p.get("fp").lowercase(Locale.ROOT)
            if (fp.isNotEmpty()) {
                require(fp in UTLS_FINGERPRINTS) {
                    "Неизвестный профиль uTLS (fp)."
                }
            }
            if (sec == "reality") {
                val key = p.get("pbk")
                val validKey = try {
                    Base64Codec.decodeAny(key).size == 32
                } catch (_: IllegalArgumentException) {
                    false
                }
                val hasSni = if (protocol == "AnyTLS") explicitSni.isNotEmpty() else p.get("sni").isNotEmpty()
                require(validKey && hasSni) {
                    "Для REALITY укажите SNI и корректный публичный ключ."
                }
                val sid = p.get("sid")
                require(sid.length <= 16 && sid.length % 2 == 0 && sid.all { it.isAsciiHexDigit() }) {
                    "Неверный short ID REALITY."
                }
                tls["reality"] = buildJsonObject {
                    put("enabled", true)
                    put("public_key", key)
                    put("short_id", sid)
                }
            }
            if (protocol !in setOf("TUIC", "Hysteria 2")) {
                tls["utls"] = buildJsonObject {
                    put("enabled", true)
                    put("fingerprint", if (fp.isEmpty()) "chrome" else fp)
                }
            }
            val alpn = p.first(arrayOf("alpn"), if (protocol == "TUIC") "h3" else "")
            if (alpn.isNotEmpty()) {
                tls["alpn"] = buildJsonArray {
                    alpn.split(',').forEach { add(JsonPrimitive(it.trim())) }
                }
            }
            require(p.first(PIN_KEYS, "").isEmpty()) {
                "Ядро 1.14.11 не поддерживает проверку pinSHA256 по сертификату. Импорт отменён."
            }
            if (p.enabled("insecure") || p.enabled("allowinsecure") || p.enabled("skip-cert-verify")) {
                require(sec != "reality") { "Нельзя отключить проверку REALITY." }
                warning = "В ключе отключена проверка сертификата TLS. Подлинность сервера не проверяется. Используйте только доверенный профиль."
                tls["insecure"] = JsonPrimitive(true)
            }
            ob["tls"] = JsonObject(tls)
        } else {
            require(protocol !in setOf("Hysteria 2", "TUIC", "HTTPS", "Trojan", "AnyTLS")) {
                "Этот протокол требует TLS."
            }
            if (protocol == "VLESS") {
                warning = "В ключе VLESS нет TLS или REALITY. Транспорт до сервера не зашифрован."
            }
            if (protocol == "VMess") {
                val vmSec = (ob["security"] as? JsonPrimitive)?.contentOrNull
                if (vmSec !in setOf("auto", "aes-128-gcm", "chacha20-poly1305")) {
                    warning = "VMess без TLS требует современного шифрования AEAD."
                }
            }
        }

        return Endpoint(
            title = title,
            protocol = protocol,
            server = server,
            port = port,
            outbound = JsonObject(ob),
            warning = warning,
        )
    }

    private fun parseVmessBase64(encoded: String): Endpoint {
        val payload = encoded.substringBefore('#')
        val text = Base64Codec.decodeText(payload)
        val obj = try {
            jsonParser.parseToJsonElement(text).jsonObject
        } catch (_: Exception) {
            throw IllegalArgumentException("Некорректный JSON VMess.")
        }
        fun field(k: String): String {
            val el = obj[k]
            return if (el is JsonPrimitive && el.isString) el.content else ""
        }
        val portEl = obj["port"]
        val port = (if (portEl is JsonPrimitive && !portEl.isString) portEl.intOrNull else null)
            ?.takeIf { it in 1..65535 }
            ?: field("port").toIntOrNull()?.takeIf { it in 1..65535 }
            ?: throw IllegalArgumentException("Неверный порт VMess.")
        val host = checkHost(field("add"))
        val aidEl = obj["aid"]
        val aid = (if (aidEl is JsonPrimitive && !aidEl.isString) aidEl.longOrNull else null)
            ?: field("aid").toLongOrNull()
            ?: 0L
        val sb = StringBuilder()
        sb.append("vmess://").append(parseUuid(field("id"))).append('@').append(withPort(host, port))
            .append("?aid=").append(aid)
        val mappings = listOf(
            "net" to "type",
            "scy" to "scy",
            "tls" to "security",
            "sni" to "sni",
            "host" to "host",
            "path" to "path",
            "fp" to "fp",
            "alpn" to "alpn",
            "type" to "headerType",
        )
        for ((from, to) in mappings) {
            val v = field(from)
            if (v.isNotEmpty()) {
                sb.append('&').append(to).append('=').append(percentEncodeNonAlphanumeric(v))
            }
        }
        sb.append('#').append(percentEncodeNonAlphanumeric(field("ps")))
        return parse(sb.toString())
    }

    private fun parseWireGuard(text: String): Endpoint {
        val sections = ArrayList<String>()
        var currentSection = ""
        val items = LinkedHashMap<String, String>()
        for (rawLine in text.lineSequence()) {
            val line = rawLine.substringBefore('#').trim()
            if (line.isEmpty()) continue
            if (line.startsWith('[')) {
                require(line.endsWith(']')) { "Проверьте заголовок секции WireGuard." }
                currentSection = line.lowercase(Locale.ROOT)
                sections.add(currentSection)
                continue
            }
            val eq = line.indexOf('=')
            require(eq != -1) { "Неверная строка WireGuard." }
            val key = line.substring(0, eq).trim().lowercase(Locale.ROOT)
            val value = line.substring(eq + 1).trim()
            val allowed = when (currentSection) {
                "[interface]" -> key in WIREGUARD_INTERFACE_KEYS
                "[peer]" -> key in WIREGUARD_PEER_KEYS
                else -> false
            }
            require(allowed) {
                "В конфигурации WireGuard есть неподдерживаемые параметры или неверная секция."
            }
            require(!items.containsKey(key)) {
                "Укажите по одной строке для каждого поля WireGuard."
            }
            items[key] = value
        }
        require(sections == listOf("[interface]", "[peer]")) {
            "Нужен WireGuard с одним [Peer]."
        }
        fun value(k: String): String = items[k] ?: ""
        val u = parseUrl("wg://${value("endpoint")}")
            ?: throw IllegalArgumentException("Неверный Endpoint WireGuard.")
        val server = checkHost(u.host)
        val port = u.port?.takeIf { it in 1..65535 }
            ?: throw IllegalArgumentException("Не указан порт WireGuard.")
        for (k in listOf("privatekey", "publickey", "presharedkey")) {
            val v = value(k)
            if (k != "presharedkey" || v.isNotEmpty()) {
                val ok = try {
                    Base64Codec.decodeAny(v).size == 32
                } catch (_: IllegalArgumentException) {
                    false
                }
                require(ok) { "Неверный ключ WireGuard." }
            }
        }
        fun list(k: String): List<String> =
            value(k).split(',').map { it.trim() }.filter { it.isNotEmpty() }

        val ips = list("allowedips")
        ips.forEach(::checkWgCidr)
        require("0.0.0.0/0" in ips || "::/0" in ips) {
            "Требуется полная маршрутизация WireGuard (AllowedIPs)."
        }
        val addr = list("address")
        require(addr.isNotEmpty()) { "Укажите Address WireGuard." }
        addr.forEach(::checkWgCidr)

        val peer = buildJsonObject {
            put("address", server)
            put("port", port)
            put("public_key", value("publickey"))
            put("allowed_ips", buildJsonArray { ips.forEach { add(JsonPrimitive(it)) } })
            val psk = value("presharedkey")
            if (psk.isNotEmpty()) put("pre_shared_key", psk)
            val keepalive = value("persistentkeepalive")
            if (keepalive.isNotEmpty()) {
                val n = keepalive.toIntOrNull()?.takeIf { it in 0..65535 }
                    ?: throw IllegalArgumentException("Проверьте PersistentKeepalive.")
                put("persistent_keepalive_interval", n)
            }
        }
        val outbound = buildJsonObject {
            put("type", "wireguard")
            put("tag", "vip")
            put("system", false)
            put("address", buildJsonArray { addr.forEach { add(JsonPrimitive(it)) } })
            put("private_key", value("privatekey"))
            put("peers", JsonArray(listOf(peer)))
            val mtu = value("mtu")
            if (mtu.isNotEmpty()) {
                val n = mtu.toIntOrNull()?.takeIf { it in 1280..1500 }
                    ?: throw IllegalArgumentException("MTU WireGuard должен быть от 1280 до 1500.")
                put("mtu", n)
            }
        }
        return Endpoint(
            title = server,
            protocol = "WireGuard",
            server = server,
            port = port,
            outbound = outbound,
            warning = null,
        )
    }

    fun createProfile(key: String, name: String = ""): Profile {
        val cleanKey = key.trim().trimStart('\uFEFF').trim()
        val endpoint = parse(cleanKey)
        return Profile(name = nameFor(name, endpoint.title), key = cleanKey)
    }

    fun parseList(raw: String): List<Profile> {
        val text = raw.trim().trimStart('\uFEFF').trim()
        require(text.isNotEmpty() && text.length <= 1_048_576) {
            "Нужен непустой список до 1 МБ."
        }
        if (text.lowercase(Locale.ROOT).startsWith("[interface]")) {
            return listOf(createProfile(text, ""))
        }
        val content = if (!text.contains("://")) {
            val compact = buildString(text.length) {
                for (ch in text) {
                    if (!ch.isWhitespace()) append(ch)
                }
            }
            Base64Codec.decodeText(compact).trim()
        } else {
            text
        }
        val profiles = ArrayList<Profile>()
        content.lines().forEachIndexed { i, line ->
            val k = line.trim()
            if (k.isEmpty() || k.startsWith('#')) return@forEachIndexed
            require(profiles.size < MAX_PROFILES) { "Максимум $MAX_PROFILES профилей." }
            try {
                profiles.add(createProfile(k, ""))
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("Строка ${i + 1}. ${e.message}", e)
            }
        }
        require(profiles.isNotEmpty()) { "В списке нет ключей." }
        return profiles
    }
}

/**
 * Ручной ввод преобразуется в ту же ссылку, которую принимает импорт.
 */
data class ManualProfileForm(
    val kind: Int = 0,
    val host: String = "",
    val port: String = "",
    val user: String = "",
    val pass: String = "",
    val sni: String = "",
    val security: Int = 0,
    val publicKey: String = "",
    val shortId: String = "",
    val vision: Boolean = false,
    val transport: Int = 0,
    val path: String = "",
    val header: String = "",
) {
    fun toKeyUri(): String {
        val schemes = arrayOf("vless", "hy2", "trojan", "ss", "socks5", "http", "https", "tuic", "vmess")
        require(kind in schemes.indices) { "Неподдерживаемый тип ключа. Откройте справку для списка форматов." }
        val scheme = schemes[kind]
        val cleanHost = checkHost(host)
        val cleanPort = port.trim().toIntOrNull()?.takeIf { it in 1..65535 }
            ?: throw IllegalArgumentException("Порт должен быть от 1 до 65535.")
        val auth = when (kind) {
            0, 8 -> parseUuid(user.trim())
            1, 2 -> percentEncodeNonAlphanumeric(required(pass))
            3 -> Base64Codec.encodeUrlSafeNoPad(
                "${user.trim()}:${required(pass)}".toByteArray(Charsets.UTF_8)
            )
            in 4..6 -> if (user.isEmpty() && pass.isEmpty()) "" else {
                "${percentEncodeNonAlphanumeric(user.trim())}:${percentEncodeNonAlphanumeric(pass)}"
            }
            else -> "${percentEncodeNonAlphanumeric(user.trim())}:${percentEncodeNonAlphanumeric(pass)}"
        }
        val sb = StringBuilder()
        sb.append(scheme).append("://")
        if (auth.isNotEmpty()) sb.append(auth).append('@')
        sb.append(withPort(cleanHost, cleanPort))
        if (kind in setOf(0, 1, 2, 6, 7, 8)) {
            val tls = if (kind == 0 || kind == 8) {
                val secNames = arrayOf("tls", "reality", "none")
                require(security in secNames.indices) { "Неизвестный режим TLS." }
                secNames[security]
            } else {
                "tls"
            }
            sb.append("?security=").append(tls)
                .append("&sni=").append(percentEncodeNonAlphanumeric(sni.trim()))
            if (tls == "reality") {
                sb.append("&pbk=").append(percentEncodeNonAlphanumeric(publicKey.trim()))
                    .append("&sid=").append(percentEncodeNonAlphanumeric(shortId.trim()))
                    .append("&fp=chrome")
            }
            if (kind == 0 && vision && transport == 0 && tls != "none") {
                sb.append("&flow=xtls-rprx-vision")
            }
            if (kind in setOf(0, 2, 8) && transport != 0) {
                val trNames = arrayOf("tcp", "ws", "grpc", "httpupgrade")
                require(transport in trNames.indices) {
                    "Транспорт не поддерживается. Доступны TCP, WS, gRPC, HTTP и HTTPUpgrade."
                }
                val trName = trNames[transport]
                sb.append("&type=").append(trName)
                    .append("&path=").append(percentEncodeNonAlphanumeric(path))
                    .append("&host=").append(percentEncodeNonAlphanumeric(header.trim()))
            }
        }
        return sb.toString()
    }
}
