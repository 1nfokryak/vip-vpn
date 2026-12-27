package com.mistmanager.vipvpn.core

object LogRedactor {
    private val VPN_URI_REGEX = Regex(
        """(?i)\b(?:vless|vmess|trojan|hy2|hysteria2|tuic|ss|socks5|socks|wg)://[^\s"'<>]+"""
    )

    private val HTTP_CRED_URI_REGEX = Regex(
        """(?i)\b(https?://)[^\s/@"'<>]+@([^\s"'<>]+)"""
    )

    private val BEARER_REGEX = Regex(
        """(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+"""
    )

    private val JSON_SECRET_REGEX = Regex(
        """(?i)("(?:password|pass|private_key|privatekey|pre_shared_key|presharedkey|public_key|publickey|pbk|sid|short_id|token|secret|auth|uuid|key)"\s*:\s*")[^"]*(")"""
    )

    private val KV_SECRET_REGEX = Regex(
        """(?i)\b(pbk|sid|short_id|password|pass|private_key|privatekey|pre_shared_key|presharedkey|public_key|publickey|token|secret|auth|uuid)=([^\s&"'<>;,)]+)"""
    )

    private val UUID_REGEX = Regex(
        """(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"""
    )

    // Matches IPv6 literals (full or compressed) when not part of a longer hex/word token.
    private val IPV6_REGEX = Regex(
        """(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?::[0-9A-Fa-f]{1,4}){1,7}|::)(?![0-9A-Fa-f:])"""
    )

    private val IPV4_REGEX = Regex(
        """(?<![0-9.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![0-9.])"""
    )

    fun redact(line: String): String {
        if (line.isEmpty()) return line
        var out = line
        out = VPN_URI_REGEX.replace(out) { m ->
            val scheme = m.value.substringBefore("://")
            "$scheme://[СКРЫТО]"
        }
        out = HTTP_CRED_URI_REGEX.replace(out) { m ->
            "${m.groupValues[1]}[СКРЫТО]@${m.groupValues[2]}"
        }
        out = BEARER_REGEX.replace(out) { m ->
            "${m.groupValues[1]} [СКРЫТО]"
        }
        out = JSON_SECRET_REGEX.replace(out) { m ->
            "${m.groupValues[1]}[СКРЫТО]${m.groupValues[2]}"
        }
        out = KV_SECRET_REGEX.replace(out) { m ->
            "${m.groupValues[1]}=[СКРЫТО]"
        }
        out = UUID_REGEX.replace(out, "[UUID]")
        out = IPV6_REGEX.replace(out) { m ->
            val parsed = IpLiteral.parseV6(m.value) ?: return@replace m.value
            if (parsed.isLoopback || parsed.isUnspecified) m.value else "[IP]"
        }
        out = IPV4_REGEX.replace(out) { m ->
            val parsed = IpLiteral.parseV4(m.value) ?: return@replace m.value
            if (parsed.isLoopback || parsed.isUnspecified) m.value else "[IP]"
        }
        return out
    }
}
