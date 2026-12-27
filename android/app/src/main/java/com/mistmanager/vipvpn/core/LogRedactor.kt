package com.mistmanager.vipvpn.core

object LogRedactor {
    private val SECRET_FIELD_NAMES =
        "password|pass|pwd|private_?key|pre_?shared_?key|presharedkey|public_?key|pbk|sid|short_?id|token|probe_?token|secret|api_?secret|api_?key|obfs_?password|auth|uuid|key"

    private val VPN_URI_REGEX = Regex(
        """(?i)\b(?:vless|vmess|trojan|hy2|hysteria2|hysteria|tuic|ss|shadowsocks|socks5|socks4a?|socks|wg|wireguard|anytls)://[^\s"'<>]+"""
    )

    private val HTTP_CRED_URI_REGEX = Regex(
        """(?i)\b(https?://)[^\s/@"'<>]+@([^\s"'<>]+)"""
    )

    private val GITHUB_HOSTS = setOf(
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    )

    // Plain https:// URLs without userinfo whose host is not GitHub — hide path/query/fragment.
    private val PLAIN_HTTPS_URL_REGEX = Regex(
        """(?i)\b(https://)([^\s/@"'<>:?#]+(?::\d+)?)(/[^\s"'<>?#]+(?:\?[^\s"'<>#]*)?(?:#[^\s"'<>]*)?|\?[^\s"'<>#]+(?:#[^\s"'<>]*)?|#[^\s"'<>]+)"""
    )

    // Query strings on credentialed http(s) URLs for non-GitHub hosts.
    private val HTTP_CRED_QUERY_REGEX = Regex(
        """(?i)\b(https?://\[СКРЫТО\]@[^\s"'<>?#]+)\?[^\s"'<>#]+"""
    )

    private val AUTH_HEADER_REGEX = Regex(
        """(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+"""
    )

    private val ESCAPED_JSON_SECRET_REGEX = Regex(
        """(?i)(\\"(?:$SECRET_FIELD_NAMES)\\"\s*:\s*\\")(.*?)(\\")"""
    )

    private val JSON_SECRET_REGEX = Regex(
        """(?i)("(?:$SECRET_FIELD_NAMES)"\s*:\s*")((?:\\.|[^"\\])*)(")"""
    )

    private val KV_SECRET_REGEX = Regex(
        """(?i)\b($SECRET_FIELD_NAMES)(\s*=\s*)([^\s&"'<>;,)]+)"""
    )

    private val HEX_TOKEN_AFTER_KEY_REGEX = Regex(
        """(?i)\b((?:$SECRET_FIELD_NAMES)[\s:=]+)[0-9a-f]{32}(?:[0-9a-f]{32})?\b"""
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
        out = HTTP_CRED_QUERY_REGEX.replace(out) { m ->
            "${m.groupValues[1]}?[СКРЫТО]"
        }
        out = PLAIN_HTTPS_URL_REGEX.replace(out) { m ->
            val hostPort = m.groupValues[2]
            val host = hostPort.substringBefore(':').lowercase()
            if (host in GITHUB_HOSTS) {
                m.value
            } else {
                "${m.groupValues[1]}$hostPort/[СКРЫТО]"
            }
        }
        out = AUTH_HEADER_REGEX.replace(out) { m ->
            "${m.groupValues[1]} [СКРЫТО]"
        }
        out = ESCAPED_JSON_SECRET_REGEX.replace(out) { m ->
            "${m.groupValues[1]}[СКРЫТО]${m.groupValues[3]}"
        }
        out = JSON_SECRET_REGEX.replace(out) { m ->
            "${m.groupValues[1]}[СКРЫТО]${m.groupValues[3]}"
        }
        out = KV_SECRET_REGEX.replace(out) { m ->
            "${m.groupValues[1]}${m.groupValues[2]}[СКРЫТО]"
        }
        out = HEX_TOKEN_AFTER_KEY_REGEX.replace(out) { m ->
            "${m.groupValues[1]}[СКРЫТО]"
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
