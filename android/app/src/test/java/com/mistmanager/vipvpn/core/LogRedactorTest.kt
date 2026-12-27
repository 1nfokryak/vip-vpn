package com.mistmanager.vipvpn.core

import com.mistmanager.vipvpn.ui.UpdateUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LogRedactorTest {
    @Test
    fun redactsVpnUrisAndCredsAndSecrets() {
        val line = "import vless://550e8400-e29b-41d4-a716-446655440000@203.0.113.10:443?pbk=ABCDEF&sid=0102#EU"
        val redacted = LogRedactor.redact(line)
        assertFalse(redacted.contains("550e8400"))
        assertFalse(redacted.contains("203.0.113.10"))
        assertFalse(redacted.contains("ABCDEF"))
        assertFalse(redacted.contains("0102"))
        assertTrue(redacted.contains("vless://[СКРЫТО]"))
    }

    @Test
    fun redactsHttpCredsBearerAndJsonFields() {
        val line = """req https://user:supersecret@198.51.100.7/sub Authorization: Bearer tok_12345 {"password":"pw","private_key":"pk","uuid":"550e8400-e29b-41d4-a716-446655440000"}"""
        val redacted = LogRedactor.redact(line)
        assertFalse(redacted.contains("user:supersecret"))
        assertFalse(redacted.contains("tok_12345"))
        assertFalse(redacted.contains("198.51.100.7"))
        assertFalse(redacted.contains("\"pw\""))
        assertFalse(redacted.contains("\"pk\""))
        assertFalse(redacted.contains("550e8400"))
        assertTrue(redacted.contains("https://[СКРЫТО]@[IP]/sub"))
        assertTrue(redacted.contains("Bearer [СКРЫТО]"))
    }

    @Test
    fun redactsKeyValueUuidAndExternalIpsWhileKeepingLoopback() {
        val line = "local=127.0.0.1 v6local=::1 remote=9.9.9.9 v6=2001:db8::1 pbk=XYZ sid=aa11 id=550e8400-e29b-41d4-a716-446655440000"
        val redacted = LogRedactor.redact(line)
        assertTrue(redacted.contains("local=127.0.0.1"))
        assertTrue(redacted.contains("v6local=::1"))
        assertFalse(redacted.contains("9.9.9.9"))
        assertFalse(redacted.contains("2001:db8::1"))
        assertFalse(redacted.contains("XYZ"))
        assertFalse(redacted.contains("aa11"))
        assertFalse(redacted.contains("550e8400"))
        assertEquals(
            "local=127.0.0.1 v6local=::1 remote=[IP] v6=[IP] pbk=[СКРЫТО] sid=[СКРЫТО] id=[UUID]",
            redacted,
        )
    }

    @Test
    fun subscriptionUrlValidatorRejectsHttpAndUserinfo() {
        assertThrows(IllegalArgumentException::class.java) {
            SubscriptionClient.validateHttpsUrl("http://example.org/sub")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SubscriptionClient.validateHttpsUrl("https://u:p@example.org/sub")
        }
        assertEquals(
            "https://example.org/sub",
            SubscriptionClient.validateHttpsUrl("https://example.org/sub"),
        )
    }

    @Test
    fun redactsExtendedUrlsSchemesAuthAndKeyFormats() {
        val secretHex32 = "0123456789abcdef0123456789abcdef"
        val secretHex64 = secretHex32 + secretHex32
        val line = listOf(
            "sub=https://sub.example.org/api/v1/secret-token?user=alice",
            "gh=https://github.com/1nfokryak/vip-vpn/releases/download/v1.3.4/app.apk",
            "Authorization: Basic dXNlcjpwYXNz",
            "PrivateKey = YmFzZTY0X3ByaXZhdGVfa2V5",
            "api_key=k1 probe_token=t1 api_secret=s1 obfs_password=o1 short_id=abcd pwd=p1 key=raw",
            """escaped={\"password\":\"esc_pw\",\"token\":\"esc_tok\"}""",
            "token: $secretHex32 secret=$secretHex64",
            "s4=socks4://user:pw@example.org:1080 s4a=socks4a://example.org:1080 ss=shadowsocks://abc wg=wireguard://def hy=hysteria://ghi any=anytls://jkl",
        ).joinToString(" ")

        val redacted = LogRedactor.redact(line)
        assertFalse(redacted.contains("secret-token"))
        assertFalse(redacted.contains("user=alice"))
        assertTrue(redacted.contains("https://sub.example.org/[СКРЫТО]"))
        assertTrue(redacted.contains("https://github.com/1nfokryak/vip-vpn/releases/download/v1.3.4/app.apk"))
        assertTrue(redacted.contains("Authorization: Basic [СКРЫТО]"))
        assertFalse(redacted.contains("dXNlcjpwYXNz"))
        assertFalse(redacted.contains("YmFzZTY0X3ByaXZhdGVfa2V5"))
        assertFalse(redacted.contains("=k1"))
        assertFalse(redacted.contains("=t1"))
        assertFalse(redacted.contains("=s1"))
        assertFalse(redacted.contains("=o1"))
        assertFalse(redacted.contains("=abcd"))
        assertFalse(redacted.contains("=p1"))
        assertFalse(redacted.contains("=raw"))
        assertFalse(redacted.contains("esc_pw"))
        assertFalse(redacted.contains("esc_tok"))
        assertFalse(redacted.contains(secretHex32))
        assertTrue(redacted.contains("socks4://[СКРЫТО]"))
        assertTrue(redacted.contains("socks4a://[СКРЫТО]"))
        assertTrue(redacted.contains("shadowsocks://[СКРЫТО]"))
        assertTrue(redacted.contains("wireguard://[СКРЫТО]"))
        assertTrue(redacted.contains("hysteria://[СКРЫТО]"))
        assertTrue(redacted.contains("anytls://[СКРЫТО]"))

        val err = UpdateUiState.Error("fail https://sub.example.org/private/123 password=hunter2")
        assertFalse(err.message.contains("private/123"))
        assertFalse(err.message.contains("hunter2"))
    }

    private fun <T : Throwable> assertThrows(expected: Class<T>, block: () -> Unit): T {
        return org.junit.Assert.assertThrows(expected, block)
    }
}
