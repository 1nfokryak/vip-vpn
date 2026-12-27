package com.mistmanager.vipvpn.core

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

    private fun <T : Throwable> assertThrows(expected: Class<T>, block: () -> Unit): T {
        return org.junit.Assert.assertThrows(expected, block)
    }
}
