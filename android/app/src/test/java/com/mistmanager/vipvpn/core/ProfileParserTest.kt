package com.mistmanager.vipvpn.core

import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ProfileParserTest {
    private val sampleUuid = "550e8400-e29b-41d4-a716-446655440000"
    private val validKey32B64 = Base64Codec.encodeUrlSafeNoPad(ByteArray(32) { (it + 1).toByte() })

    @Test
    fun vlessRealityWithVision() {
        val uri = "vless://$sampleUuid@example.org:443?encryption=none&security=reality&sni=cdn.example.org&pbk=$validKey32B64&sid=01ab23cd&fp=firefox&flow=xtls-rprx-vision-udp443&packetEncoding=xudp#EU%20Main"
        val ep = ProfileParser.parse(uri)
        assertEquals("VLESS", ep.protocol)
        assertEquals("EU Main", ep.title)
        assertEquals("example.org", ep.server)
        assertEquals(443, ep.port)
        assertEquals("example.org:443", ep.address())
        assertNull(ep.warning)
        assertEquals("vless", ep.outbound["type"]!!.jsonPrimitive.content)
        assertEquals(sampleUuid, ep.outbound["uuid"]!!.jsonPrimitive.content)
        assertEquals("xtls-rprx-vision", ep.outbound["flow"]!!.jsonPrimitive.content)
        assertEquals("xudp", ep.outbound["packet_encoding"]!!.jsonPrimitive.content)
        val tls = ep.outbound["tls"]!!.jsonObject
        assertTrue(tls["enabled"]!!.jsonPrimitive.boolean)
        assertEquals("cdn.example.org", tls["server_name"]!!.jsonPrimitive.content)
        val reality = tls["reality"]!!.jsonObject
        assertTrue(reality["enabled"]!!.jsonPrimitive.boolean)
        assertEquals(validKey32B64, reality["public_key"]!!.jsonPrimitive.content)
        assertEquals("01ab23cd", reality["short_id"]!!.jsonPrimitive.content)
        assertEquals("firefox", tls["utls"]!!.jsonObject["fingerprint"]!!.jsonPrimitive.content)
    }

    @Test
    fun vlessTransports() {
        val ws = ProfileParser.parse("vless://$sampleUuid@example.org:443?security=tls&sni=example.org&type=ws&path=/ws&host=ws.example.org")
        val wsTr = ws.outbound["transport"]!!.jsonObject
        assertEquals("ws", wsTr["type"]!!.jsonPrimitive.content)
        assertEquals("/ws", wsTr["path"]!!.jsonPrimitive.content)
        assertEquals("ws.example.org", wsTr["headers"]!!.jsonObject["Host"]!!.jsonPrimitive.content)

        val grpc = ProfileParser.parse("vless://$sampleUuid@example.org:443?security=tls&sni=example.org&type=grpc&serviceName=/my.svc")
        val grpcTr = grpc.outbound["transport"]!!.jsonObject
        assertEquals("my.svc", grpcTr["service_name"]!!.jsonPrimitive.content)
        assertEquals("15s", grpcTr["idle_timeout"]!!.jsonPrimitive.content)
        assertEquals("10s", grpcTr["ping_timeout"]!!.jsonPrimitive.content)
        assertFalse(grpcTr["permit_without_stream"]!!.jsonPrimitive.boolean)
        // Default uTLS chrome on TCP TLS when fp omitted
        assertEquals("chrome", grpc.outbound["tls"]!!.jsonObject["utls"]!!.jsonObject["fingerprint"]!!.jsonPrimitive.content)

        val h2 = ProfileParser.parse("vless://$sampleUuid@example.org:443?security=tls&sni=example.org&type=h2&host=a.org,b.org&path=/h2")
        val h2Tr = h2.outbound["transport"]!!.jsonObject
        assertEquals("http", h2Tr["type"]!!.jsonPrimitive.content)
        assertEquals(2, h2Tr["host"]!!.jsonArray.size)

        val hu = ProfileParser.parse("vless://$sampleUuid@example.org:443?security=tls&sni=example.org&type=httpupgrade&host=hu.org&path=/up")
        assertEquals("httpupgrade", hu.outbound["transport"]!!.jsonObject["type"]!!.jsonPrimitive.content)
    }

    @Test
    fun vlessWithoutTlsWarnsAndStrictRejects() {
        val ep = ProfileParser.parse("vless://$sampleUuid@example.org:8080")
        assertNotNull(ep.warning)
        ep.checkSecurity(strict = false)
        assertThrows(IllegalArgumentException::class.java) {
            ep.checkSecurity(strict = true)
        }
    }

    @Test
    fun vmessBase64AndUri() {
        val json = """{"v":"2","ps":"VMess Test","add":"vm.example.org","port":"443","id":"$sampleUuid","aid":0,"scy":"aes-128-gcm","net":"ws","host":"vm.example.org","path":"/vm","tls":"tls","sni":"vm.example.org"}"""
        val b64 = Base64Codec.encodeStandard(json.toByteArray(Charsets.UTF_8))
        val ep = ProfileParser.parse("vmess://$b64")
        assertEquals("VMess", ep.protocol)
        assertEquals("VMess Test", ep.title)
        assertEquals("vm.example.org", ep.server)
        assertEquals(443, ep.port)
        assertEquals("aes-128-gcm", ep.outbound["security"]!!.jsonPrimitive.content)
        assertEquals("ws", ep.outbound["transport"]!!.jsonObject["type"]!!.jsonPrimitive.content)
    }

    @Test
    fun trojanAndHysteria2AndTuic() {
        val tr = ProfileParser.parse("trojan://secret@example.org#Tr")
        assertEquals("Trojan", tr.protocol)
        assertEquals(443, tr.port)
        assertEquals("secret", tr.outbound["password"]!!.jsonPrimitive.content)

        val hy = ProfileParser.parse("hy2://pass@example.org:8443?obfs=salamander&obfs-password=obfspw&sni=example.org#Hy")
        assertEquals("Hysteria 2", hy.protocol)
        assertEquals(8443, hy.port)
        assertEquals("salamander", hy.outbound["obfs"]!!.jsonObject["type"]!!.jsonPrimitive.content)
        assertEquals("obfspw", hy.outbound["obfs"]!!.jsonObject["password"]!!.jsonPrimitive.content)

        val tuic = ProfileParser.parse("tuic://$sampleUuid:tuicpass@example.org?congestion_control=bbr&udp_relay_mode=quic#Tuic")
        assertEquals("TUIC", tuic.protocol)
        assertEquals(443, tuic.port)
        assertEquals("bbr", tuic.outbound["congestion_control"]!!.jsonPrimitive.content)
        assertEquals("h3", tuic.outbound["tls"]!!.jsonObject["alpn"]!!.jsonArray[0].jsonPrimitive.content)
    }

    @Test
    fun shadowsocksSip002AndLegacy() {
        val creds = Base64Codec.encodeUrlSafeNoPad("aes-256-gcm:mypw".toByteArray(Charsets.UTF_8))
        val sip = ProfileParser.parse("ss://$creds@example.org:8388#SS")
        assertEquals("Shadowsocks", sip.protocol)
        assertEquals("aes-256-gcm", sip.outbound["method"]!!.jsonPrimitive.content)
        assertEquals("mypw", sip.outbound["password"]!!.jsonPrimitive.content)

        val full = Base64Codec.encodeStandard("chacha20-ietf-poly1305:pw2@[2001:db8::1]:9000".toByteArray(Charsets.UTF_8))
        val legacy = ProfileParser.parse("ss://$full#SS6")
        assertEquals("2001:db8::1", legacy.server)
        assertEquals("[2001:db8::1]:9000", legacy.address())
        assertEquals(9000, legacy.port)
    }

    @Test
    fun proxyProtocolsAndSubscriptionGuard() {
        val socks = ProfileParser.parse("socks5://u:p@example.org:1080")
        assertEquals("SOCKS5", socks.protocol)
        assertNotNull(socks.warning)

        val http = ProfileParser.parse("http://u:p@example.org:8080")
        assertEquals("HTTP", http.protocol)
        assertNotNull(http.warning)

        val https = ProfileParser.parse("https://u:p@example.org:443?sni=example.org")
        assertEquals("HTTPS", https.protocol)
        assertNull(https.warning)

        val ex = assertThrows(IllegalArgumentException::class.java) {
            ProfileParser.parse("https://example.org/sub/list")
        }
        assertTrue(ex.message!!.contains("Подписка"))
    }

    @Test
    fun wireguardIniParsing() {
        val priv = Base64Codec.encodeStandard(ByteArray(32) { 1 })
        val pub = Base64Codec.encodeStandard(ByteArray(32) { 2 })
        val wg = """
            [Interface]
            PrivateKey = $priv
            Address = 10.7.0.2/32
            MTU = 1380

            [Peer]
            PublicKey = $pub
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = пример.рф:51820
            PersistentKeepalive = 25
        """.trimIndent()
        val ep = ProfileParser.parse(wg)
        assertEquals("WireGuard", ep.protocol)
        assertEquals("xn--e1afmkfd.xn--p1ai", ep.server)
        assertEquals(51820, ep.port)
        assertEquals(1380, ep.outbound["mtu"]!!.jsonPrimitive.int)
        assertEquals(25, ep.outbound["peers"]!!.jsonArray[0].jsonObject["persistent_keepalive_interval"]!!.jsonPrimitive.int)
    }

    @Test
    fun pinSha256RejectedAndInsecureForbiddenOnReality() {
        val pinErr = assertThrows(IllegalArgumentException::class.java) {
            ProfileParser.parse("trojan://pw@example.org:443?pinSHA256=deadbeef")
        }
        assertTrue(pinErr.message!!.contains("pinSHA256"))

        val realityInsecure = assertThrows(IllegalArgumentException::class.java) {
            ProfileParser.parse("vless://$sampleUuid@example.org:443?security=reality&sni=example.org&pbk=$validKey32B64&insecure=1")
        }
        assertTrue(realityInsecure.message!!.contains("REALITY"))

        val tlsInsecure = ProfileParser.parse("trojan://pw@example.org:443?allowInsecure=1")
        assertNotNull(tlsInsecure.warning)
    }

    @Test
    fun parseListSupportsBomCommentsAndBase64() {
        val plain = "\uFEFF# comment\n\nhy2://pass1@a.example.org#One\ntrojan://pass2@b.example.org#Two\n"
        val fromPlain = ProfileParser.parseList(plain)
        assertEquals(2, fromPlain.size)
        assertEquals("One", fromPlain[0].name)

        val b64 = Base64Codec.encodeStandard(plain.trimStart('\uFEFF').toByteArray(Charsets.UTF_8))
        val fromB64 = ProfileParser.parseList(b64)
        assertEquals(2, fromB64.size)
        assertEquals(fromPlain[0].identityHex(), fromB64[0].identityHex())
        assertFalse(fromPlain[0].toString().contains("pass1"))
    }

    @Test
    fun manualFormGeneratesValidKeyUri() {
        val form = ManualProfileForm(
            kind = 0,
            host = "пример.рф",
            port = "443",
            user = sampleUuid,
            sni = "cdn.example.org",
            security = 1,
            publicKey = validKey32B64,
            shortId = "abcd",
            vision = true,
            transport = 0,
        )
        val uri = form.toKeyUri()
        val parsed = ProfileParser.parse(uri)
        assertEquals("VLESS", parsed.protocol)
        assertEquals("xn--e1afmkfd.xn--p1ai", parsed.server)
        assertEquals("xtls-rprx-vision", parsed.outbound["flow"]!!.jsonPrimitive.content)
        assertNull(parsed.warning)
    }

    @Test
    fun rejectsPortZeroControlCharsInvalidFormIndicesAndStrictVmessAlterId() {
        assertThrows(IllegalArgumentException::class.java) {
            ProfileParser.parse("vless://$sampleUuid@example.org:0?security=tls&sni=example.org")
        }
        assertThrows(IllegalArgumentException::class.java) {
            ProfileParser.parse("vless://$sampleUuid@example.org:443?security=tls&sni=example.org%0d%0a")
        }
        assertThrows(IllegalArgumentException::class.java) {
            decodeFormComponent("abc%00def")
        }
        assertNull(parseUrl("https://example.org/path\u0007"))
        assertNull(parseUrl("https://example.org/path?a=1\n2"))

        assertThrows(IllegalArgumentException::class.java) {
            ManualProfileForm(kind = 0, host = "example.org", port = "443", user = sampleUuid, security = 9).toKeyUri()
        }
        assertThrows(IllegalArgumentException::class.java) {
            ManualProfileForm(kind = 0, host = "example.org", port = "443", user = sampleUuid, transport = 9).toKeyUri()
        }

        val vmessOld = ProfileParser.parse("vmess://$sampleUuid@example.org:443?aid=1&security=tls&sni=example.org")
        vmessOld.checkSecurity(strict = false)
        assertThrows(IllegalArgumentException::class.java) {
            vmessOld.checkSecurity(strict = true)
        }
    }
}
