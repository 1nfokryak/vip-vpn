package com.mistmanager.vipvpn.core

import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class RoutingPolicyTest {
    private val json = Json { encodeDefaults = true; ignoreUnknownKeys = true }

    @Test
    fun normalizeAndSerialize() {
        var policy = RoutingPolicy()
        val (p1, _) = policy.insert(
            "https://пример.рф:443/путь?q=private#abc\n*.Example.org.\n=Example.org\n[2001:db8::1]\n192.0.2.0/24\nFirefox.exe\n\"C:\\Games\\First App.exe\"\napp:com.example.Messenger",
            RoutePath.Direct,
        )
        policy = p1
        val (p2, _) = policy.insert("EXAMPLE.ORG\nfirefox.EXE\napp:com.example.Messenger", RoutePath.Vpn)
        policy = p2
        policy.validate()

        assertEquals(8, policy.rules.size)
        assertEquals("xn--e1afmkfd.xn--p1ai", policy.rules[0].target.display)
        assertEquals(RoutePath.Vpn, policy.rules[1].path)
        assertEquals(RoutePath.Direct, policy.rules[2].path)
        assertEquals("2001:db8::1/128", policy.rules[3].target.display)
        assertEquals(RoutePath.Vpn, policy.rules[5].path)
        assertEquals("app:com.example.Messenger", policy.rules[7].target.display)
        assertEquals(RoutePath.Vpn, policy.rules[7].path)

        val encoded = json.encodeToString(policy)
        assertFalse(encoded.contains("private"))
        // Verify Rust serde externally-tagged enum JSON format
        assertTrue(encoded.contains("""{"Domain":"xn--e1afmkfd.xn--p1ai"}"""))
        assertTrue(encoded.contains("""{"Exact":"example.org"}"""))
        assertTrue(encoded.contains("""{"Network":["2001:db8::1",128]}"""))
        assertTrue(encoded.contains("""{"Program":"Firefox.exe"}"""))
        assertTrue(encoded.contains("""{"File":"C:\\Games\\First App.exe"}"""))
        assertTrue(encoded.contains("""{"App":"com.example.Messenger"}"""))

        val decoded = json.decodeFromString<RoutingPolicy>(encoded)
        assertEquals(policy, decoded)
    }

    @Test
    fun invalidBatchIsAtomic() {
        val policy = RoutingPolicy()
        val invalids = listOf(
            "*",
            "https://a:b@s.example",
            "127.0.0.1/24",
            "127.0.0.1/32",
            "::1/128",
            "0.0.0.0/8",
            "224.0.0.0/4",
            "ff00::/8",
            "2001:db8::/129",
            "0.0.0.0/0",
            "*.org",
            "https://a..org/",
            "a*b.exe",
            "C:\\Games\\..\\Test.exe",
            "..\\x.exe",
            "mailto:user@example.org",
            "app:invalid",
            "app:1bad.pkg",
        )
        for (invalid in invalids) {
            assertThrows("Expected error for: $invalid", IllegalArgumentException::class.java) {
                policy.insert("foo.example\n$invalid", RoutePath.Direct)
            }
            assertTrue(policy.rules.isEmpty())
        }
    }

    @Test
    fun priorityAndBatchingAndInteractiveSplit() {
        var policy = RoutingPolicy()
        policy = policy.insert("example.org\n10.0.0.0/8\nbrowser.exe\napp:com.example.app", RoutePath.Direct).first
        policy = policy.insert(
            "sub.example.org\n=example.org\n10.0.1.0/24\nC:\\Programs\\browser.exe",
            RoutePath.Vpn,
        ).first

        val rules = policy.compile(tun = true, interactiveTag = null, blockQuic = false)
        val order = rules.mapNotNull { it["outbound"]?.jsonPrimitive?.contentOrNull }
        // port 853(vip), 10.0.1.0/24(vip), 10.0.0.0/8(direct), ip_is_private(direct),
        // Exact(vip), sub.example.org(vip), example.org(direct), app:com.example.app(direct)
        assertEquals(
            listOf("vip", "vip", "direct", "direct", "vip", "vip", "direct", "direct"),
            order,
        )
        assertEquals("hijack-dns", rules[0]["action"]!!.jsonPrimitive.content)
        assertEquals(853, rules[1]["port"]!!.jsonPrimitive.content.toInt())
        assertEquals("vip", rules[1]["outbound"]!!.jsonPrimitive.content)
        assertEquals("reject", rules[2]["action"]!!.jsonPrimitive.content)
        assertEquals(
            listOf("172.30.250.0/30", "fdfe:dcba:9876::/126"),
            rules[2]["ip_cidr"]!!.jsonArray.map { it.jsonPrimitive.content },
        )

        // Network (ip_cidr) rules appear before ip_is_private -> direct
        val privateIdx = rules.indexOfFirst { it["ip_is_private"]?.jsonPrimitive?.boolean == true }
        val cidrVipIdx = rules.indexOfFirst {
            it["ip_cidr"]?.jsonArray?.map { el -> el.jsonPrimitive.content } == listOf("10.0.1.0/24")
        }
        val cidrDirectIdx = rules.indexOfFirst {
            it["ip_cidr"]?.jsonArray?.map { el -> el.jsonPrimitive.content } == listOf("10.0.0.0/8")
        }
        assertTrue(cidrVipIdx in 3 until privateIdx)
        assertTrue(cidrDirectIdx in (cidrVipIdx + 1) until privateIdx)
        assertEquals("direct", rules[privateIdx]["outbound"]!!.jsonPrimitive.content)

        // IPv6 ::/0 reject appears right after ip_is_private -> direct when tun == true
        val v6Reject = rules[privateIdx + 1]
        assertEquals(listOf("::/0"), v6Reject["ip_cidr"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("reject", v6Reject["action"]!!.jsonPrimitive.content)

        assertEquals("sniff", rules[privateIdx + 2]["action"]!!.jsonPrimitive.content)
        assertEquals("150ms", rules[privateIdx + 2]["timeout"]!!.jsonPrimitive.content)
        assertEquals("sniff", rules[privateIdx + 3]["action"]!!.jsonPrimitive.content)
        assertEquals("150ms", rules[privateIdx + 3]["timeout"]!!.jsonPrimitive.content)

        // tun == false omits ::/0 reject, keeps Network rules before ip_is_private -> direct
        val noTunRules = policy.compile(tun = false, interactiveTag = null, blockQuic = false)
        val noTunPrivateIdx = noTunRules.indexOfFirst { it["ip_is_private"]?.jsonPrimitive?.boolean == true }
        val noTunCidrIdx = noTunRules.indexOfFirst {
            it["ip_cidr"]?.jsonArray?.map { el -> el.jsonPrimitive.content } == listOf("10.0.1.0/24")
        }
        assertTrue(noTunCidrIdx in 0 until noTunPrivateIdx)
        assertTrue(noTunRules.none {
            it["action"]?.jsonPrimitive?.contentOrNull == "reject" &&
                it["ip_cidr"]?.jsonArray?.map { el -> el.jsonPrimitive.content } == listOf("::/0")
        })

        // Windows Program/File rules are preserved in policy but skipped on Android compile
        val rendered = rules.toString()
        assertFalse(rendered.contains("process_"))
        assertTrue(rendered.contains("package_name"))

        // Interactive UDP split check
        val split = policy.compile(tun = true, interactiveTag = "interactive", blockQuic = false)
        val original = split.filter { it["outbound"]?.jsonPrimitive?.contentOrNull != "interactive" }
        assertEquals(rules, original)

        for (i in 0 until split.size - 1) {
            if (split[i]["outbound"]?.jsonPrimitive?.contentOrNull == "interactive") {
                val stripped = LinkedHashMap(split[i])
                assertEquals(JsonPrimitive("udp"), stripped.remove("network"))
                assertEquals(
                    buildJsonArray {
                        add(JsonPrimitive("1:442"))
                        add(JsonPrimitive("444:65535"))
                    },
                    stripped.remove("port_range"),
                )
                stripped["outbound"] = JsonPrimitive("vip")
                assertEquals(split[i + 1], kotlinx.serialization.json.JsonObject(stripped))
            }
        }

        // Batching 4096 domains into one domain_suffix rule
        var many = RoutingPolicy()
        val sites = (0 until 4096).joinToString("\n") { "site$it.example" }
        many = many.insert(sites, RoutePath.Direct).first
        assertEquals(
            1,
            many.compile(tun = false, interactiveTag = null, blockQuic = false).count { it.containsKey("domain_suffix") },
        )
        assertThrows(IllegalArgumentException::class.java) {
            many.insert("overflow.example", RoutePath.Vpn)
        }
        assertEquals(4096, many.rules.size)

        // Default empty policy (blockQuic = false -> 5 rules, default blockQuic = true -> 6 rules with UDP/443 reject)
        val defaultNoQuic = RoutingPolicy().compile(tun = true, interactiveTag = null, blockQuic = false)
        assertEquals(5, defaultNoQuic.size)
        assertEquals("hijack-dns", defaultNoQuic[0]["action"]!!.jsonPrimitive.content)
        assertEquals(853, defaultNoQuic[1]["port"]!!.jsonPrimitive.content.toInt())
        assertEquals("vip", defaultNoQuic[1]["outbound"]!!.jsonPrimitive.content)
        assertEquals("reject", defaultNoQuic[2]["action"]!!.jsonPrimitive.content)
        assertTrue(defaultNoQuic[3]["ip_is_private"]!!.jsonPrimitive.boolean)
        assertEquals("direct", defaultNoQuic[3]["outbound"]!!.jsonPrimitive.content)
        assertEquals(listOf("::/0"), defaultNoQuic[4]["ip_cidr"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("reject", defaultNoQuic[4]["action"]!!.jsonPrimitive.content)

        val defaultWithQuic = RoutingPolicy().compile(tun = true, interactiveTag = null)
        assertEquals(6, defaultWithQuic.size)
        assertEquals("udp", defaultWithQuic[5]["network"]!!.jsonPrimitive.content)
        assertEquals(443, defaultWithQuic[5]["port"]!!.jsonPrimitive.content.toInt())
        assertEquals("reject", defaultWithQuic[5]["action"]!!.jsonPrimitive.content)
    }

    @Test
    fun domainBeforePublicIpAndPrivateIpBeforeAutoPrivateAndV6BeforeReject() {
        var policy = RoutingPolicy(default = RoutePath.Vpn)
        policy = policy.insert("10.0.1.0/24\n2001:db8::/32\n198.51.100.0/24", RoutePath.Vpn).first
        policy = policy.insert("example.org", RoutePath.Direct).first

        val tunRules = policy.compile(tun = true, interactiveTag = null, blockQuic = false)
        val privUserIdx = tunRules.indexOfFirst {
            it["ip_cidr"]?.jsonArray?.map { el -> el.jsonPrimitive.content } == listOf("10.0.1.0/24")
        }
        val autoPrivIdx = tunRules.indexOfFirst { it["ip_is_private"]?.jsonPrimitive?.boolean == true }
        val v6UserIdx = tunRules.indexOfFirst {
            it["ip_cidr"]?.jsonArray?.map { el -> el.jsonPrimitive.content } == listOf("2001:db8::/32")
        }
        val v6RejectIdx = tunRules.indexOfFirst {
            it["action"]?.jsonPrimitive?.contentOrNull == "reject" &&
                it["ip_cidr"]?.jsonArray?.map { el -> el.jsonPrimitive.content } == listOf("::/0")
        }
        val sniffIdx = tunRules.indexOfFirst { it["action"]?.jsonPrimitive?.contentOrNull == "sniff" }
        val domainIdx = tunRules.indexOfFirst {
            it["domain_suffix"]?.jsonArray?.map { el -> el.jsonPrimitive.content } == listOf("example.org")
        }
        val pubV4Idx = tunRules.indexOfFirst {
            it["ip_cidr"]?.jsonArray?.map { el -> el.jsonPrimitive.content } == listOf("198.51.100.0/24")
        }

        assertTrue("private user CIDR before ip_is_private", privUserIdx in 0 until autoPrivIdx)
        assertTrue("explicit IPv6 before ::/0 reject", v6UserIdx in (autoPrivIdx + 1) until v6RejectIdx)
        assertTrue("sniff after ::/0 reject", sniffIdx > v6RejectIdx)
        assertTrue("domain before public IPv4", domainIdx in (sniffIdx + 1) until pubV4Idx)

        // В TUN-режиме sniff не включает ::/0.
        assertFalse(
            tunRules[sniffIdx]["ip_cidr"]!!.jsonArray.map { it.jsonPrimitive.content }.contains("::/0"),
        )

        // В не-TUN режиме публичный IPv6 идёт после доменов и ::/0 reject отсутствует.
        val noTunRules = policy.compile(tun = false, interactiveTag = null, blockQuic = false)
        val noTunDomainIdx = noTunRules.indexOfFirst {
            it["domain_suffix"]?.jsonArray?.map { el -> el.jsonPrimitive.content } == listOf("example.org")
        }
        val noTunV6Idx = noTunRules.indexOfFirst {
            it["ip_cidr"]?.jsonArray?.map { el -> el.jsonPrimitive.content } == listOf("2001:db8::/32")
        }
        assertTrue(noTunV6Idx > noTunDomainIdx)
        assertTrue(
            noTunRules.none {
                it["action"]?.jsonPrimitive?.contentOrNull == "reject" &&
                    it["ip_cidr"]?.jsonArray?.map { el -> el.jsonPrimitive.content } == listOf("::/0")
            },
        )
    }

    @Test
    fun blockQuicRejectsOnlyVpnTrafficAndCanBeDisabled() {
        var policy = RoutingPolicy(default = RoutePath.Vpn)
        policy = policy.insert("vpn.example.org\napp:com.example.vpnapp", RoutePath.Vpn).first
        policy = policy.insert("direct.example.org", RoutePath.Direct).first

        val blocked = policy.compile(tun = true, interactiveTag = "vip-interactive", blockQuic = true)
        val quicRejects = blocked.filter {
            it["network"]?.jsonPrimitive?.contentOrNull == "udp" &&
                it["port"]?.jsonPrimitive?.contentOrNull == "443" &&
                it["action"]?.jsonPrimitive?.contentOrNull == "reject"
        }
        assertEquals(3, quicRejects.size)
        assertEquals(
            listOf("vpn.example.org"),
            quicRejects[0]["domain_suffix"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        assertEquals(
            listOf("com.example.vpnapp"),
            quicRejects[1]["package_name"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        // Хвостовое правило блокирует QUIC для default = Vpn.
        assertFalse(quicRejects[2].containsKey("domain_suffix"))
        assertFalse(quicRejects[2].containsKey("package_name"))

        // Для direct-доменов QUIC (UDP/443) не блокируется.
        assertTrue(
            quicRejects.none {
                it["domain_suffix"]?.jsonArray?.map { el -> el.jsonPrimitive.content }?.contains("direct.example.org") == true
            },
        )

        // При blockQuic = false правила отклонения UDP/443 отсутствуют.
        val allowed = policy.compile(tun = true, interactiveTag = "vip-interactive", blockQuic = false)
        assertTrue(
            allowed.none {
                it["network"]?.jsonPrimitive?.contentOrNull == "udp" &&
                    it["port"]?.jsonPrimitive?.contentOrNull == "443" &&
                    it["action"]?.jsonPrimitive?.contentOrNull == "reject"
            },
        )

        // При default = Direct исключение касается только защищённых резолверов.
        val directPolicy = RoutingPolicy(default = RoutePath.Direct)
            .insert("direct.example.org", RoutePath.Direct).first
        val directCompiled = directPolicy.compile(tun = true, interactiveTag = null, blockQuic = true)
        val protected = directCompiled.filter {
            it["network"] == JsonPrimitive("udp") && it["port"] == JsonPrimitive(443) &&
                it["action"] == JsonPrimitive("reject")
        }
        assertEquals(2, protected.size)
        assertTrue(protected[0]["domain"]!!.jsonArray.contains(JsonPrimitive("dns.google")))
        assertFalse(protected[0]["domain"]!!.jsonArray.contains(JsonPrimitive("direct.example.org")))
        assertTrue(protected[1]["ip_cidr"]!!.jsonArray.contains(JsonPrimitive("9.9.9.9/32")))
        assertTrue(protected.all { it["no_drop"] == JsonPrimitive(true) })
    }

    @Test
    fun isPrivateCidrClassification() {
        fun addr(s: String) = java.net.InetAddress.getByName(s)
        assertTrue(RoutingPolicy.isPrivateCidr(addr("10.0.1.0"), 24))
        assertFalse(RoutingPolicy.isPrivateCidr(addr("10.0.0.0"), 7))
        assertTrue(RoutingPolicy.isPrivateCidr(addr("172.16.0.0"), 12))
        assertFalse(RoutingPolicy.isPrivateCidr(addr("172.32.0.0"), 16))
        assertTrue(RoutingPolicy.isPrivateCidr(addr("192.168.1.0"), 24))
        assertTrue(RoutingPolicy.isPrivateCidr(addr("100.64.0.0"), 10))
        assertFalse(RoutingPolicy.isPrivateCidr(addr("198.51.100.0"), 24))
        assertTrue(RoutingPolicy.isPrivateCidr(addr("fc00::"), 7))
        assertTrue(RoutingPolicy.isPrivateCidr(addr("fe80::"), 10))
        assertFalse(RoutingPolicy.isPrivateCidr(addr("2001:db8::"), 32))
    }

    @Test
    fun rejectsOverlappingReservedCidrs() {
        val policy = RoutingPolicy()
        val overlapping = listOf(
            "0.0.0.0/1",
            "126.0.0.0/7",
            "192.0.0.0/2",
            "ff00::/7",
            "fe00::/7",
            "::/127",
        )
        for (cidr in overlapping) {
            assertThrows("Expected rejection for overlapping CIDR: $cidr", IllegalArgumentException::class.java) {
                policy.insert(cidr, RoutePath.Direct)
            }
            assertTrue(policy.rules.isEmpty())
        }
    }

    @Test
    fun skipsQuicSniffWhenBlockQuicEnabledDefaultVpnAndNoDirectDomains() {
        fun hasQuicSniff(rules: List<kotlinx.serialization.json.JsonObject>): Boolean = rules.any {
            it["action"]?.jsonPrimitive?.contentOrNull == "sniff" &&
                it["network"]?.jsonPrimitive?.contentOrNull == "udp" &&
                it["port"]?.jsonPrimitive?.contentOrNull == "443"
        }

        val vpnOnly = RoutingPolicy(default = RoutePath.Vpn)
            .insert("vpn.example.org", RoutePath.Vpn).first
        val vpnOnlyRules = vpnOnly.compile(tun = true, interactiveTag = null, blockQuic = true)
        assertTrue(vpnOnlyRules.any {
            it["action"]?.jsonPrimitive?.contentOrNull == "sniff" &&
                it["network"]?.jsonPrimitive?.contentOrNull == "tcp"
        })
        assertFalse(hasQuicSniff(vpnOnlyRules))

        // Если есть direct-домен, sniff UDP/443 нужен для его определения.
        val withDirect = vpnOnly.insert("direct.example.org", RoutePath.Direct).first
        assertTrue(hasQuicSniff(withDirect.compile(tun = true, interactiveTag = null, blockQuic = true)))

        // При отключённой блокировке QUIC sniff UDP/443 также сохраняется.
        assertTrue(hasQuicSniff(vpnOnly.compile(tun = true, interactiveTag = null, blockQuic = false)))
    }
}
