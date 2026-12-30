package com.mistmanager.vipvpn.engine

import com.mistmanager.vipvpn.core.ProfileParser
import com.mistmanager.vipvpn.core.RoutePath
import com.mistmanager.vipvpn.core.RouteRule
import com.mistmanager.vipvpn.core.RouteTarget
import com.mistmanager.vipvpn.core.RoutingPolicy
import com.mistmanager.vipvpn.core.Settings
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfigPlannerTest {
    private val testPorts = EnginePorts(
        localPort = 20808,
        healthPort = 20809,
        apiPort = 20810,
        apiSecret = "secret-hex",
        probeToken = "probe-hex",
        appProxyPort = 20811,
    )

    private val realityGrpcKey =
        "vless://11111111-2222-3333-4444-555555555555@vpn.example.org:443" +
            "?encryption=none&security=reality&sni=example.com&fp=chrome" +
            "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01234567" +
            "&type=grpc&serviceName=vip#Main"

    private val tlsKey =
        "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443" +
            "?encryption=none&security=tls&sni=cdn.example.org&type=ws&path=/ws#TLS"

    private val tlsVisionKey = tlsKey.replace("type=ws&path=/ws", "type=tcp&flow=xtls-rprx-vision")

    private val wireGuardKey = """
        [Interface]
        PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
        Address = 10.66.66.2/32
        MTU = 1380

        [Peer]
        PublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
        Endpoint = 198.51.100.20:51820
        AllowedIPs = 0.0.0.0/0
    """.trimIndent()

    @Test
    fun buildsQuad9DohAndLocalHostsAndTunGvisor() {
        val primary = ProfileParser.parse(tlsKey)
        val settings = Settings(
            dns = "9.9.9.9",
            secureDns = true,
            strict = true,
            tlsRetry = false,
            mtu = 1400,
            routes = RoutingPolicy(
                default = RoutePath.Vpn,
                rules = listOf(RouteRule(RouteTarget.Domain("example.org"), RoutePath.Direct)),
            ),
        )
        val plan = ConnectionPlan.build(primary, null, settings)
        val cfg = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = testPorts)

        // Log disabled
        assertEquals(true, cfg["log"]!!.jsonObject["disabled"]!!.jsonPrimitive.booleanOrNull)

        // DNS servers & optimistic cache
        val dns = cfg["dns"]!!.jsonObject
        assertEquals("ipv4_only", dns["strategy"]!!.jsonPrimitive.content)
        assertEquals(true, dns["reverse_mapping"]!!.jsonPrimitive.booleanOrNull)
        assertEquals(4096, dns["cache_capacity"]!!.jsonPrimitive.intOrNull)
        assertEquals("6s", dns["timeout"]!!.jsonPrimitive.content)
        val optimistic = dns["optimistic"]!!.jsonObject
        assertEquals(true, optimistic["enabled"]!!.jsonPrimitive.booleanOrNull)
        assertEquals("1h", optimistic["timeout"]!!.jsonPrimitive.content)

        val exp = cfg["experimental"]!!.jsonObject
        assertNull(exp["cache_file"])
        val clashApi = exp["clash_api"]!!.jsonObject
        assertEquals(0, clashApi["access_control_allow_origin"]!!.jsonArray.size)
        assertEquals(false, clashApi["access_control_allow_private_network"]!!.jsonPrimitive.booleanOrNull)
        val servers = dns["servers"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        val bootstrap = servers["bootstrap"]!!.jsonObject
        assertEquals("https", bootstrap["type"]!!.jsonPrimitive.content)
        assertEquals("9.9.9.9", bootstrap["server"]!!.jsonPrimitive.content)
        assertEquals("dns.quad9.net", bootstrap["tls"]!!.jsonObject["server_name"]!!.jsonPrimitive.content)
        assertEquals("1.2", bootstrap["tls"]!!.jsonObject["min_version"]!!.jsonPrimitive.content)
        val viaVip = servers["via-vip"]!!.jsonObject
        assertEquals("vip", viaVip["detour"]!!.jsonPrimitive.content)
        val localHosts = servers["local-hosts"]!!.jsonObject
        assertEquals("hosts", localHosts["type"]!!.jsonPrimitive.content)
        assertEquals("127.0.0.1", localHosts["predefined"]!!.jsonObject["localhost"]!!.jsonPrimitive.content)

        // TUN inbound
        val inbounds = cfg["inbounds"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        val tun = inbounds["vpn-in"]!!.jsonObject
        assertEquals("tun", tun["type"]!!.jsonPrimitive.content)
        assertEquals("gvisor", tun["stack"]!!.jsonPrimitive.content)
        assertEquals("hijack", tun["dns_mode"]!!.jsonPrimitive.content)
        assertEquals(1400, tun["mtu"]!!.jsonPrimitive.intOrNull)
        assertEquals(true, tun["auto_route"]!!.jsonPrimitive.booleanOrNull)
        assertEquals(true, tun["strict_route"]!!.jsonPrimitive.booleanOrNull)
        assertEquals(
            listOf("172.30.250.1/30", "fdfe:dcba:9876::1/126"),
            tun["address"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        assertNull(inbounds["local"])

        // Health inbound auth + reject rule + app-vpn auth + reject before user rules
        val appVpn = inbounds["app-vpn"]!!.jsonObject
        assertEquals("http", appVpn["type"]!!.jsonPrimitive.content)
        assertEquals("127.0.0.1", appVpn["listen"]!!.jsonPrimitive.content)
        assertEquals(20811, appVpn["listen_port"]!!.jsonPrimitive.intOrNull)
        val appUsers = appVpn["users"]!!.jsonArray
        assertEquals(1, appUsers.size)
        assertEquals("app", appUsers[0].jsonObject["username"]!!.jsonPrimitive.content)
        assertEquals(testPorts.probeToken, appUsers[0].jsonObject["password"]!!.jsonPrimitive.content)

        val rules = cfg["route"]!!.jsonObject["rules"]!!.jsonArray
        assertEquals("health", rules[0].jsonObject["inbound"]!!.jsonPrimitive.content)
        assertEquals("link-0", rules[0].jsonObject["auth_user"]!!.jsonPrimitive.content)
        assertEquals("link-0", rules[0].jsonObject["outbound"]!!.jsonPrimitive.content)
        assertEquals("health", rules[1].jsonObject["inbound"]!!.jsonPrimitive.content)
        assertEquals("reject", rules[1].jsonObject["action"]!!.jsonPrimitive.content)
        assertEquals("app-vpn", rules[2].jsonObject["inbound"]!!.jsonPrimitive.content)
        assertEquals("app", rules[2].jsonObject["auth_user"]!!.jsonPrimitive.content)
        assertEquals("route", rules[2].jsonObject["action"]!!.jsonPrimitive.content)
        assertEquals("vip", rules[2].jsonObject["outbound"]!!.jsonPrimitive.content)
        assertEquals("app-vpn", rules[3].jsonObject["inbound"]!!.jsonPrimitive.content)
        assertEquals("reject", rules[3].jsonObject["action"]!!.jsonPrimitive.content)
        // app-vpn route and reject come before vpn-in / user rules
        val userRuleIdx = rules.indexOfFirst { it.jsonObject.containsKey("domain_suffix") }
        assertTrue(userRuleIdx > 3)
    }

    @Test
    fun interactiveSplitEnabledForSingleLinkGrpcAndHttpAndWithReserve() {
        val primaryGrpc = ProfileParser.parse(realityGrpcKey)
        val reserveTls = ProfileParser.parse(tlsKey)
        val settingsNoRetry = Settings(strict = true, tlsRetry = false, secureDns = true)

        // Single link gRPC (tlsRetry = false)
        val singlePlan = ConnectionPlan.build(primaryGrpc, null, settingsNoRetry)
        assertEquals(1, singlePlan.links.size)
        assertFalse(singlePlan.hasPrimaryPair())
        assertTrue(singlePlan.supportsInteractiveSplit())
        assertTrue(singlePlan.separateDns(settingsNoRetry))

        // gRPC with reserve profile
        val reservePlan = ConnectionPlan.build(primaryGrpc, reserveTls, settingsNoRetry)
        assertEquals(2, reservePlan.links.size)
        assertFalse(reservePlan.hasPrimaryPair())
        assertTrue(reservePlan.supportsInteractiveSplit())
        assertTrue(reservePlan.separateDns(settingsNoRetry))
        val cfgReserve = ConfigPlanner.buildConfig(reservePlan, settingsNoRetry, tun = true, ports = testPorts)
        val outbounds = cfgReserve["outbounds"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        assertNotNull(outbounds["vip-interactive"])

        // HTTP/H2 transport
        val h2Key =
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443" +
                "?encryption=none&security=tls&sni=cdn.example.org&type=h2&host=a.org&path=/h2#H2"
        val h2Plan = ConnectionPlan.build(ProfileParser.parse(h2Key), null, settingsNoRetry)
        assertTrue(h2Plan.supportsInteractiveSplit())
        assertTrue(h2Plan.separateDns(settingsNoRetry))

        // WS transport should NOT enable interactive split
        val wsPlan = ConnectionPlan.build(reserveTls, null, settingsNoRetry)
        assertFalse(wsPlan.supportsInteractiveSplit())
        assertFalse(wsPlan.separateDns(settingsNoRetry))
    }

    @Test
    fun addsTlsMinVersionAndRecordFragmentRetry() {
        val primary = ProfileParser.parse(tlsKey)
        val settings = Settings(strict = true, tlsRetry = true)
        val plan = ConnectionPlan.build(primary, null, settings)

        assertEquals(2, plan.links.size)
        val first = plan.links[0]
        val second = plan.links[1]
        assertNull(first.retryNote)
        assertEquals("1.2", first.outbound["tls"]!!.jsonObject["min_version"]!!.jsonPrimitive.content)
        assertNull(first.outbound["tls"]!!.jsonObject["record_fragment"])
        assertEquals(ConnectionPlan.NOTE_TLS_RECORD_FRAGMENT, second.retryNote)
        assertEquals(true, second.outbound["tls"]!!.jsonObject["record_fragment"]!!.jsonPrimitive.booleanOrNull)
        assertNull(second.outbound["tls"]!!.jsonObject["fragment"])
        assertNull(second.outbound["tls"]!!.jsonObject["fragment_fallback_delay"])
    }

    @Test
    fun realityGrpcSwapsUtlsFingerprintAndEnablesInteractiveSplit() {
        val primary = ProfileParser.parse(realityGrpcKey)
        val settings = Settings(strict = true, tlsRetry = true, secureDns = true)
        val plan = ConnectionPlan.build(primary, null, settings)

        assertEquals(2, plan.links.size)
        assertTrue(plan.hasPrimaryPair())
        assertTrue(plan.separateDns(settings))

        // Domain server gets bootstrap domain_resolver
        val resolver = plan.links[0].outbound["domain_resolver"]!!.jsonObject
        assertEquals("bootstrap", resolver["server"]!!.jsonPrimitive.content)
        assertEquals("prefer_ipv4", resolver["strategy"]!!.jsonPrimitive.content)

        // Fingerprint swapped chrome -> firefox without record_fragment (direct-dns bootstrap fallback preserved)
        assertEquals(
            "chrome",
            plan.links[0].outbound["tls"]!!.jsonObject["utls"]!!.jsonObject["fingerprint"]!!.jsonPrimitive.content,
        )
        assertEquals(
            "firefox",
            plan.links[1].outbound["tls"]!!.jsonObject["utls"]!!.jsonObject["fingerprint"]!!.jsonPrimitive.content,
        )
        assertNull(plan.links[1].outbound["tls"]!!.jsonObject["record_fragment"])
        assertEquals(ConnectionPlan.NOTE_REALITY_UTLS_RETRY, plan.links[1].retryNote)
        assertEquals(
            "direct-dns",
            plan.links[1].outbound["domain_resolver"]!!.jsonObject["server"]!!.jsonPrimitive.content,
        )

        val cfg = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = testPorts)
        val outbounds = cfg["outbounds"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        val vip = outbounds["vip"]!!.jsonObject
        assertEquals(false, vip["interrupt_exist_connections"]!!.jsonPrimitive.booleanOrNull)
        assertNotNull(outbounds["vip-interactive"])
        assertNotNull(outbounds["interactive-link-0"])
        assertNotNull(outbounds["interactive-link-1"])

        val dnsServers = cfg["dns"]!!.jsonObject["servers"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        assertEquals("vip-interactive", dnsServers["via-vip"]!!.jsonObject["detour"]!!.jsonPrimitive.content)
    }

    @Test
    fun wireGuardGoesIntoEndpointsNotOutbounds() {
        val primary = ProfileParser.parse(wireGuardKey)
        val settings = Settings(tlsRetry = true)
        val plan = ConnectionPlan.build(primary, null, settings)
        val cfg = ConfigPlanner.buildConfig(plan, settings, tun = false, ports = testPorts)

        val endpoints = cfg["endpoints"]!!.jsonArray
        assertEquals(1, endpoints.size)
        assertEquals("wireguard", endpoints[0].jsonObject["type"]!!.jsonPrimitive.content)
        assertEquals("link-0", endpoints[0].jsonObject["tag"]!!.jsonPrimitive.content)

        val outboundTags = cfg["outbounds"]!!.jsonArray.map {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        assertFalse(outboundTags.contains("link-0"))
        assertTrue(outboundTags.contains("vip"))
        assertTrue(outboundTags.contains("direct"))

        val inbounds = cfg["inbounds"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        assertNotNull(inbounds["local"])
        assertEquals("mixed", inbounds["local"]!!.jsonObject["type"]!!.jsonPrimitive.content)
    }

    @Test
    fun wireGuardReserveWithGrpcPrimaryKeepsWgInEndpointsAndAddsResolveRule() {
        val primary = ProfileParser.parse(realityGrpcKey)
        val reserve = ProfileParser.parse(wireGuardKey)
        val settings = Settings(strict = true, tlsRetry = false, secureDns = true)
        val plan = ConnectionPlan.build(primary, reserve, settings)
        assertTrue(plan.supportsInteractiveSplit())

        val cfg = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = testPorts)
        val endpoints = cfg["endpoints"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        val wgLink = plan.links.single { it.outbound["type"]?.jsonPrimitive?.contentOrNull == "wireguard" }
        assertEquals("wireguard", endpoints[wgLink.tag]!!.jsonObject["type"]!!.jsonPrimitive.content)

        val outbounds = cfg["outbounds"]!!.jsonArray.map { it.jsonObject }
        assertTrue(outbounds.none { it["type"]?.jsonPrimitive?.contentOrNull == "wireguard" })
        assertTrue(outbounds.none { it["tag"]?.jsonPrimitive?.contentOrNull == wgLink.tag })
        assertTrue(outbounds.none { it["tag"]?.jsonPrimitive?.contentOrNull == "interactive-${wgLink.tag}" })

        val dnsServers = cfg["dns"]!!.jsonObject["servers"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        val viaWg = dnsServers["via-${wgLink.tag}"]?.jsonObject
        assertNotNull("Expected DNS server via-${wgLink.tag}", viaWg)
        assertEquals(wgLink.tag, viaWg!!["detour"]!!.jsonPrimitive.content)

        val rules = cfg["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        val resolveRule = rules.firstOrNull {
            it["inbound"]?.jsonPrimitive?.contentOrNull == "health" &&
                it["action"]?.jsonPrimitive?.contentOrNull == "resolve" &&
                it["server"]?.jsonPrimitive?.contentOrNull == "via-${wgLink.tag}"
        }
        assertNotNull("Expected resolve rule on inbound=health for via-${wgLink.tag}", resolveRule)
    }

    @Test
    fun localInboundOmittedInTunAndPresentOtherwise() {
        val primary = ProfileParser.parse(tlsKey)
        val settings = Settings(strict = true, tlsRetry = false)
        val plan = ConnectionPlan.build(primary, null, settings)

        val tunCfg = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = testPorts)
        val tunInbounds = tunCfg["inbounds"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        assertNull(tunInbounds["local"])

        val localCfg = ConfigPlanner.buildConfig(plan, settings, tun = false, ports = testPorts)
        val localInbounds = localCfg["inbounds"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        val local = localInbounds["local"]?.jsonObject
        assertNotNull(local)
        assertEquals("mixed", local!!["type"]!!.jsonPrimitive.content)
        assertEquals(testPorts.localPort, local["listen_port"]!!.jsonPrimitive.intOrNull)
    }

    @Test
    fun insecureDnsBootstrapUsesUdpWithConfiguredServer() {
        val primary = ProfileParser.parse(tlsKey)
        val settings = Settings(dns = "1.1.1.1", secureDns = false, strict = true, tlsRetry = false)
        val plan = ConnectionPlan.build(primary, null, settings)
        val cfg = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = testPorts)

        val dnsServers = cfg["dns"]!!.jsonObject["servers"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        val bootstrap = dnsServers["bootstrap"]!!.jsonObject
        assertEquals("udp", bootstrap["type"]!!.jsonPrimitive.content)
        assertEquals("1.1.1.1", bootstrap["server"]!!.jsonPrimitive.content)
    }

    @Test
    fun initialLinkIndexSetsVipDefault() {
        val primary = ProfileParser.parse(tlsKey)
        val reserve = ProfileParser.parse(wireGuardKey)
        val settings = Settings(strict = true, tlsRetry = false)
        val plan = ConnectionPlan.build(primary, reserve, settings)
        assertEquals(2, plan.links.size)

        val cfgDefault = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = testPorts)
        val vipDefault = cfgDefault["outbounds"]!!.jsonArray
            .first { it.jsonObject["tag"]!!.jsonPrimitive.content == "vip" }.jsonObject
        assertEquals("link-0", vipDefault["default"]!!.jsonPrimitive.content)

        val cfgSecond = ConfigPlanner.buildConfig(
            plan,
            settings,
            tun = true,
            ports = testPorts,
            initialLinkIndex = 1,
        )
        val vipSecond = cfgSecond["outbounds"]!!.jsonArray
            .first { it.jsonObject["tag"]!!.jsonPrimitive.content == "vip" }.jsonObject
        assertEquals("link-1", vipSecond["default"]!!.jsonPrimitive.content)
    }

    @Test
    fun bootstrapAndDirectDnsUtlsAndSpecificityRulesAndNoIndependentCache() {
        val primary = ProfileParser.parse(tlsKey)
        val settings = Settings(
            dns = "9.9.9.9",
            secureDns = true,
            strict = true,
            tlsRetry = false,
            blockQuic = false,
            routes = RoutingPolicy(
                default = RoutePath.Direct,
                rules = listOf(
                    RouteRule(RouteTarget.Domain("example.org"), RoutePath.Vpn),
                    RouteRule(RouteTarget.Domain("direct.example.org"), RoutePath.Direct),
                    RouteRule(RouteTarget.Exact("exact.example.org"), RoutePath.Vpn),
                ),
            ),
        )
        val plan = ConnectionPlan.build(primary, null, settings)
        val cfg = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = testPorts)

        val dns = cfg["dns"]!!.jsonObject
        assertNull(dns["independent_cache"])

        val servers = dns["servers"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        val bootstrapUtls = servers["bootstrap"]!!.jsonObject["tls"]!!.jsonObject["utls"]!!.jsonObject
        assertEquals(true, bootstrapUtls["enabled"]!!.jsonPrimitive.booleanOrNull)
        assertEquals("chrome", bootstrapUtls["fingerprint"]!!.jsonPrimitive.content)

        val directDns = servers["direct-dns"]!!.jsonObject
        assertEquals("https", directDns["type"]!!.jsonPrimitive.content)
        assertEquals("77.88.8.8", directDns["server"]!!.jsonPrimitive.content)
        assertEquals("common.dot.dns.yandex.net", directDns["tls"]!!.jsonObject["server_name"]!!.jsonPrimitive.content)
        assertEquals("chrome", directDns["tls"]!!.jsonObject["utls"]!!.jsonObject["fingerprint"]!!.jsonPrimitive.content)

        // Вторичный IP Яндекс DNS тоже получает правильный server_name.
        val yandexAlt = ConfigPlanner.dnsServer("77.88.8.1", "direct-alt", secure = true, useUtls = true)
        assertEquals("common.dot.dns.yandex.net", yandexAlt["tls"]!!.jsonObject["server_name"]!!.jsonPrimitive.content)

        // direct outbound использует direct-dns.
        val outbounds = cfg["outbounds"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        assertEquals("direct-dns", outbounds["direct"]!!.jsonObject["domain_resolver"]!!.jsonPrimitive.content)

        // Параметры ECH скрываются, затем идут правила сайтов в порядке специфичности.
        val allRules = dns["rules"]!!.jsonArray.map { it.jsonObject }
        val ech = allRules.single { it["action"] == JsonPrimitive("predefined") && it["query_type"] is JsonArray }
        assertEquals(listOf("HTTPS", "SVCB"), ech["query_type"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("NOERROR", ech["rcode"]!!.jsonPrimitive.content)
        assertEquals("direct-dns", dns["final"]!!.jsonPrimitive.content)
        val dnsRules = allRules - ech - allRules.single { it["query_type"] == JsonPrimitive("AAAA") }
        assertEquals(5, dnsRules.size)
        assertEquals("local-hosts", dnsRules[0]["server"]!!.jsonPrimitive.content)
        assertEquals(listOf("localhost"), dnsRules[0]["domain"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("via-vip", dnsRules[1]["server"]!!.jsonPrimitive.content)
        assertEquals(listOf("exact.example.org"), dnsRules[1]["domain"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("direct-dns", dnsRules[2]["server"]!!.jsonPrimitive.content)
        assertEquals(listOf("direct.example.org"), dnsRules[2]["domain_suffix"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("via-vip", dnsRules[3]["server"]!!.jsonPrimitive.content)
        assertEquals(listOf("example.org"), dnsRules[3]["domain_suffix"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals("via-vip", dnsRules[4]["server"]!!.jsonPrimitive.content)
        val protected = dnsRules[4]["domain"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertTrue(protected.containsAll(listOf("dns.google", "cloudflare-dns.com", "dns.quad9.net", "cloudflare-ech.com")))
        val vpnDefaultSettings = settings.copy(routes = settings.routes.copy(default = RoutePath.Vpn))
        val vpnCfg = ConfigPlanner.buildConfig(plan, vpnDefaultSettings, tun = true, ports = testPorts)
        val vpnDnsRules = vpnCfg["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        assertEquals(5, vpnDnsRules.size)
        assertEquals("AAAA", vpnDnsRules.single { it["action"] == JsonPrimitive("predefined") }["query_type"]!!.jsonPrimitive.content)
        assertEquals("via-vip", vpnCfg["dns"]!!.jsonObject["final"]!!.jsonPrimitive.content)

        // При secureDns = false direct-dns имеет type = local.
        val insecureSettings = settings.copy(secureDns = false)
        val insecureCfg = ConfigPlanner.buildConfig(plan, insecureSettings, tun = true, ports = testPorts)
        assertEquals("via-vip", insecureCfg["dns"]!!.jsonObject["final"]!!.jsonPrimitive.content)
        val insecureDirectDns = insecureCfg["dns"]!!.jsonObject["servers"]!!.jsonArray
            .first { it.jsonObject["tag"]!!.jsonPrimitive.content == "direct-dns" }.jsonObject
        assertEquals("local", insecureDirectDns["type"]!!.jsonPrimitive.content)
        assertEquals("direct-dns", insecureDirectDns["tag"]!!.jsonPrimitive.content)
    }

    @Test
    fun directDnsNeverExposesQueriesOfVpnAppsOrNetworks() {
        for (target in listOf(RouteTarget.App("com.example.secure"), RouteTarget.Network("203.0.113.8", 32))) {
            val settings = Settings(
                secureDns = true,
                routes = RoutingPolicy(
                    default = RoutePath.Direct,
                    rules = listOf(
                        RouteRule(target, RoutePath.Vpn),
                        RouteRule(RouteTarget.Domain("direct.example.ru"), RoutePath.Direct),
                    ),
                ),
            )
            val plan = ConnectionPlan.build(ProfileParser.parse(tlsKey), null, settings)
            val dns = ConfigPlanner.buildConfig(plan, settings, true, testPorts)["dns"]!!.jsonObject
            assertEquals("via-vip", dns["final"]!!.jsonPrimitive.content)
            val rules = dns["rules"]!!.jsonArray.map { it.jsonObject }
            assertEquals("AAAA", rules.single { it["action"] == JsonPrimitive("predefined") }["query_type"]!!.jsonPrimitive.content)
            val direct = rules.single { it["server"] == JsonPrimitive("direct-dns") }
            assertEquals(listOf("direct.example.ru"), direct["domain_suffix"]!!.jsonArray.map { it.jsonPrimitive.content })
        }
    }

    @Test
    fun uncachedDnsCheckIsSeparateFromExplicitSiteRuleAndAllRejectsAreImmediate() {
        val settings = Settings(
            secureDns = true,
            blockQuic = true,
            routes = RoutingPolicy(
                default = RoutePath.Direct,
                rules = listOf(
                    RouteRule(RouteTarget.Exact("www.gstatic.com"), RoutePath.Direct),
                    RouteRule(RouteTarget.Domain("private.example"), RoutePath.Vpn),
                ),
            ),
        )
        val plan = ConnectionPlan.build(ProfileParser.parse(realityGrpcKey), null, settings)
        val cfg = ConfigPlanner.buildConfig(plan, settings, true, testPorts)
        val rules = cfg["dns"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        val probe = rules.single { it["disable_cache"] == JsonPrimitive(true) }
        assertEquals("and", probe["mode"]!!.jsonPrimitive.content)
        assertEquals("via-vip", probe["server"]!!.jsonPrimitive.content)
        val sub = probe["rules"]!!.jsonArray.map { it.jsonObject }
        assertEquals("www.gstatic.com", sub[0]["domain"]!!.jsonPrimitive.content)
        assertEquals("A", sub[0]["query_type"]!!.jsonPrimitive.content)
        assertEquals("vpn-in", sub[1]["inbound"]!!.jsonPrimitive.content)
        assertEquals(true, sub[1]["invert"]!!.jsonPrimitive.booleanOrNull)
        val site = rules.single { it["server"] == JsonPrimitive("direct-dns") }
        assertEquals(listOf("www.gstatic.com"), site["domain"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertTrue(rules.indexOf(probe) < rules.indexOf(site))
        val routes = cfg["route"]!!.jsonObject["rules"]!!.jsonArray.map { it.jsonObject }
        val rejects = routes.filter { it["action"] == JsonPrimitive("reject") }
        assertTrue(rejects.size >= 7)
        assertTrue(rejects.all { it["no_drop"] == JsonPrimitive(true) })
        val ips = routes.filter { rule ->
            rule["ip_cidr"]?.jsonArray?.contains(JsonPrimitive("1.1.1.1/32")) == true
        }
        assertEquals(2, ips.size)
        assertTrue(ips.all { it["port"] == JsonPrimitive(443) })
        assertEquals("udp", ips[0]["network"]!!.jsonPrimitive.content)
        assertEquals("reject", ips[0]["action"]!!.jsonPrimitive.content)
        assertEquals("vip", ips[1]["outbound"]!!.jsonPrimitive.content)
        assertNull(ips[1]["network"])
        assertTrue(ips[1]["ip_cidr"]!!.jsonArray.containsAll(listOf(JsonPrimitive("8.8.8.8/32"), JsonPrimitive("9.9.9.9/32"))))
        assertTrue(routes.any { it["domain"]?.jsonArray?.contains(JsonPrimitive("cloudflare-ech.com")) == true &&
            it["outbound"] == JsonPrimitive("vip") })
    }

    @Test
    fun tunAaaaHasLocalNegativeTtlWithoutOverridingHostsOrChangingProxyDns() {
        val settings = Settings(
            routes = RoutingPolicy(default = RoutePath.Direct)
                .insert("vpn.example.org", RoutePath.Vpn).first
                .insert("direct.example.org", RoutePath.Direct).first,
        )
        val plan = ConnectionPlan.build(ProfileParser.parse(tlsVisionKey), null, settings)
        fun rules(tun: Boolean) = ConfigPlanner.buildConfig(plan, settings, tun, testPorts)
            .getValue("dns").jsonObject.getValue("rules").jsonArray.map { it.jsonObject }
        val tunRules = rules(true)
        val aaaa = tunRules.single { it["query_type"] == JsonPrimitive("AAAA") }
        assertEquals("vpn-in", aaaa.getValue("inbound").jsonPrimitive.content)
        assertEquals("predefined", aaaa.getValue("action").jsonPrimitive.content)
        assertEquals("NOERROR", aaaa.getValue("rcode").jsonPrimitive.content)
        assertNull(aaaa["answer"])
        assertNull(aaaa["server"])
        assertEquals(". 60 IN SOA localhost. hostmaster.invalid. 1 60 60 60 60", aaaa.getValue("ns").jsonArray.single().jsonPrimitive.content)
        assertEquals("local-hosts", tunRules.first().getValue("server").jsonPrimitive.content)
        assertTrue(tunRules.indexOf(aaaa) < tunRules.indexOfFirst { "domain_suffix" in it })
        assertTrue(rules(false).none { it["action"] == JsonPrimitive("predefined") })
    }

    @Test
    fun tlsVisionPairPreservesVerifiedIdentityWithLiteralAndDynamicServer() {
        val settings = Settings(strict = true, tlsRetry = true, secureDns = true)
        for (host in listOf("198.51.100.10", "vpn.example.org")) {
            val primary = ProfileParser.parse(tlsVisionKey.replace("198.51.100.10", host))
            val plan = ConnectionPlan.build(primary, null, settings)
            assertTrue(plan.hasPrimaryPair())
            assertEquals(1, plan.primarySibling(0))
            assertEquals(0, plan.primarySibling(1))
            assertFalse(plan.usesShortPrimaryProbe(0))
            assertFalse(plan.usesShortPrimaryProbe(1))
            assertFalse(plan.supportsInteractiveSplit())
            for ((index, link) in plan.links.withIndex()) {
                val ob = link.outbound
                assertEquals(host, ob.getValue("server").jsonPrimitive.content)
                assertEquals("xtls-rprx-vision", ob.getValue("flow").jsonPrimitive.content)
                val tls = ob.getValue("tls").jsonObject
                assertEquals("cdn.example.org", tls.getValue("server_name").jsonPrimitive.content)
                assertEquals("1.2", tls.getValue("min_version").jsonPrimitive.content)
                assertNull(tls["insecure"])
                assertEquals(if (index == 0) null else JsonPrimitive(true), tls["record_fragment"])
                if (host == "vpn.example.org") {
                    val resolver = ob.getValue("domain_resolver").jsonObject
                    assertEquals(if (index == 0) "bootstrap" else "direct-dns", resolver.getValue("server").jsonPrimitive.content)
                } else {
                    assertNull(ob["domain_resolver"])
                }
            }
            val cfg = ConfigPlanner.buildConfig(plan, settings, true, testPorts, initialLinkIndex = 1)
            val vip = cfg.getValue("outbounds").jsonArray.map { it.jsonObject }.single { it["tag"] == JsonPrimitive("vip") }
            assertEquals(JsonPrimitive("link-1"), vip["default"])
            assertEquals(listOf("link-0", "link-1"), vip.getValue("outbounds").jsonArray.map { it.jsonPrimitive.content })
            assertEquals(JsonPrimitive(false), vip["interrupt_exist_connections"])
            val backup = ConnectionPlan.build(primary, ProfileParser.parse(tlsKey), settings)
            assertTrue(backup.hasNestedPrimary())
            assertNull(backup.primarySibling(2))
            assertFalse(ConnectionPlan.build(primary, null, settings.copy(tlsRetry = false)).hasPrimaryPair())
            assertFalse(ConnectionPlan.build(primary, null, settings, bridge = ProfileParser.parse(wireGuardKey)).hasPrimaryPair())
        }
    }

    @Test
    fun tlsVisionNeverPairsWithDifferentIdentityOrLegacyTransport() {
        val settings = Settings(strict = true, tlsRetry = true)
        fun plan(key: String) = ConnectionPlan.build(ProfileParser.parse(key), null, settings)
        val original = plan(tlsVisionKey)
        assertFalse(plan(tlsKey).hasPrimaryPair())
        assertFalse(plan(tlsVisionKey.replace("&flow=xtls-rprx-vision", "")).hasPrimaryPair())
        val first = original.links.first()
        val retry = original.links.last()
        fun matches(link: PlanLink) = ConnectionPlan(listOf(first, link)).hasPrimaryPair()
        assertFalse(matches(retry.copy(reserve = true)))
        for ((key, replacement) in listOf(
            "server" to JsonPrimitive("198.51.100.11"),
            "server_port" to JsonPrimitive(8443),
            "uuid" to JsonPrimitive("other"),
            "detour" to JsonPrimitive("bridge-out"),
        )) {
            assertFalse(matches(retry.copy(outbound = JsonObject(retry.outbound + (key to replacement)))))
        }
        val tls = retry.outbound.getValue("tls").jsonObject
        for ((key, replacement) in listOf(
            "server_name" to JsonPrimitive("other.example.org"),
            "insecure" to JsonPrimitive(true),
            "enabled" to JsonPrimitive(false),
            "reality" to JsonObject(mapOf("enabled" to JsonPrimitive(true))),
        )) {
            val changed = JsonObject(tls + (key to replacement))
            assertFalse(matches(retry.copy(outbound = JsonObject(retry.outbound + ("tls" to changed)))))
        }
    }

    @Test
    fun visionPairUsesSameRealityKeysAndSwitchesWithoutClosingStreams() {
        val key = realityGrpcKey.replace("type=grpc&serviceName=vip", "type=tcp&flow=xtls-rprx-vision")
        val settings = Settings(strict = true, tlsRetry = true, secureDns = true)
        val primary = ProfileParser.parse(key)
        val plan = ConnectionPlan.build(primary, null, settings)
        assertTrue(plan.hasPrimaryPair())
        assertFalse(plan.supportsInteractiveSplit())
        assertTrue(plan.usesShortPrimaryProbe(0))
        assertTrue(plan.usesShortPrimaryProbe(1))
        assertEquals(1, plan.primarySibling(0))
        assertFalse(ConnectionPlan.build(primary, null, settings.copy(tlsRetry = false)).hasPrimaryPair())
        assertFalse(ConnectionPlan.build(primary, null, settings, bridge = ProfileParser.parse(wireGuardKey)).hasPrimaryPair())
        val fingerprints = plan.links.map {
            assertEquals("xtls-rprx-vision", it.outbound["flow"]!!.jsonPrimitive.content)
            assertNull(it.outbound["transport"])
            assertNull(it.outbound["packet_encoding"])
            val tls = it.outbound["tls"]!!.jsonObject
            assertEquals(plan.links.first().outbound["tls"]!!.jsonObject["reality"], tls["reality"])
            tls["utls"]!!.jsonObject["fingerprint"]!!.jsonPrimitive.content
        }
        assertEquals(listOf("chrome", "firefox"), fingerprints)
        val cfg = ConfigPlanner.buildConfig(plan, settings, true, testPorts)
        val vip = cfg["outbounds"]!!.jsonArray.map { it.jsonObject }.single { it["tag"] == JsonPrimitive("vip") }
        assertEquals(false, vip["interrupt_exist_connections"]!!.jsonPrimitive.booleanOrNull)
        val backup = ConnectionPlan.build(primary, ProfileParser.parse(tlsKey), settings)
        assertTrue(backup.hasNestedPrimary())
        assertNull(backup.primarySibling(2))
    }

    @Test
    fun nestedVipPrimarySelectorCreatedWhenBackupVpsPresent() {
        val primary = ProfileParser.parse(realityGrpcKey)
        val reserve = ProfileParser.parse(wireGuardKey)
        val settings = Settings(strict = true, tlsRetry = true, secureDns = true)
        val plan = ConnectionPlan.build(primary, reserve, settings)

        assertEquals(3, plan.links.size)
        assertTrue(plan.hasPrimaryPair())
        assertTrue(plan.hasNestedPrimary())
        assertTrue(plan.usesShortPrimaryProbe(0))
        assertFalse(plan.usesShortPrimaryProbe(2))
        assertTrue(plan.isPrimaryIndex(0))
        assertTrue(plan.isPrimaryIndex(1))
        assertFalse(plan.isPrimaryIndex(2))
        assertEquals(1, plan.primarySibling(0))
        assertEquals(0, plan.primarySibling(1))
        assertNull(plan.primarySibling(2))

        val cfg = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = testPorts, initialLinkIndex = 1)
        val outbounds = cfg["outbounds"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        val vipPrimary = outbounds["vip-primary"]!!.jsonObject
        assertEquals("selector", vipPrimary["type"]!!.jsonPrimitive.content)
        assertEquals(
            listOf("link-0", "link-1"),
            vipPrimary["outbounds"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        assertEquals("link-1", vipPrimary["default"]!!.jsonPrimitive.content)
        assertEquals(false, vipPrimary["interrupt_exist_connections"]!!.jsonPrimitive.booleanOrNull)

        val vip = outbounds["vip"]!!.jsonObject
        assertEquals(
            listOf("vip-primary", "link-2"),
            vip["outbounds"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        assertEquals("vip-primary", vip["default"]!!.jsonPrimitive.content)
        assertEquals(true, vip["interrupt_exist_connections"]!!.jsonPrimitive.booleanOrNull)

        // При старте сразу на резервном VPS vip выбирает link-2.
        val cfgReserve = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = testPorts, initialLinkIndex = 2)
        val outReserve = cfgReserve["outbounds"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        assertEquals("link-0", outReserve["vip-primary"]!!.jsonObject["default"]!!.jsonPrimitive.content)
        assertEquals("link-2", outReserve["vip"]!!.jsonObject["default"]!!.jsonPrimitive.content)
    }

    @Test
    fun localPlanDoesNotRestorePersistedSelectors() {
        val primary = ProfileParser.parse(tlsKey)
        val settings = Settings(strict = true, tlsRetry = false)
        val plan = ConnectionPlan.build(primary, null, settings)
        val cfg = ConfigPlanner.buildConfig(
            plan,
            settings,
            tun = false,
            ports = testPorts,
        )

        val exp = cfg["experimental"]!!.jsonObject
        assertNull(exp["cache_file"])
        assertNotNull(exp["clash_api"])
    }

    @Test
    fun bridgeCreatesBridgeOutSetsDetourKeepsDirectFallbackAndCapsTunMtu() {
        val primary = ProfileParser.parse(tlsKey)
        val bridgeKey =
            "trojan://bridgepw@203.0.113.5:443?security=tls&sni=bridge.example.org#Bridge"
        val bridge = ProfileParser.parse(bridgeKey)
        val settings = Settings(strict = true, tlsRetry = false, mtu = 1400)
        val plan = ConnectionPlan.build(primary, null, settings, bridge = bridge)

        assertNotNull(plan.bridgeOutbound)
        assertEquals("bridge-out", plan.bridgeOutbound!!["tag"]!!.jsonPrimitive.content)
        assertEquals(2, plan.links.size)
        assertEquals("bridge-out", plan.links[0].outbound["detour"]!!.jsonPrimitive.content)
        assertEquals(ConnectionPlan.NOTE_BRIDGE_ROUTE, plan.links[0].retryNote)
        assertNull(plan.links[1].outbound["detour"])
        assertNull(plan.links[1].retryNote)

        val cfg = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = testPorts)
        val outbounds = cfg["outbounds"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        assertNotNull(outbounds["bridge-out"])
        assertEquals("bridge-out", outbounds["link-0"]!!.jsonObject["detour"]!!.jsonPrimitive.content)
        assertNull(outbounds["link-0"]!!.jsonObject["connect_timeout"])
        assertNull(outbounds["link-0"]!!.jsonObject["udp_fragment"])
        assertNull(outbounds["link-0"]!!.jsonObject["tcp_keep_alive"])
        assertNull(outbounds["link-1"]!!.jsonObject["detour"])

        val tun = cfg["inbounds"]!!.jsonArray
            .first { it.jsonObject["tag"]!!.jsonPrimitive.content == "vpn-in" }.jsonObject
        assertEquals(1320, tun["mtu"]!!.jsonPrimitive.intOrNull)

        // При включённом interactive (gRPC) bridge-out не должен дублироваться.
        val grpcPlan = ConnectionPlan.build(ProfileParser.parse(realityGrpcKey), null, settings, bridge = ProfileParser.parse(wireGuardKey))
        val grpcCfg = ConfigPlanner.buildConfig(grpcPlan, settings, tun = true, ports = testPorts)
        val bridgeCount = (grpcCfg["outbounds"]!!.jsonArray + grpcCfg["endpoints"]!!.jsonArray)
            .count { it.jsonObject["tag"]?.jsonPrimitive?.contentOrNull == "bridge-out" }
        assertEquals(1, bridgeCount)
        val grpcOuts = grpcCfg["outbounds"]!!.jsonArray.map { it.jsonObject }
        val grpcLinks = grpcOuts.filter { it["transport"]?.jsonObject?.get("type") == JsonPrimitive("grpc") }
        assertEquals(4, grpcLinks.size)
        grpcLinks.forEach { link ->
            if ("detour" in link) {
                assertNull(link["tcp_keep_alive"])
                assertNull(link["tcp_keep_alive_interval"])
            } else {
                assertEquals("15s", link["tcp_keep_alive"]!!.jsonPrimitive.content)
                assertEquals("2s", link["tcp_keep_alive_interval"]!!.jsonPrimitive.content)
            }
        }
        val grpcBridge = ConnectionPlan.build(primary, null, settings, bridge = ProfileParser.parse(realityGrpcKey))
        assertEquals("15s", grpcBridge.bridgeOutbound!!["tcp_keep_alive"]!!.jsonPrimitive.content)
        assertNull(grpcBridge.links[1].outbound["tcp_keep_alive"])
    }

    @Test
    fun customDohIpOmitsTlsServerName() {
        val server = ConfigPlanner.dnsServer("94.140.14.14", "bootstrap", secure = true)
        assertEquals("https", server["type"]!!.jsonPrimitive.content)
        assertEquals("94.140.14.14", server["server"]!!.jsonPrimitive.content)
        val tls = server["tls"]!!.jsonObject
        assertEquals(true, tls["enabled"]!!.jsonPrimitive.booleanOrNull)
        assertNull(tls["server_name"])

        val primary = ProfileParser.parse(tlsKey)
        val settings = Settings(dns = "94.140.14.14", secureDns = true, strict = true, tlsRetry = false)
        val plan = ConnectionPlan.build(primary, null, settings)
        val cfg = ConfigPlanner.buildConfig(plan, settings, tun = true, ports = testPorts)
        val servers = cfg["dns"]!!.jsonObject["servers"]!!.jsonArray.associateBy {
            it.jsonObject["tag"]!!.jsonPrimitive.content
        }
        assertNull(servers["bootstrap"]!!.jsonObject["tls"]!!.jsonObject["server_name"])
        assertNull(servers["via-vip"]!!.jsonObject["tls"]!!.jsonObject["server_name"])
    }
}
