package com.mistmanager.vipvpn.engine

import com.mistmanager.vipvpn.core.Endpoint
import com.mistmanager.vipvpn.core.IpLiteral
import com.mistmanager.vipvpn.core.RoutePath
import com.mistmanager.vipvpn.core.RouteTarget
import com.mistmanager.vipvpn.core.Settings
import com.mistmanager.vipvpn.core.parseUrl
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

data class PlanLink(
    val tag: String,
    val reserve: Boolean,
    val retryNote: String?,
    val outbound: JsonObject,
)

class ConnectionPlan(
    val links: List<PlanLink>,
    val bridgeOutbound: JsonObject? = null,
) {
    /**
     * Мягкая смена допустима только между двумя проверенными вариантами
     * основного профиля gRPC или VLESS TCP Vision с TLS либо REALITY. При наличии резерва пара выделяется
     * вложенным селектором vip-primary без прерывания соединений.
     */
    fun hasPrimaryPair(): Boolean {
        if (bridgeOutbound != null || links.size < 2) return false
        for (i in 0..1) {
            val link = links[i]
            val ob = link.outbound
            if (link.reserve || "detour" in ob || ob.nestedBoolean("tls", "enabled") != true ||
                ob.nestedBoolean("tls", "insecure") == true
            ) return false
        }
        val first = links[0].outbound
        val second = links[1].outbound
        val vision = first.stringField("type") == "vless" && first["transport"] == null &&
            first.stringField("flow") == "xtls-rprx-vision"
        if (!vision && first.nestedString("transport", "type") != "grpc") return false
        return PRIMARY_FIELDS.all { first[it] == second[it] } &&
            first.nestedString("tls", "server_name") == second.nestedString("tls", "server_name") &&
            first.getValue("tls").jsonObject["reality"] == second.getValue("tls").jsonObject["reality"]
    }

    // У обычного TLS Vision сохраняем прежние 10 с для обоих вариантов,
    // чтобы медленная мобильная сеть не вызывала лишних переключений.
    internal fun usesShortPrimaryProbe(index: Int): Boolean {
        if (!isPrimaryIndex(index)) return false
        val ob = links[index].outbound
        return ob.nestedString("transport", "type") == "grpc" || ob.nestedBoolean("tls", "reality", "enabled") == true
    }

    fun hasNestedPrimary(): Boolean = hasPrimaryPair() && links.size > 2

    fun isPrimaryIndex(index: Int): Boolean = hasPrimaryPair() && index in 0..1

    fun primarySibling(index: Int): Int? = if (isPrimaryIndex(index)) 1 - index else null

    fun supportsInteractiveSplit(): Boolean =
        links.any(::isInteractive)

    fun separateDns(settings: Settings): Boolean =
        settings.secureDns && supportsInteractiveSplit() && ConfigPlanner.probeHost(settings) != null

    companion object {
        private val PRIMARY_FIELDS = listOf("type", "server", "server_port", "transport", "flow", "uuid", "password")

        const val NOTE_REALITY_UTLS_RETRY = "Подключено с резервным профилем uTLS для REALITY."
        const val NOTE_TLS_RECORD_FRAGMENT = "Установлено соединение с разделением записей TLS."
        const val NOTE_DNS_FALLBACK_RETRY = "Подключено через резервный DNS (direct-dns)."
        const val NOTE_BRIDGE_ROUTE = "Подключено через мост."

        fun isInteractive(link: PlanLink): Boolean =
            !link.reserve &&
                link.outbound.nestedString("transport", "type") in setOf("grpc", "http") &&
                link.outbound.nestedBoolean("tls", "enabled") == true &&
                link.outbound.nestedBoolean("tls", "insecure") != true

        fun build(
            primary: Endpoint,
            reserve: Endpoint?,
            settings: Settings,
            bridge: Endpoint? = null,
        ): ConnectionPlan {
            val links = ArrayList<PlanLink>(5)
            val bridgeOutbound = bridge?.let { ep ->
                var out = ep.outbound.withField("tag", JsonPrimitive("bridge-out"))
                if (IpLiteral.parse(ep.server) == null) {
                    out = out.withField(
                        "domain_resolver",
                        buildJsonObject {
                            put("server", "bootstrap")
                            put("strategy", "prefer_ipv4")
                        },
                    )
                }
                if (settings.strict && out.nestedBoolean("tls", "enabled") == true) {
                    out = out.updateObject("tls") { tls ->
                        tls.withField("min_version", JsonPrimitive("1.2"))
                    }
                }
                out.withGrpcKeepAlive()
            }

            val entries = listOf(false to primary, true to reserve)

            for ((isReserve, endpoint) in entries) {
                if (endpoint == null) continue
                var baseOutbound = endpoint.outbound

                // До установки первого соединения требуется только адрес VPN-сервера.
                // Разрешение назначения и DNS-клиентов не должны попасть в bootstrap.
                val isHostname = IpLiteral.parse(endpoint.server) == null
                if (isHostname) {
                    baseOutbound = baseOutbound.withField(
                        "domain_resolver",
                        buildJsonObject {
                            put("server", "bootstrap")
                            put("strategy", "prefer_ipv4")
                        },
                    )
                }

                val tlsEnabled = baseOutbound.nestedBoolean("tls", "enabled") == true
                val tlsInsecure = baseOutbound.nestedBoolean("tls", "insecure") == true
                val canTlsRetry = tlsEnabled &&
                    endpoint.protocol !in setOf("Hysteria 2", "TUIC") &&
                    !tlsInsecure
                val canDnsFallback = isHostname && settings.secureDns && settings.dns != "77.88.8.8"
                val canRetry = settings.tlsRetry && (canTlsRetry || canDnsFallback)

                if (settings.strict && tlsEnabled) {
                    baseOutbound = baseOutbound.updateObject("tls") { tls ->
                        tls.withField("min_version", JsonPrimitive("1.2"))
                    }
                }

                // При заданном мосте основной профиль сначала идёт через bridge-out,
                // а прямой путь остаётся резервной ссылкой внутри vip.
                if (!isReserve && bridgeOutbound != null) {
                    val tag = "link-${links.size}"
                    val bridged = baseOutbound
                        .withField("tag", JsonPrimitive(tag))
                        .withField("detour", JsonPrimitive("bridge-out"))
                    links.add(
                        PlanLink(
                            tag = tag,
                            reserve = false,
                            retryNote = NOTE_BRIDGE_ROUTE,
                            outbound = bridged,
                        ),
                    )
                }

                val attempts = if (canRetry) 2 else 1
                for (attempt in 0 until attempts) {
                    val tag = "link-${links.size}"
                    var attemptOutbound = baseOutbound.withField("tag", JsonPrimitive(tag)).withGrpcKeepAlive()
                    val retryNote: String?

                    if (attempt == 0) {
                        retryNote = null
                    } else {
                        if (canDnsFallback) {
                            attemptOutbound = attemptOutbound.withField(
                                "domain_resolver",
                                buildJsonObject {
                                    put("server", "direct-dns")
                                    put("strategy", "prefer_ipv4")
                                },
                            )
                        }
                        if (canTlsRetry) {
                            if (attemptOutbound.nestedBoolean("tls", "reality", "enabled") == true) {
                                // REALITY в 1.14.11 не использует обёртку record_fragment.
                                // Сохраняем ключи, SNI, short ID, поток и проверку сервера.
                                val currentFp = attemptOutbound.nestedString("tls", "utls", "fingerprint")
                                val nextFp = if (currentFp == "firefox") "chrome" else "firefox"
                                attemptOutbound = attemptOutbound.updateObject("tls") { tls ->
                                    tls.updateObject("utls") { utls ->
                                        utls.withField("fingerprint", JsonPrimitive(nextFp))
                                    }
                                }
                                retryNote = NOTE_REALITY_UTLS_RETRY
                            } else {
                                attemptOutbound = attemptOutbound.updateObject("tls") { tls ->
                                    tls.withField("record_fragment", JsonPrimitive(true))
                                }
                                retryNote = NOTE_TLS_RECORD_FRAGMENT
                            }
                        } else {
                            retryNote = NOTE_DNS_FALLBACK_RETRY
                        }
                    }

                    links.add(
                        PlanLink(
                            tag = tag,
                            reserve = isReserve,
                            retryNote = retryNote,
                            outbound = attemptOutbound,
                        ),
                    )
                }
            }

            return ConnectionPlan(links, bridgeOutbound)
        }
    }
}

data class EnginePorts(
    val localPort: Int,
    val healthPort: Int,
    val apiPort: Int,
    val apiSecret: String,
    val probeToken: String,
    val appProxyPort: Int = 0,
)

object ConfigPlanner {
    fun probeHost(settings: Settings): String? {
        val url = parseUrl(settings.probe) ?: return null
        if (url.isIpv6 || IpLiteral.parse(url.host) != null) return null
        return url.host.takeIf { it.isNotEmpty() }
    }

    fun dnsServer(ip: String, tag: String, secure: Boolean, useUtls: Boolean = false): JsonObject {
        if (!secure) {
            return if (tag == "bootstrap") {
                buildJsonObject {
                    put("type", "udp")
                    put("tag", tag)
                    put("server", ip)
                }
            } else {
                buildJsonObject {
                    put("type", "tcp")
                    put("tag", tag)
                    put("server", ip)
                }
            }
        }

        val serverName = when (ip) {
            "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9" -> "dns.quad9.net"
            "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001" -> "cloudflare-dns.com"
            "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844" -> "dns.google"
            "77.88.8.8", "77.88.8.1" -> "common.dot.dns.yandex.net"
            else -> null
        }

        return buildJsonObject {
            put("type", "https")
            put("tag", tag)
            put("server", ip)
            put("path", "/dns-query")
            put("tls", buildJsonObject {
                put("enabled", true)
                // RFC 6066: не передаём IP-литерал в SNI для неизвестных DoH-серверов.
                if (serverName != null) {
                    put("server_name", serverName)
                }
                put("min_version", "1.2")
                if (useUtls) {
                    put("utls", buildJsonObject {
                        put("enabled", true)
                        put("fingerprint", "chrome")
                    })
                }
            })
        }
    }

    private data class DnsGroupKey(
        val priority: Int,
        val depth: Int,
        val field: String,
        val path: RoutePath,
    ) : Comparable<DnsGroupKey> {
        override fun compareTo(other: DnsGroupKey): Int {
            var c = priority.compareTo(other.priority)
            if (c != 0) return c
            c = depth.compareTo(other.depth)
            if (c != 0) return c
            c = field.compareTo(other.field)
            if (c != 0) return c
            return path.ordinal.compareTo(other.path.ordinal)
        }
    }

    private fun buildDnsRules(settings: Settings, tun: Boolean, checkHost: String?): JsonArray {
        val domainGroups = java.util.TreeMap<DnsGroupKey, MutableList<String>>()
        for (rule in settings.routes.rules) {
            when (val t = rule.target) {
                is RouteTarget.Exact -> {
                    val key = DnsGroupKey(0, 0, "domain", rule.path)
                    domainGroups.getOrPut(key) { ArrayList() }.add(t.value)
                }
                is RouteTarget.Domain -> {
                    val key = DnsGroupKey(1, 255 - t.value.count { it == '.' }, "domain_suffix", rule.path)
                    domainGroups.getOrPut(key) { ArrayList() }.add(t.value)
                }
                else -> Unit
            }
        }
        return buildJsonArray {
            add(buildJsonObject {
                put("domain", buildJsonArray { add(JsonPrimitive("localhost")) })
                put("server", "local-hosts")
            })
            if (tun) {
                // TUN использует DNS-стратегию ipv4_only. SOA позволяет клиентскому
                // резолверу кэшировать отсутствие AAAA на 60 с; запросы ядра не перехватываем.
                add(buildJsonObject {
                    put("inbound", "vpn-in")
                    put("query_type", "AAAA")
                    put("action", "predefined")
                    put("rcode", "NOERROR")
                    put("ns", buildJsonArray {
                        add(JsonPrimitive(". 60 IN SOA localhost. hostmaster.invalid. 1 60 60 60 60"))
                    })
                })
            }
            if (checkHost != null) {
                // /dns/query не разбирает disable_cache. У запроса Clash нет inbound.
                // Переход пользователя на тот же сайт из TUN сохраняет собственное правило.
                add(buildJsonObject {
                    put("type", "logical")
                    put("mode", "and")
                    put("rules", buildJsonArray {
                        add(buildJsonObject {
                            put("domain", checkHost)
                            put("query_type", "A")
                        })
                        add(buildJsonObject {
                            put("inbound", "vpn-in")
                            put("invert", true)
                        })
                    })
                    put("server", "via-vip")
                    put("disable_cache", true)
                })
            }
            if (tun && settings.routes.protectDomainRules()) {
                // Не выдаём параметры ECH браузеру в режиме разделения по сайтам.
                add(buildJsonObject {
                    put("query_type", buildJsonArray {
                        add(JsonPrimitive("HTTPS"))
                        add(JsonPrimitive("SVCB"))
                    })
                    put("action", "predefined")
                    put("rcode", "NOERROR")
                })
            }
            for ((key, values) in domainGroups) {
                add(buildJsonObject {
                    put(key.field, buildJsonArray { values.forEach { add(JsonPrimitive(it)) } })
                    put("server", if (key.path == RoutePath.Vpn) "via-vip" else "direct-dns")
                })
            }
            if (tun && settings.routes.default == RoutePath.Direct) {
                add(buildJsonObject {
                    put("domain", buildJsonArray {
                        settings.routes.protectedNames().forEach { add(JsonPrimitive(it)) }
                    })
                    put("server", "via-vip")
                })
            }
        }
    }

    fun buildConfig(
        plan: ConnectionPlan,
        settings: Settings,
        tun: Boolean,
        ports: EnginePorts,
        initialLinkIndex: Int = 0,
    ): JsonObject {
        require(plan.links.isNotEmpty()) { "План подключения пуст." }

        val servers = ArrayList<JsonObject>()
        val endpoints = ArrayList<JsonObject>()
        val rules = ArrayList<JsonObject>()
        val users = ArrayList<JsonObject>()
        val tags = ArrayList<String>()
        val wgDnsServers = ArrayList<JsonObject>()

        plan.bridgeOutbound?.let { bridgeOut ->
            if (bridgeOut.stringField("type") == "wireguard") {
                endpoints.add(bridgeOut)
            } else {
                servers.add(bridgeOut)
            }
        }

        for (link in plan.links) {
            val isWireGuard = link.outbound.stringField("type") == "wireguard"
            if (isWireGuard) {
                endpoints.add(link.outbound)
            } else {
                servers.add(link.outbound)
            }
            tags.add(link.tag)
            users.add(buildJsonObject {
                put("username", link.tag)
                put("password", ports.probeToken)
            })
            if (isWireGuard) {
                // Проба WireGuard-резерва не должна зависеть от DNS через мёртвый vip.
                val dnsTag = "via-${link.tag}"
                wgDnsServers.add(
                    dnsServer(settings.dns, dnsTag, settings.secureDns)
                        .withField("detour", JsonPrimitive(link.tag)),
                )
                rules.add(buildJsonObject {
                    put("inbound", "health")
                    put("auth_user", link.tag)
                    put("action", "resolve")
                    put("server", dnsTag)
                })
            }
            rules.add(buildJsonObject {
                put("inbound", "health")
                put("auth_user", link.tag)
                put("action", "route")
                put("outbound", link.tag)
            })
        }

        // Тестовый HTTP-вход недоступен без одноразового пароля. Его трафик никогда
        // не совпадает с пользовательскими маршрутами, даже если default = direct.
        rules.add(buildJsonObject {
            put("inbound", "health")
            put("action", "reject")
            put("no_drop", true)
        })

        // Внутренний прокси приложения (обновление/подписки) доступен только с токеном
        // и всегда идёт через VPN, независимо от пользовательских правил маршрутизации.
        if (ports.appProxyPort > 0) {
            rules.add(buildJsonObject {
                put("inbound", "app-vpn")
                put("auth_user", "app")
                put("action", "route")
                put("outbound", "vip")
            })
            rules.add(buildJsonObject {
                put("inbound", "app-vpn")
                put("action", "reject")
                put("no_drop", true)
            })
        }

        val interactive = if (tun && plan.separateDns(settings)) "vip-interactive" else null
        rules.addAll(
            settings.routes.compile(
                tun = tun,
                interactiveTag = interactive,
                blockQuic = settings.blockQuic,
            ),
        )

        val defaultIndex = initialLinkIndex.coerceIn(0, tags.lastIndex)
        if (plan.hasNestedPrimary()) {
            servers.add(buildJsonObject {
                put("type", "selector")
                put("tag", "vip-primary")
                put("outbounds", buildJsonArray {
                    add(JsonPrimitive(tags[0]))
                    add(JsonPrimitive(tags[1]))
                })
                put("default", if (defaultIndex < 2) tags[defaultIndex] else tags[0])
                put("interrupt_exist_connections", false)
            })
            servers.add(buildJsonObject {
                put("type", "selector")
                put("tag", "vip")
                put("outbounds", buildJsonArray {
                    add(JsonPrimitive("vip-primary"))
                    tags.drop(2).forEach { add(JsonPrimitive(it)) }
                })
                put("default", if (defaultIndex < 2) "vip-primary" else tags[defaultIndex])
                put("interrupt_exist_connections", true)
            })
        } else {
            val defaultTag = tags[defaultIndex]
            servers.add(buildJsonObject {
                put("type", "selector")
                put("tag", "vip")
                put("outbounds", buildJsonArray { tags.forEach { add(JsonPrimitive(it)) } })
                put("default", defaultTag)
                put("interrupt_exist_connections", !plan.hasPrimaryPair())
            })
        }
        servers.add(buildJsonObject {
            put("type", "direct")
            put("tag", "direct")
            put("domain_resolver", "direct-dns")
        })

        val bootstrap = dnsServer(settings.dns, "bootstrap", settings.secureDns, useUtls = true)
        val directDns = if (settings.secureDns) {
            dnsServer("77.88.8.8", "direct-dns", secure = true, useUtls = true)
        } else {
            buildJsonObject {
                put("type", "local")
                put("tag", "direct-dns")
            }
        }
        var remote = dnsServer(settings.dns, "via-vip", settings.secureDns)
            .withField("detour", JsonPrimitive("vip"))

        if (interactive != null) {
            // Игровой UDP и DoH не ждут повторных передач веб-загрузок.
            // Тот же сервер, TLS и ключ. Ни один выход не ведёт в direct.
            val paths = ArrayList<String>(plan.links.size + 1)
            paths.add("vip")

            for (link in plan.links) {
                if (!ConnectionPlan.isInteractive(link)) continue
                val tag = "interactive-${link.tag}"
                servers.add(link.outbound.withField("tag", JsonPrimitive(tag)))
                paths.add(tag)
            }
            servers.add(buildJsonObject {
                put("type", "selector")
                put("tag", interactive)
                put("outbounds", buildJsonArray { paths.forEach { add(JsonPrimitive(it)) } })
                put("default", "vip")
                put("interrupt_exist_connections", false)
            })
            remote = remote.withField("detour", JsonPrimitive(interactive))
        }

        val inbounds = ArrayList<JsonObject>(4)
        if (!tun) {
            inbounds.add(buildJsonObject {
                put("type", "mixed")
                put("tag", "local")
                put("listen", "127.0.0.1")
                put("listen_port", ports.localPort)
            })
        }
        inbounds.add(buildJsonObject {
            put("type", "http")
            put("tag", "health")
            put("listen", "127.0.0.1")
            put("listen_port", ports.healthPort)
            put("users", JsonArray(users))
        })
        if (ports.appProxyPort > 0) {
            inbounds.add(buildJsonObject {
                put("type", "http")
                put("tag", "app-vpn")
                put("listen", "127.0.0.1")
                put("listen_port", ports.appProxyPort)
                put("users", buildJsonArray {
                    add(buildJsonObject {
                        put("username", "app")
                        put("password", ports.probeToken)
                    })
                })
            })
        }
        if (tun) {
            val tunMtu = if (plan.bridgeOutbound != null) settings.mtu.coerceAtMost(1320) else settings.mtu
            inbounds.add(buildJsonObject {
                put("type", "tun")
                put("tag", "vpn-in")
                put("interface_name", "VIP-VPN")
                put("address", buildJsonArray {
                    add(JsonPrimitive("172.30.250.1/30"))
                    add(JsonPrimitive("fdfe:dcba:9876::1/126"))
                })
                put("mtu", tunMtu)
                put("udp_timeout", "5m")
                put("auto_route", true)
                put("strict_route", true)
                put("dns_mode", "hijack")
                put("stack", "gvisor")
            })
        }

        val hasDomainRules = settings.routes.rules.any { r ->
            r.target is RouteTarget.Domain || r.target is RouteTarget.Exact
        }
        // Резолвер Android может выполнять запрос от имени приложения. Заранее
        // определить владельца запроса и адрес назначения получается не всегда.
        val directDnsDefault = tun && settings.secureDns && settings.routes.default == RoutePath.Direct &&
            settings.routes.rules.none {
                it.path == RoutePath.Vpn && (it.target is RouteTarget.App || it.target is RouteTarget.Network)
            }
        val localHosts = buildJsonObject {
            put("type", "hosts")
            put("tag", "local-hosts")
            put("predefined", buildJsonObject {
                put("localhost", "127.0.0.1")
            })
        }

        return buildJsonObject {
            put("log", buildJsonObject {
                put("disabled", true)
            })
            put("experimental", buildJsonObject {
                // Дисковый cache_file восстанавливает старые селекторы до первой
                // проверки. DNS остаётся в памяти, стартовый маршрут задаёт план.
                put("clash_api", buildJsonObject {
                    put("external_controller", "127.0.0.1:${ports.apiPort}")
                    put("secret", ports.apiSecret)
                    put("access_control_allow_origin", buildJsonArray {})
                    put("access_control_allow_private_network", false)
                })
            })
            put("inbounds", JsonArray(inbounds))
            put("outbounds", JsonArray(servers))
            put("endpoints", JsonArray(endpoints))
            put("route", buildJsonObject {
                put("auto_detect_interface", tun)
                put("rules", JsonArray(rules))
                put("final", settings.routes.default.tag)
                put("default_domain_resolver", "via-vip")
            })
            put("dns", buildJsonObject {
                put("servers", buildJsonArray {
                    add(bootstrap)
                    add(directDns)
                    add(remote)
                    add(localHosts)
                    wgDnsServers.forEach { add(it) }
                })
                put("rules", buildDnsRules(settings, tun, if (interactive != null) probeHost(settings) else null))
                put("final", if (directDnsDefault) "direct-dns" else "via-vip")
                put("strategy", "ipv4_only")
                put("reverse_mapping", tun && hasDomainRules)
                put("cache_capacity", 4096)
                put("optimistic", buildJsonObject {
                    put("enabled", true)
                    put("timeout", "1h")
                })
                put("timeout", "6s")
            })
        }
    }
}

// Быстрый контроль состояния TCP не расходует лимит HTTP/2 PING.
// При detour физический сокет принадлежит самому мосту.
private fun JsonObject.withGrpcKeepAlive(): JsonObject {
    if ("detour" in this || nestedString("transport", "type") != "grpc") return this
    return withField("tcp_keep_alive", JsonPrimitive("15s"))
        .withField("tcp_keep_alive_interval", JsonPrimitive("2s"))
}

private fun JsonObject.withField(key: String, value: JsonElement): JsonObject {
    val copy = LinkedHashMap<String, JsonElement>(this)
    copy[key] = value
    return JsonObject(copy)
}

private fun JsonObject.updateObject(key: String, transform: (JsonObject) -> JsonObject): JsonObject {
    val existing = this[key] as? JsonObject ?: JsonObject(emptyMap())
    return withField(key, transform(existing))
}

private fun JsonObject.stringField(key: String): String? =
    (this[key] as? JsonPrimitive)?.contentOrNull

private fun JsonObject.nestedString(vararg path: String): String? {
    var cur: JsonElement = this
    for (p in path) {
        cur = (cur as? JsonObject)?.get(p) ?: return null
    }
    return (cur as? JsonPrimitive)?.contentOrNull
}

private fun JsonObject.nestedBoolean(vararg path: String): Boolean? {
    var cur: JsonElement = this
    for (p in path) {
        cur = (cur as? JsonObject)?.get(p) ?: return null
    }
    return (cur as? JsonPrimitive)?.booleanOrNull
}
