use super::*;

/// Один сеанс ядра держит виртуальный адаптер даже при смене сервера.
/// Резерв попадает сюда только после явного выбора конкретного ключа.
pub(super) struct Link {
    pub tag: String,
    pub reserve: bool,
    pub retry: Option<&'static str>,
    outbound: Value,
    bridge_outbound: Option<Value>,
}
pub(super) struct Plan(pub Vec<Link>);

impl Plan {
    pub fn new(primary: &Endpoint, reserve: Option<&Endpoint>, settings: &Settings) -> Self {
        Self::new_with_bridge(primary, reserve, None, settings)
    }

    pub(super) fn new_with_bridge(
        primary: &Endpoint,
        reserve: Option<&Endpoint>,
        bridge: Option<&Endpoint>,
        settings: &Settings,
    ) -> Self {
        let bridge_out = bridge.map(|b| {
            let mut bo = b.outbound.clone();
            bo["tag"] = json!("bridge-out");
            if b.server.parse::<std::net::IpAddr>().is_err() {
                bo["domain_resolver"] = json!({"server":"bootstrap","strategy":"prefer_ipv4"});
            }
            if settings.strict && bo["tls"]["enabled"] == true {
                bo["tls"]["min_version"] = json!("1.2");
            }
            bo
        });
        let mut links = vec![];
        for (is_reserve, e) in [(false, Some(primary)), (true, reserve)] {
            let Some(e) = e else { continue };
            let mut outbound = e.outbound.clone();
            let has_host = e.server.parse::<std::net::IpAddr>().is_err();
            // До установки первого соединения требуется только адрес VPN-сервера.
            // Разрешение назначения и DNS-клиентов не должны попасть в bootstrap.
            if has_host {
                outbound["domain_resolver"] =
                    json!({"server":"bootstrap","strategy":"prefer_ipv4"});
            }
            if settings.strict && outbound["tls"]["enabled"] == true {
                outbound["tls"]["min_version"] = json!("1.2");
            }
            if !is_reserve {
                if let Some(bo) = &bridge_out {
                    let mut bridged = outbound.clone();
                    let tag = format!("link-{}", links.len());
                    bridged["tag"] = json!(tag);
                    bridged["detour"] = json!("bridge-out");
                    if let Some(fields) = bridged.as_object_mut() {
                        // Физический сокет открывает сам мост.
                        fields.remove("tcp_keep_alive");
                        fields.remove("tcp_keep_alive_interval");
                    }
                    links.push(Link {
                        tag,
                        reserve: false,
                        retry: None,
                        outbound: bridged,
                        bridge_outbound: Some(bo.clone()),
                    });
                }
            }
            let can_tls_retry = settings.tls_retry
                && outbound["tls"]["enabled"] == true
                && !matches!(e.protocol, "Hysteria 2" | "TUIC")
                && outbound["tls"]["insecure"] != true;
            let can_dns_fallback = has_host
                && settings.tls_retry
                && settings.secure_dns
                && settings.dns != "77.88.8.8";
            let can_retry = can_tls_retry || can_dns_fallback;
            for attempt in 0..=usize::from(can_retry) {
                let tag = format!("link-{}", links.len());
                outbound["tag"] = json!(tag);
                let retry = if attempt == 0 {
                    if !is_reserve && bridge_out.is_some() {
                        Some("Подключено напрямую без моста.")
                    } else {
                        None
                    }
                } else {
                    if can_dns_fallback {
                        outbound["domain_resolver"] =
                            json!({"server":"direct-dns","strategy":"prefer_ipv4"});
                    }
                    if can_tls_retry {
                        if outbound["tls"]["reality"]["enabled"] == true {
                            // REALITY в 1.14.11 не использует обёртку record_fragment.
                            // Сохраняем ключи, SNI, short ID, поток и проверку сервера.
                            let fp = &mut outbound["tls"]["utls"]["fingerprint"];
                            *fp = if *fp == "firefox" {
                                json!("chrome")
                            } else {
                                json!("firefox")
                            };
                            Some("Подключено с резервным профилем uTLS для REALITY.")
                        } else {
                            outbound["tls"]["record_fragment"] = json!(true);
                            Some("Установлено соединение с разделением записей TLS.")
                        }
                    } else {
                        Some("Подключено через резервный bootstrap DNS.")
                    }
                };
                links.push(Link {
                    tag,
                    reserve: is_reserve,
                    retry,
                    outbound: outbound.clone(),
                    bridge_outbound: None,
                });
            }
        }
        Self(links)
    }

    // У обычного TLS повтор меняет разбиение записей, у REALITY — отпечаток.
    // Оставляем старые потоки только при смене варианта того же профиля.
    // Переход на резервный сервер выделен во внешний селектор.
    pub(super) fn primary_soft_pair(&self) -> bool {
        let [first, second, ..] = self.0.as_slice() else {
            return false;
        };
        let (a, b) = (&first.outbound, &second.outbound);
        (a["transport"]["type"] == "grpc"
            || (a["type"] == "vless"
                && a["transport"].is_null()
                && a["flow"] == "xtls-rprx-vision"))
            && [first, second].iter().all(|link| {
                !link.reserve
                    && link.bridge_outbound.is_none()
                    && link.outbound["detour"].is_null()
                    && link.outbound["tls"]["enabled"] == true
                    && link.outbound["tls"]["insecure"] != true
            })
            && [
                "type",
                "server",
                "server_port",
                "transport",
                "flow",
                "uuid",
                "password",
            ]
            .into_iter()
            .all(|key| a[key] == b[key])
            && a["tls"]["server_name"] == b["tls"]["server_name"]
            && a["tls"]["reality"] == b["tls"]["reality"]
    }

    // Не сокращаем прежние 10 с для TCP Vision с обычным TLS и не
    // переключаем его из-за медленных, но успешных ответов.
    pub(super) fn uses_fast_probes(&self, index: usize) -> bool {
        self.is_primary_soft_index(index)
            && (self.0[index].outbound["transport"]["type"] == "grpc"
                || self.0[index].outbound["tls"]["reality"]["enabled"] == true)
    }

    pub(super) fn has_nested_primary(&self) -> bool {
        self.primary_soft_pair() && self.0.len() > 2
    }

    pub(super) fn is_primary_soft_index(&self, index: usize) -> bool {
        self.primary_soft_pair() && index < 2
    }

    pub(super) fn primary_sibling(&self, index: usize) -> Option<usize> {
        self.is_primary_soft_index(index).then(|| 1 - index)
    }

    pub(super) fn supports_interactive(&self) -> bool {
        self.0.iter().any(Self::is_interactive)
    }

    pub(super) fn is_interactive(link: &Link) -> bool {
        !link.reserve
            && matches!(
                link.outbound["transport"]["type"].as_str(),
                Some("grpc" | "http")
            )
            && link.outbound["tls"]["enabled"] == true
            && link.outbound["tls"]["insecure"] != true
    }

    pub(super) fn separate_dns(&self, settings: &Settings) -> bool {
        settings.secure_dns && self.supports_interactive() && probe_host(settings).is_some()
    }
}

fn probe_host(settings: &Settings) -> Option<String> {
    let url = url::Url::parse(&settings.probe).ok()?;
    Some(url.domain()?.to_owned())
}

// /dns/query может вернуть только CNAME или усечённый ответ. Этих данных
// недостаточно, чтобы оставить DoH на отдельном канале для IPv4.
fn has_ipv4_answer(answer: &Value) -> bool {
    answer["Status"] == 0
        && answer["TC"] != true
        && answer["Answer"].as_array().is_some_and(|records| {
            records.iter().any(|r| {
                r["type"] == 1
                    && r["data"].as_str().is_some_and(|data| {
                        data.trim().parse::<std::net::Ipv4Addr>().is_ok_and(|ip| {
                            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
                        })
                    })
            })
        })
}

fn dns_server(ip: &str, tag: &str, secure: bool, use_utls: bool) -> Value {
    if !secure {
        return if tag == "bootstrap" {
            json!({"type":"udp","tag":tag,"server":ip})
        } else {
            json!({"type":"tcp","tag":tag,"server":ip})
        };
    }
    let name = match ip {
        "9.9.9.9" | "149.112.112.112" | "2620:fe::fe" | "2620:fe::9" => Some("dns.quad9.net"),
        "1.1.1.1" | "1.0.0.1" | "2606:4700:4700::1111" | "2606:4700:4700::1001" => {
            Some("cloudflare-dns.com")
        }
        "8.8.8.8" | "8.8.4.4" | "2001:4860:4860::8888" | "2001:4860:4860::8844" => {
            Some("dns.google")
        }
        "77.88.8.8" | "77.88.8.1" => Some("common.dot.dns.yandex.net"),
        _ => None,
    };
    let mut tls = json!({"enabled":true,"min_version":"1.2"});
    if let Some(sni) = name {
        tls["server_name"] = json!(sni);
    }
    if use_utls {
        tls["utls"] = json!({"enabled":true,"fingerprint":"chrome"});
    }
    json!({"type":"https","tag":tag,"server":ip,"path":"/dns-query","tls":tls})
}

impl Control {
    pub(super) fn config(
        &self,
        plan: &Plan,
        settings: &Settings,
        tun: bool,
        initial: usize,
    ) -> Value {
        let mut servers = vec![];
        let mut endpoints = vec![];
        let mut rules = vec![];
        let mut users = vec![];
        let mut tags = vec![];
        let bootstrap = dns_server(&settings.dns, "bootstrap", settings.secure_dns, true);
        let mut remote = dns_server(&settings.dns, "via-vip", settings.secure_dns, false);
        remote["detour"] = json!("vip");
        let local_hosts =
            json!({"type":"hosts","tag":"local-hosts","predefined":{"localhost":"127.0.0.1"}});
        // Для прямых доменов используем Яндекс DNS напрямую без type:"local",
        // чтобы исключить петлю OS-DNS обратно в Windows TUN.
        let direct_dns = if settings.secure_dns {
            dns_server("77.88.8.8", "direct-dns", true, true)
        } else {
            json!({"type":"udp","tag":"direct-dns","server":"77.88.8.8"})
        };
        let mut dns_servers = vec![bootstrap, remote, local_hosts, direct_dns];
        let mut has_bridge = false;
        let mut bridge_added = false;
        for link in &plan.0 {
            if let Some(bo) = &link.bridge_outbound {
                has_bridge = true;
                if !bridge_added {
                    let target = if bo["type"] == "wireguard" {
                        &mut endpoints
                    } else {
                        &mut servers
                    };
                    target.push(bo.clone());
                    bridge_added = true;
                }
            }
            let is_wg = link.outbound["type"] == "wireguard";
            let target = if is_wg { &mut endpoints } else { &mut servers };
            target.push(link.outbound.clone());
            tags.push(&link.tag);
            users.push(json!({"username":link.tag,"password":self.probe_token.as_str()}));
            if is_wg {
                // Проба WireGuard-резерва не должна зависеть от DNS через мёртвый vip.
                let dns_tag = format!("via-{}", link.tag);
                let mut wg_dns = dns_server(&settings.dns, &dns_tag, settings.secure_dns, false);
                wg_dns["detour"] = json!(link.tag);
                dns_servers.push(wg_dns);
                rules.push(json!({"inbound":"health","auth_user":link.tag,"action":"resolve","server":dns_tag}));
            }
            rules.push(json!({"inbound":"health","auth_user":link.tag,"action":"route","outbound":link.tag}));
        }
        // Выделенный пользователь для внутренних HTTPS-запросов самого клиента.
        users.push(json!({"username":"app","password":self.probe_token.as_str()}));
        // Подписки и обновления разрешаем внутри VPN, проверяем полученный IP
        // до соединения. Локальные сети и служебные адреса не являются источниками.
        rules.push(
            json!({"inbound":"health","auth_user":"app","action":"resolve",
            "server":"via-vip","strategy":"ipv4_only","disable_optimistic_cache":true}),
        );
        rules.push(json!({"inbound":"health","auth_user":"app","ip_cidr":[
            "0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16",
            "172.16.0.0/12","192.0.0.0/24","192.0.2.0/24","192.168.0.0/16",
            "198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/3",
            "::/128","::1/128","fc00::/7","fe80::/10","ff00::/8"
        ],"action":"reject","no_drop":true}));
        rules.push(json!({"inbound":"health","auth_user":"app","action":"route","outbound":"vip"}));
        // Тестовый HTTP-вход недоступен без одноразового пароля. Его трафик никогда
        // не совпадает с пользовательскими маршрутами, даже если default = direct.
        rules.push(json!({"inbound":"health","action":"reject","no_drop":true}));
        let interactive = (tun && plan.separate_dns(settings)).then_some("vip-interactive");
        rules.extend(
            settings
                .routes
                .compile(tun, interactive, settings.block_quic),
        );
        let default_index = initial.min(tags.len().saturating_sub(1));
        if plan.has_nested_primary() {
            let primary_tags = [&tags[0], &tags[1]];
            let primary_default = if default_index < 2 {
                tags[default_index]
            } else {
                tags[0]
            };
            let mut vip_outbounds = vec!["vip-primary"];
            vip_outbounds.extend(tags.iter().skip(2).map(|s| s.as_str()));
            let vip_default = if default_index < 2 {
                "vip-primary"
            } else {
                tags[default_index]
            };
            servers.push(
                json!({"type":"selector","tag":"vip-primary","outbounds":primary_tags,
                "default":primary_default,"interrupt_exist_connections":false}),
            );
            servers.push(
                json!({"type":"selector","tag":"vip","outbounds":vip_outbounds,
                "default":vip_default,"interrupt_exist_connections":true}),
            );
        } else {
            servers.push(json!({"type":"selector","tag":"vip","outbounds":tags,
                "default":tags[default_index],"interrupt_exist_connections":!plan.primary_soft_pair()}));
        }
        servers.push(json!({"type":"direct","tag":"direct","domain_resolver":"direct-dns"}));
        if let Some(group) = interactive {
            // Игровой UDP и DoH не ждут повторных передач веб-загрузок.
            // Тот же сервер, TLS и ключ. Ни один выход не ведёт в direct.
            let mut paths = vec!["vip".to_owned()];
            for link in plan.0.iter().filter(|l| Plan::is_interactive(l)) {
                let mut dns_link = link.outbound.clone();
                let tag = format!("interactive-{}", link.tag);
                dns_link["tag"] = json!(tag);
                if dns_link["type"] == "wireguard" {
                    endpoints.push(dns_link);
                } else {
                    servers.push(dns_link);
                }
                paths.push(tag);
            }
            servers.push(json!({"type":"selector","tag":group,"outbounds":paths,
                "default":"vip","interrupt_exist_connections":false}));
            dns_servers[1]["detour"] = json!(group);
        }
        let mut inbound = vec![
            json!({"type":"mixed","tag":"local","listen":"127.0.0.1","listen_port":self.port}),
            json!({"type":"http","tag":"health","listen":"127.0.0.1","listen_port":self.health,"users":users}),
        ];
        if tun {
            let tun_mtu = if has_bridge {
                settings.mtu.min(1320)
            } else {
                settings.mtu
            };
            inbound.push(
                json!({"type":"tun","tag":"vpn-in","interface_name":"VIP-VPN",
                "address":["172.30.250.1/30","fdfe:dcba:9876::1/126"],"mtu":tun_mtu,
                "auto_route":true,"strict_route":true,"dns_mode":"hijack","stack":"gvisor",
                "udp_timeout":"5m"}),
            );
        }
        let domains = settings.routes.rules.iter().any(|r| {
            matches!(
                r.target,
                crate::routing::Target::Domain(_) | crate::routing::Target::Exact(_)
            )
        });
        let mut dns_rules = vec![json!({"domain":["localhost"],"server":"local-hosts"})];
        let split = settings.routes.default == crate::routing::Path::Direct;
        if tun {
            // Отрицательный ответ с SOA можно кэшировать (RFC 2308).
            // Для IPv4-only TUN не оставляем Windows пустой ответ AAAA без TTL.
            let mut types = vec!["AAAA"];
            if split && settings.routes.has_vpn_domains() {
                // На общих CDN браузер может отправить лишь внешнее имя ECH.
                types.extend(["HTTPS", "SVCB"]);
            }
            dns_rules.push(
                json!({"query_type":types,"action":"predefined","rcode":"NOERROR",
                "ns":[". 60 IN SOA localhost. hostmaster.invalid. 1 60 60 60 60"]}),
            );
            if interactive.is_some() {
                if let Some(host) = probe_host(settings) {
                    // /dns/query не имеет inbound и игнорирует параметр disable_cache.
                    // Правило не перехватывает обращение к тому же сайту из TUN.
                    dns_rules.push(json!({"type":"logical","mode":"and",
                        "rules":[{"query_type":"A","domain":[host]},
                                 {"inbound":"vpn-in","invert":true}],
                        "server":"via-vip","disable_cache":true}));
                }
            }
        }
        dns_rules.extend(settings.routes.compile_dns());
        if split {
            if tun {
                dns_rules
                    .push(json!({"domain":crate::routing::SECURE_DNS_HOSTS,"server":"via-vip"}));
            }
            if !settings.routes.needs_private_dns() {
                let mut suffixes = vec![".ru", ".xn--p1ai", ".su"];
                if settings.secure_dns {
                    suffixes.extend([
                        ".by",
                        ".kz",
                        "vk.com",
                        "vkuseraudio.net",
                        "userapi.com",
                        "yandex.com",
                        "yandex.net",
                        "yastatic.net",
                        "steamcontent.com",
                        "steamstatic.com",
                        "steampowered.com",
                        "steamcommunity.com",
                        "epicgames.com",
                        "unrealengine.com",
                        "windowsupdate.com",
                        "update.microsoft.com",
                        "delivery.mp.microsoft.com",
                    ]);
                }
                dns_rules.push(json!({"domain_suffix":suffixes,"server":"direct-dns"}));
            }
        }
        // cache_file хранит также селекторы и при запуске может отменить
        // проверенный default. Оставляем кэш DNS в памяти этого сеанса.
        let experimental = json!({"clash_api":{
            "external_controller":format!("127.0.0.1:{}",self.api),
            "secret":self.secret.as_str(),
            "access_control_allow_origin":[],
            "access_control_allow_private_network":false
        }});
        json!({
            "log":{"disabled":true},
            "experimental":experimental,
            "inbounds":inbound,"outbounds":servers,"endpoints":endpoints,
            "route":{"auto_detect_interface":tun,"rules":rules,"final":settings.routes.default.tag(),
                "default_domain_resolver":"via-vip"},
            "dns":{"servers":dns_servers,
                "rules":dns_rules,
                "final":"via-vip","strategy":"ipv4_only","reverse_mapping":tun && domains,
                "cache_capacity":4096,"optimistic":{"enabled":true,"timeout":"1h"},"timeout":"6s"}
        })
    }

    #[cfg(test)]
    pub(super) fn select(&self, tag: &str) -> Result<()> {
        self.select_group("vip", tag)
    }

    pub(super) fn select_link(
        &self,
        plan: &Plan,
        index: usize,
        previous: Option<usize>,
    ) -> Result<()> {
        let tag = &plan.0[index].tag;
        if plan.has_nested_primary() {
            if index < 2 {
                self.select_group("vip-primary", tag)?;
                if previous.is_none_or(|p| p >= 2) {
                    self.select_group("vip", "vip-primary")?;
                }
            } else {
                self.select_group("vip", tag)?;
            }
        } else {
            self.select_group("vip", tag)?;
        }
        Ok(())
    }

    fn select_group(&self, group: &str, tag: &str) -> Result<()> {
        let response = self
            .agent
            .put(&format!("http://127.0.0.1:{}/proxies/{group}", self.api))
            .set("Authorization", &format!("Bearer {}", self.secret.as_str()))
            .set("Content-Type", "application/json")
            .send_string(&json!({"name":tag}).to_string())
            .ok()
            .context("Ядро не подтвердило смену маршрута.")?;
        ensure!(response.status() == 204, "Ядро отклонило смену сервера.");
        Ok(())
    }

    pub(super) fn set_dns_path(&self, link: Option<&Link>) -> Result<()> {
        match link.filter(|l| Plan::is_interactive(l)) {
            Some(link) => {
                self.select_group("vip-interactive", &format!("interactive-{}", link.tag))
            }
            None => self.select_group("vip-interactive", "vip"),
        }
    }

    pub(super) fn check_dns(&self, settings: &Settings, cancel: &AtomicBool) -> bool {
        if cancel.load(Ordering::Acquire) {
            return false;
        }
        let Some(host) = probe_host(settings) else {
            return false;
        };
        let reply = self
            .agent
            .get(&format!("http://127.0.0.1:{}/dns/query", self.api))
            .set("Authorization", &format!("Bearer {}", self.secret.as_str()))
            .query("name", &host)
            .query("type", "A")
            .timeout(D::from_secs(3))
            .call();
        if cancel.load(Ordering::Acquire) {
            return false;
        }
        let Ok(response) = reply else { return false };
        let Ok(answer) = serde_json::from_reader::<_, Value>(response.into_reader().take(65536))
        else {
            return false;
        };
        has_ipv4_answer(&answer)
    }

    pub(super) fn probe_link(
        &self,
        link: &Link,
        address: &str,
        cancel: &AtomicBool,
    ) -> Result<u64> {
        self.timed_probe(link, address, cancel, D::from_secs(10))
    }

    pub(super) fn timed_probe(
        &self,
        link: &Link,
        address: &str,
        cancel: &AtomicBool,
        timeout: D,
    ) -> Result<u64> {
        self.start_probe(link, address, timeout).wait(cancel)
    }

    pub(super) fn start_probe(&self, link: &Link, address: &str, timeout: D) -> PendingProbe {
        let proxy = Zeroizing::new(format!(
            "http://{}:{}@127.0.0.1:{}",
            link.tag,
            self.probe_token.as_str(),
            self.health
        ));
        PendingProbe::start(&proxy, address, timeout)
    }

    /// Проверяем другие пути только после отказа. Активный не переключается
    /// до успешного HTTPS-ответа от кандидата. Всегда синхронизируем селектор
    /// (в том числе при выборе preferred) до открытия доступа через TUN.
    pub(super) fn choose(
        &self,
        plan: &Plan,
        address: &str,
        preferred: usize,
        skip_current: bool,
        cancel: &AtomicBool,
    ) -> Result<(usize, u64)> {
        self.choose_excluding(plan, address, preferred, skip_current, &[], cancel)
    }

    pub(super) fn choose_excluding(
        &self,
        plan: &Plan,
        address: &str,
        preferred: usize,
        skip_current: bool,
        skip_indices: &[usize],
        cancel: &AtomicBool,
    ) -> Result<(usize, u64)> {
        for index in std::iter::once(preferred)
            .filter(|_| !skip_current)
            .chain((0..plan.0.len()).filter(|&i| i != preferred))
            .filter(|i| !skip_indices.contains(i))
        {
            ensure!(!cancel.load(Ordering::Acquire), "Проверка отменена.");
            let link = &plan.0[index];
            if let Ok(ms) = self.probe_link(link, address, cancel) {
                ensure!(!cancel.load(Ordering::Acquire), "Проверка отменена.");
                self.select_link(plan, index, None)?;
                return Ok((index, ms));
            }
        }
        bail!("Нет ответа HTTPS через VPN. Проверьте сервер, DNS и адрес проверки. Прямое подключение вместо VPN не использовалось.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_probe_needs_complete_ipv4_record() {
        let alias = json!({"type":5,"data":"destination.example."});
        let mut reply = json!({"Status":0, "TC":false, "Answer":[alias]});
        assert!(!has_ipv4_answer(&reply));
        reply["Answer"].as_array_mut().unwrap().push(Value::Null);
        for data in ["", "0.0.0.0", "224.0.0.9", "2001:db8::1", "invalid"] {
            reply["Answer"][1] = json!({"type":1, "data":data});
            assert!(!has_ipv4_answer(&reply));
        }
        reply["Answer"][1] = json!({"type":1, "data":"192.0.2.1"});
        assert!(has_ipv4_answer(&reply));
        reply["TC"] = json!(true);
        assert!(!has_ipv4_answer(&reply));
        reply["TC"] = json!(false);
        reply["Status"] = json!(2);
        assert!(!has_ipv4_answer(&reply));
    }

    #[test]
    fn custom_doh_omits_ip_literal_sni() {
        let custom = dns_server("94.140.14.14", "bootstrap", true, true);
        assert_eq!(custom["type"], "https");
        assert!(custom["tls"].get("server_name").is_none());
        let known = dns_server("9.9.9.9", "bootstrap", true, true);
        assert_eq!(known["tls"]["server_name"], "dns.quad9.net");
    }

    #[test]
    fn bridge_and_tuning_and_grpc_fp_consistency() {
        use base64::Engine;
        let ctl = Control::new(0).unwrap();
        let pbk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([5u8; 32]);
        let primary = Endpoint::parse(&format!(
            "vless://cb697c6a-c3ee-4763-b186-19b0d45be993@example.org:443?security=reality&sni=cdn.example.org&pbk={pbk}&sid=ab&type=grpc&serviceName=svc&fp=chrome"
        ))
        .unwrap();
        let bridge = Endpoint::parse("hy2://pass@198.51.100.2:443?sni=b.example.org").unwrap();
        let s = Settings {
            mtu: 1400,
            ..Settings::default()
        };
        let plan = Plan::new_with_bridge(&primary, None, Some(&bridge), &s);
        // link-0: via bridge; link-1: direct primary attempt 0; link-2: direct primary attempt 1
        assert_eq!(plan.0.len(), 3);
        assert_eq!(plan.0[0].outbound["detour"], "bridge-out");
        assert_eq!(plan.0[1].outbound["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(plan.0[2].outbound["tls"]["utls"]["fingerprint"], "firefox");
        assert_eq!(
            plan.0[2].retry,
            Some("Подключено с резервным профилем uTLS для REALITY.")
        );
        assert_eq!(
            plan.0[2].outbound["domain_resolver"]["server"],
            "direct-dns"
        );
        let cfg = ctl.config(&plan, &s, true, 0);
        for out in cfg["outbounds"].as_array().unwrap() {
            assert!(out.get("connect_timeout").is_none());
            assert!(out.get("udp_fragment").is_none());
            if out["transport"]["type"] == "grpc" && out["detour"].is_null() {
                assert_eq!(out["tcp_keep_alive"], "15s");
                assert_eq!(out["tcp_keep_alive_interval"], "2s");
            } else {
                assert!(out.get("tcp_keep_alive").is_none());
                assert!(out.get("tcp_keep_alive_interval").is_none());
            }
        }
        assert!(cfg["experimental"].get("cache_file").is_none());
        assert_eq!(cfg["dns"]["cache_capacity"], 4096);
        let tun = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["type"] == "tun")
            .unwrap();
        assert_eq!(tun["mtu"], 1320);
        assert_eq!(tun["udp_timeout"], "5m");
        assert_eq!(
            cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|o| o["tag"] == "bridge-out")
                .count(),
            1
        );

        let hy2 = Endpoint::parse("hy2://pass@hop.example.org:443").unwrap();
        let hy2_plan = Plan::new(&hy2, None, &s);
        assert_eq!(hy2_plan.0.len(), 2);
        assert_eq!(
            hy2_plan.0[1].outbound["domain_resolver"]["server"],
            "direct-dns"
        );
        assert_eq!(
            hy2_plan.0[1].retry,
            Some("Подключено через резервный bootstrap DNS.")
        );

        let tls = Endpoint::parse("trojan://secret@example.org:443?sni=example.org").unwrap();
        let tls_plan = Plan::new(&tls, None, &s);
        assert_eq!(tls_plan.0[1].outbound["tls"]["record_fragment"], true);
        assert!(tls_plan.0[1].outbound["tls"].get("fragment").is_none());
        assert!(tls_plan.0[1].outbound["tls"]
            .get("fragment_fallback_delay")
            .is_none());
    }
}
