use super::*;

/// Один сеанс ядра держит виртуальный адаптер даже при смене сервера.
/// Резерв попадает сюда только после явного выбора конкретного ключа.
pub(super) struct Link {
    pub tag: String,
    pub reserve: bool,
    pub retry: Option<&'static str>,
    outbound: Value,
}
pub(super) struct Plan(pub Vec<Link>);

impl Plan {
    pub fn new(primary: &Endpoint, reserve: Option<&Endpoint>, settings: &Settings) -> Self {
        let mut links = vec![];
        for (is_reserve, e) in [(false, Some(primary)), (true, reserve)] {
            let Some(e) = e else { continue };
            let mut outbound = e.outbound.clone();
            // До установки первого соединения требуется только адрес VPN-сервера.
            // Разрешение назначения и DNS-клиентов не должны попасть в bootstrap.
            if e.server.parse::<std::net::IpAddr>().is_err() {
                outbound["domain_resolver"] =
                    json!({"server":"bootstrap","strategy":"prefer_ipv4"});
            }
            let can_retry = settings.tls_retry
                && outbound["tls"]["enabled"] == true
                && !matches!(e.protocol, "Hysteria 2" | "TUIC")
                && outbound["tls"]["insecure"] != true;
            if settings.strict && outbound["tls"]["enabled"] == true {
                outbound["tls"]["min_version"] = json!("1.2");
            }
            for attempt in 0..=usize::from(can_retry) {
                let tag = format!("link-{}", links.len());
                outbound["tag"] = json!(tag);
                let retry = if attempt == 0 {
                    None
                } else if outbound["tls"]["reality"]["enabled"] == true {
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
                };
                links.push(Link {
                    tag,
                    reserve: is_reserve,
                    retry,
                    outbound: outbound.clone(),
                });
            }
        }
        Self(links)
    }

    // У gRPC все потоки одного выхода делят одно TCP-соединение.
    // Мягкая смена допустима только между двумя проверенными вариантами
    // одного профиля. Переход на резервный сервер выделен во внешний селектор.
    pub(super) fn primary_grpc_pair(&self) -> bool {
        self.0.len() >= 2
            && !self.0[0].reserve
            && !self.0[1].reserve
            && self.0[..2].iter().all(|link| {
                link.outbound["transport"]["type"] == "grpc"
                    && link.outbound["tls"]["enabled"] == true
                    && link.outbound["tls"]["insecure"] != true
            })
    }

    pub(super) fn has_nested_primary(&self) -> bool {
        self.primary_grpc_pair() && self.0.len() > 2
    }

    pub(super) fn is_primary_grpc_index(&self, index: usize) -> bool {
        self.primary_grpc_pair() && index < 2
    }

    pub(super) fn primary_sibling(&self, index: usize) -> Option<usize> {
        self.is_primary_grpc_index(index).then_some(1 - index)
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
        "9.9.9.9" | "149.112.112.112" | "2620:fe::fe" | "2620:fe::9" => "dns.quad9.net",
        "1.1.1.1" | "1.0.0.1" | "2606:4700:4700::1111" | "2606:4700:4700::1001" => {
            "cloudflare-dns.com"
        }
        "8.8.8.8" | "8.8.4.4" | "2001:4860:4860::8888" | "2001:4860:4860::8844" => "dns.google",
        "77.88.8.8" | "77.88.8.1" => "common.dot.dns.yandex.net",
        _ => ip,
    };
    let mut tls = json!({"enabled":true,"server_name":name,"min_version":"1.2"});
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
        cache_file: Option<&Path>,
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
        for link in &plan.0 {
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
        rules.push(json!({"inbound":"health","auth_user":"app","action":"route","outbound":"vip"}));
        // Тестовый HTTP-вход недоступен без одноразового пароля. Его трафик никогда
        // не совпадает с пользовательскими маршрутами, даже если default = direct.
        rules.push(json!({"inbound":"health","action":"reject"}));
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
                "default":tags[default_index],"interrupt_exist_connections":!plan.primary_grpc_pair()}));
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
            inbound.push(
                json!({"type":"tun","tag":"vpn-in","interface_name":"VIP-VPN",
                "address":["172.30.250.1/30","fdfe:dcba:9876::1/126"],"mtu":settings.mtu,
                "auto_route":true,"strict_route":true,"dns_mode":"hijack","stack":"gvisor"}),
            );
        }
        let domains = settings.routes.rules.iter().any(|r| {
            matches!(
                r.target,
                crate::routing::Target::Domain(_) | crate::routing::Target::Exact(_)
            )
        });
        let mut dns_rules = vec![json!({"domain":["localhost"],"server":"local-hosts"})];
        dns_rules.extend(settings.routes.compile_dns());
        if settings.routes.default == crate::routing::Path::Direct {
            dns_rules
                .push(json!({"domain_suffix":[".ru",".xn--p1ai",".su"],"server":"direct-dns"}));
        }
        let mut experimental = json!({"clash_api":{
            "external_controller":format!("127.0.0.1:{}",self.api),
            "secret":self.secret.as_str(),
            "access_control_allow_origin":[],
            "access_control_allow_private_network":false
        }});
        if let Some(path) = cache_file {
            experimental["cache_file"] = json!({
                "enabled": true,
                "path": path.to_string_lossy()
            });
        }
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
            .query("disable_cache", "true")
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
    /// (в том числе при выборе preferred), чтобы cache.db сохранял актуальный путь.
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
}
