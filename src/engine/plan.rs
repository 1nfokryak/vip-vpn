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
    // одного профиля. Переход на другой сервер сохраняет прежнюю семантику.
    pub(super) fn same_server_grpc(&self) -> bool {
        self.0.len() == 2
            && self.0.iter().all(|link| {
                !link.reserve
                    && link.outbound["transport"]["type"] == "grpc"
                    && link.outbound["tls"]["enabled"] == true
                    && link.outbound["tls"]["insecure"] != true
            })
    }

    pub(super) fn separate_dns(&self, settings: &Settings) -> bool {
        settings.secure_dns && self.same_server_grpc() && probe_host(settings).is_some()
    }
}

fn probe_host(settings: &Settings) -> Option<String> {
    let url = url::Url::parse(&settings.probe).ok()?;
    Some(url.domain()?.to_owned())
}

fn dns_server(ip: &str, tag: &str, secure: bool) -> Value {
    if !secure {
        return if tag == "bootstrap" {
            json!({"type":"local","tag":tag})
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
        _ => ip,
    };
    json!({"type":"https","tag":tag,"server":ip,"path":"/dns-query",
        "tls":{"enabled":true,"server_name":name,"min_version":"1.2"}})
}

impl Control {
    pub(super) fn config(&self, plan: &Plan, settings: &Settings, tun: bool) -> Value {
        let mut servers = vec![];
        let mut endpoints = vec![];
        let mut rules = vec![];
        let mut users = vec![];
        let mut tags = vec![];
        for link in &plan.0 {
            let target = if link.outbound["type"] == "wireguard" {
                &mut endpoints
            } else {
                &mut servers
            };
            target.push(link.outbound.clone());
            tags.push(&link.tag);
            users.push(json!({"username":link.tag,"password":self.probe_token}));
            rules.push(json!({"inbound":"health","auth_user":link.tag,"action":"route","outbound":link.tag}));
        }
        // Тестовый HTTP-вход недоступен без одноразового пароля. Его трафик никогда
        // не совпадает с пользовательскими маршрутами, даже если default = direct.
        rules.push(json!({"inbound":"health","action":"reject"}));
        let interactive = (tun && plan.separate_dns(settings)).then_some("vip-interactive");
        rules.extend(settings.routes.compile(tun, interactive));
        servers.push(json!({"type":"selector","tag":"vip","outbounds":tags,
            "default":tags[0],"interrupt_exist_connections":!plan.same_server_grpc()}));
        servers.push(json!({"type":"direct","tag":"direct","domain_resolver":"via-vip"}));
        let bootstrap = dns_server(&settings.dns, "bootstrap", settings.secure_dns);
        let mut remote = dns_server(&settings.dns, "via-vip", settings.secure_dns);
        remote["detour"] = json!("vip");
        if let Some(group) = interactive {
            // Игровой UDP и DoH не ждут повторных передач веб-загрузок.
            // Тот же сервер, TLS и ключ. Ни один выход не ведёт в direct.
            let mut paths = vec!["vip".to_owned()];
            for link in &plan.0 {
                let mut dns_link = link.outbound.clone();
                let tag = format!("interactive-{}", link.tag);
                dns_link["tag"] = json!(tag);
                servers.push(dns_link);
                paths.push(tag);
            }
            servers.push(json!({"type":"selector","tag":group,"outbounds":paths,
                "default":"vip","interrupt_exist_connections":false}));
            remote["detour"] = json!(group);
        }
        let mut inbound = vec![
            json!({"type":"mixed","tag":"local","listen":"127.0.0.1","listen_port":self.port}),
            json!({"type":"http","tag":"health","listen":"127.0.0.1","listen_port":self.health,"users":users}),
        ];
        if tun {
            inbound.push(
                json!({"type":"tun","tag":"vpn-in","interface_name":"VIP-VPN",
                "address":["172.30.250.1/30"],"mtu":settings.mtu,
                "auto_route":true,"strict_route":true,"dns_mode":"hijack","stack":"gvisor"}),
            );
        }
        let domains = settings.routes.rules.iter().any(|r| {
            matches!(
                r.target,
                crate::routing::Target::Domain(_) | crate::routing::Target::Exact(_)
            )
        });
        let local_hosts =
            json!({"type":"hosts","tag":"local-hosts","predefined":{"localhost":"127.0.0.1"}});
        json!({
            "log":{"disabled":true},
            "experimental":{"clash_api":{"external_controller":format!("127.0.0.1:{}",self.api),
                "secret":self.secret}},
            "inbounds":inbound,"outbounds":servers,"endpoints":endpoints,
            "route":{"auto_detect_interface":tun,"rules":rules,"final":settings.routes.default.tag(),
                "default_domain_resolver":"via-vip"},
            "dns":{"servers":[bootstrap,remote,local_hosts],
                "rules":[{"domain":["localhost"],"server":"local-hosts"}],
                "final":"via-vip","strategy":"ipv4_only","reverse_mapping":tun && domains,
                "cache_capacity":4096,"timeout":"6s"}
        })
    }

    pub(super) fn select(&self, tag: &str) -> Result<()> {
        self.select_group("vip", tag)
    }

    fn select_group(&self, group: &str, tag: &str) -> Result<()> {
        let response = self
            .agent
            .put(&format!("http://127.0.0.1:{}/proxies/{group}", self.api))
            .set("Authorization", &format!("Bearer {}", self.secret))
            .set("Content-Type", "application/json")
            .send_string(&json!({"name":tag}).to_string())
            .ok()
            .context("Ядро не подтвердило смену маршрута.")?;
        ensure!(response.status() == 204, "Ядро отклонило смену сервера.");
        Ok(())
    }

    pub(super) fn set_dns_path(&self, link: Option<&Link>) -> Result<()> {
        match link {
            Some(link) => {
                self.select_group("vip-interactive", &format!("interactive-{}", link.tag))
            }
            None => self.select_group("vip-interactive", "vip"),
        }
    }

    pub(super) fn check_dns(&self, settings: &Settings) -> bool {
        let Some(host) = probe_host(settings) else {
            return false;
        };
        let reply = self
            .agent
            .get(&format!("http://127.0.0.1:{}/dns/query", self.api))
            .set("Authorization", &format!("Bearer {}", self.secret))
            .query("name", &host)
            .query("type", "A")
            .timeout(D::from_secs(4))
            .call();
        let Ok(response) = reply else { return false };
        let Ok(answer) = serde_json::from_reader::<_, Value>(response.into_reader().take(65536))
        else {
            return false;
        };
        answer["Status"] == 0 && answer["Answer"].as_array().is_some_and(|r| !r.is_empty())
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
        let proxy = format!(
            "http://{}:{}@127.0.0.1:{}",
            link.tag, self.probe_token, self.health
        );
        probe(&proxy, address, cancel, timeout)
    }

    /// Проверяем другие пути только после отказа. Активный не переключается
    /// до успешного HTTPS-ответа от кандидата.
    pub(super) fn choose(
        &self,
        plan: &Plan,
        address: &str,
        preferred: usize,
        skip_current: bool,
        cancel: &AtomicBool,
    ) -> Result<(usize, u64)> {
        for index in std::iter::once(preferred)
            .filter(|_| !skip_current)
            .chain((0..plan.0.len()).filter(|&i| i != preferred))
        {
            ensure!(!cancel.load(Ordering::Acquire), "Проверка отменена.");
            let link = &plan.0[index];
            if let Ok(ms) = self.probe_link(link, address, cancel) {
                ensure!(!cancel.load(Ordering::Acquire), "Проверка отменена.");
                if index != if skip_current { preferred } else { 0 } {
                    self.select(&link.tag)?;
                }
                return Ok((index, ms));
            }
        }
        bail!("Нет ответа HTTPS через VPN. Проверьте сервер, DNS и адрес проверки. Прямое подключение вместо VPN не использовалось.")
    }
}
