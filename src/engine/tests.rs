use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::net::TcpStream;
const ID: &str = "cb697c6a-c3ee-4763-b186-19b0d45be993";

fn local_endpoint(port: u16) -> Endpoint {
    Endpoint::parse(&format!("ss://aes-128-gcm:loopback-only@127.0.0.1:{port}")).unwrap()
}

#[test]
fn recovery_retries_failed_restarts_and_resets_after_stability() {
    let mut calls = 0;
    let mut delays = Vec::new();
    let result = with_recovery(
        true,
        || {
            calls += 1;
            match calls {
                1 => Ok(Some(D::from_secs(3))),
                2 | 3 | 5 | 6 => bail!("Временная ошибка проверки."),
                4 => Ok(Some(D::from_secs(300))),
                7 => Ok(None),
                _ => panic!("Лишний запуск"),
            }
        },
        |delay| {
            delays.push(delay);
            true
        },
    );
    assert!(result.is_ok());
    assert_eq!(calls, 7);
    assert_eq!(
        delays,
        [
            D::from_secs(2),
            D::from_secs(5),
            D::from_secs(10),
            D::from_secs(2),
            D::from_secs(5),
            D::from_secs(10),
        ]
    );
}

#[test]
fn recovery_respects_limit_disable_cancel_and_initial_error() {
    for (enabled, expected_calls) in [(true, 4), (false, 1)] {
        let mut calls = 0;
        let result = with_recovery(
            enabled,
            || {
                calls += 1;
                Ok(Some(D::from_secs(4)))
            },
            |_| true,
        );
        assert!(result.is_err());
        assert_eq!(calls, expected_calls);
    }
    assert!(with_recovery(true, || Ok(Some(D::ZERO)), |_| false).is_ok());
    assert!(with_recovery(
        true,
        || bail!("Некорректная конфигурация."),
        |_| panic!("Повтор первого запуска не нужен")
    )
    .is_err());
}

#[test]
fn tls_record_retry_on_loopback() {
    let exe = verify().unwrap();
    for reality in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let target = if reality {
            format!("vless://{ID}@127.0.0.1:{port}?security=reality&sni=www.example.org&fp=chrome&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=0123&flow=xtls-rprx-vision")
        } else {
            format!("trojan://synthetic@127.0.0.1:{port}?sni=www.example.org")
        };
        let s = Settings::default();
        let ctl = Control::new(0).unwrap();
        let plan = Plan::new(&Endpoint::parse(&target).unwrap(), None, &s);
        let cancel = AtomicBool::new(false);
        let _core = ctl
            .start(&exe.path, &plan, &s, false, true, 0, false, &cancel)
            .unwrap();
        for link in &plan.0 {
            let count = thread::scope(|scope| {
                let result = scope.spawn(|| ctl.probe_link(link, &s.probe, &cancel));
                let limit = Instant::now() + D::from_secs(3);
                let mut stream = loop {
                    if let Ok((c, _)) = listener.accept() {
                        break c;
                    }
                    assert!(Instant::now() < limit);
                    thread::sleep(D::from_millis(5));
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(D::from_secs(2))).unwrap();
                let mut records = 0;
                let mut data = vec![];
                loop {
                    let mut header = [0; 5];
                    stream.read_exact(&mut header).unwrap();
                    assert_eq!(header[0], 22);
                    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
                    let start = data.len();
                    data.resize(start + len, 0);
                    stream.read_exact(&mut data[start..]).unwrap();
                    records += 1;
                    if data.len() >= 4
                        && data.len()
                            >= 4 + u32::from_be_bytes([0, data[1], data[2], data[3]]) as usize
                    {
                        break;
                    }
                    assert!(records < 32);
                }
                drop(stream);
                assert!(result.join().unwrap().is_err());
                records
            });
            assert_eq!(
                count > 1,
                !reality && link.retry.is_some(),
                "REALITY={reality}, records={count}"
            );
        }
    }
}

#[test]
fn legacy_settings_and_strict_transport() {
    let settings: Settings =
        serde_json::from_value(json!({"port":35890,"mode":"Local","dns":"1.1.1.1"})).unwrap();
    assert!(settings.strict && settings.secure_dns && settings.tls_retry);
    assert!(!settings.network_lock && settings.reserve.is_none());
    assert_eq!(settings.port, 35890);
    assert_eq!(settings.routes.default, crate::routing::Path::Vpn);
    for (i, key) in sample_keys().iter().enumerate() {
        let e = Endpoint::parse(key).unwrap();
        assert_eq!(
            e.check_security(true).is_err(),
            matches!(i, 2 | 3 | 8 | 9),
            "{i}"
        );
        assert!(e.check_security(false).is_ok());
    }
    let mut state = crate::store::State::default();
    let p = Profile::new("hy2://local@localhost:12345", "A").unwrap();
    state.settings.reserve = Some(p.identity());
    state.profiles.push(p);
    state.profiles[0].name = "B".to_owned();
    assert_eq!(state.reserve_index(), Some(0));
    state.profiles[0].key = "hy2://new@localhost:12345".to_owned();
    assert_eq!(state.reserve_index(), None);
}

#[test]
fn grpc_retry_preserves_open_streams_only_for_the_same_profile() {
    let control = Control::new(0).unwrap();
    let key = sample_keys()[0].replace("flow=xtls-rprx-vision", "type=grpc&serviceName=test");
    let endpoint = Endpoint::parse(&key).unwrap();
    let settings = Settings::default();
    let core = verify().unwrap();
    for (backup, interrupt) in [(None, false), (Some(local_endpoint(9011)), true)] {
        let plan = Plan::new(&endpoint, backup.as_ref(), &settings);
        let cfg = control.config(&plan, &settings, true, 0);
        let outputs = cfg["outbounds"].as_array().unwrap();
        let find = |tag: &str| outputs.iter().find(|ob| ob["tag"] == tag).unwrap();
        let selector = find("vip");
        assert_eq!(selector["interrupt_exist_connections"], interrupt);
        if backup.is_some() {
            assert!(plan.has_nested_primary());
            let primary = find("vip-primary");
            assert_eq!(primary["interrupt_exist_connections"], false);
            assert_eq!(primary["outbounds"], json!(["link-0", "link-1"]));
            assert_eq!(selector["outbounds"], json!(["vip-primary", "link-2"]));
            assert!(!primary["outbounds"].to_string().contains("direct"));
        } else {
            assert!(!plan.has_nested_primary());
            assert_eq!(
                selector["outbounds"].as_array().unwrap().len(),
                plan.0.len()
            );
        }
        assert!(!selector["outbounds"].to_string().contains("direct"));
        let dns_path = &cfg["dns"]["servers"][1];
        assert_eq!(dns_path["type"], "https");
        // vip-interactive отделён от наличия резерва: для gRPC-основного канала
        // он включён в обоих случаях, а интерактивные копии создаются только для
        // самих gRPC/HTTP-путей основного сервера.
        assert_eq!(dns_path["detour"], "vip-interactive");
        assert_eq!(
            find("vip-interactive")["outbounds"],
            json!(["vip", "interactive-link-0", "interactive-link-1"])
        );
        for link in plan.0.iter().filter(|l| Plan::is_interactive(l)) {
            let mut expected = find(&link.tag).clone();
            let dns = format!("interactive-{}", link.tag);
            expected["tag"] = json!(dns);
            assert!(find(&dns) == &expected);
        }
        let mut check = Process::spawn(&core.path, "check", &cfg).unwrap();
        assert!(check.wait().unwrap());
    }
}

#[test]
fn encrypted_dns_and_dedicated_health_path() {
    use crate::routing::Path;
    let mut s = Settings::default();
    s.routes.default = Path::Direct;
    s.routes
        .insert(
            "www.gstatic.com\nbrowser.exe\n10.0.0.0/8\nC:\\Games\\App.exe",
            Path::Vpn,
        )
        .unwrap();
    let control = Control::new(0).unwrap();
    let keys = sample_keys();
    let main = Endpoint::parse(&keys[0]).unwrap();
    let other = Endpoint::parse(&keys[11]).unwrap();
    let plan = Plan::new(&main, Some(&other), &s);
    let cfg = control.config(&plan, &s, true, 0);
    assert_eq!(cfg["dns"]["final"], "via-vip");
    assert!(cfg["dns"].get("independent_cache").is_none());
    assert_eq!(cfg["dns"]["servers"][0]["type"], "https");
    assert_eq!(
        cfg["dns"]["servers"][0]["tls"]["server_name"],
        "dns.quad9.net"
    );
    assert_eq!(
        cfg["dns"]["servers"][0]["tls"]["utls"],
        json!({"enabled":true,"fingerprint":"chrome"})
    );
    assert_eq!(cfg["dns"]["servers"][1]["detour"], "vip");
    let direct_dns = cfg["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["tag"] == "direct-dns")
        .unwrap();
    assert_eq!(direct_dns["type"], "https");
    assert_eq!(direct_dns["server"], "77.88.8.8");
    assert_eq!(
        direct_dns["tls"]["server_name"],
        "common.dot.dns.yandex.net"
    );
    assert_eq!(
        direct_dns["tls"]["utls"],
        json!({"enabled":true,"fingerprint":"chrome"})
    );
    let direct_out = cfg["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "direct")
        .unwrap();
    assert_eq!(direct_out["domain_resolver"], "direct-dns");
    assert_eq!(
        cfg["outbounds"][0]["domain_resolver"]["server"],
        "bootstrap"
    );
    assert_eq!(cfg["outbounds"][0]["tls"]["utls"]["fingerprint"], "chrome");
    assert_eq!(cfg["outbounds"][1]["tls"]["utls"]["fingerprint"], "firefox");
    assert_eq!(
        cfg["outbounds"][0]["tls"]["reality"],
        cfg["outbounds"][1]["tls"]["reality"]
    );
    assert_eq!(cfg["route"]["rules"][0]["inbound"], "health");
    assert_eq!(cfg["route"]["final"], "direct");
    // В Windows TUN захватывает IPv4 и IPv6; ::/0 отклоняется после
    // ip_is_private, а hijack добавляет фильтры для DNS в обоих семействах.
    assert_eq!(cfg["inbounds"][2]["auto_route"], true);
    assert_eq!(cfg["inbounds"][2]["strict_route"], true);
    assert_eq!(cfg["inbounds"][2]["dns_mode"], "hijack");
    assert_eq!(cfg["inbounds"][2]["stack"], "gvisor");
    assert_eq!(
        cfg["inbounds"][2]["address"],
        json!(["172.30.250.1/30", "fdfe:dcba:9876::1/126"])
    );
    let tun_rules = cfg["route"]["rules"].as_array().unwrap();
    let priv_idx = tun_rules
        .iter()
        .position(|r| r["ip_is_private"] == true)
        .unwrap();
    assert_eq!(tun_rules[priv_idx + 1]["ip_cidr"], json!(["::/0"]));
    assert_eq!(tun_rules[priv_idx + 1]["action"], "reject");
    assert_eq!(cfg["dns"]["strategy"], "ipv4_only");
    assert_eq!(cfg["dns"]["servers"][2]["type"], "hosts");
    assert_eq!(cfg["dns"]["rules"][0]["domain"], json!(["localhost"]));
    let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
    assert!(dns_rules
        .iter()
        .any(|r| r["domain_suffix"] == json!(["www.gstatic.com"]) && r["server"] == "via-vip"));
    assert!(dns_rules.iter().any(
        |r| r["domain"] == json!(crate::routing::SECURE_DNS_HOSTS) && r["server"] == "via-vip"
    ));
    assert!(!dns_rules.iter().any(|r| r["server"] == "direct-dns"));
    assert!(dns_rules.iter().any(|r| r["action"] == "predefined"
        && r["query_type"] == json!(["AAAA", "HTTPS", "SVCB"])
        && r["ns"][0].as_str().unwrap().contains(" IN SOA ")));
    assert!(tun_rules
        .iter()
        .filter(|r| r["action"] == "reject")
        .all(|r| r["no_drop"] == true));
    // Основной VLESS+REALITY+hostname (2 линии) + резервный TUIC+hostname (2 линии: обычный + direct-dns bootstrap).
    assert_eq!(plan.0.len(), 4);
    assert_eq!(
        plan.0[3].retry,
        Some("Подключено через резервный bootstrap DNS.")
    );
    let core = verify().unwrap();
    let mut check = Process::spawn(&core.path, "check", &cfg).unwrap();
    assert!(check.wait().unwrap());
    s.secure_dns = false;
    s.tls_retry = false;
    let cfg = control.config(&Plan::new(&main, None, &s), &s, true, 0);
    assert_eq!(cfg["dns"]["servers"][0]["type"], "udp");
    assert_eq!(cfg["dns"]["servers"][0]["server"], s.dns);
    assert_eq!(cfg["dns"]["servers"][1]["type"], "tcp");
    let plain_direct = cfg["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["tag"] == "direct-dns")
        .unwrap();
    assert_eq!(plain_direct["type"], "udp");
    assert_eq!(plain_direct["server"], "77.88.8.8");
    assert!(!cfg.to_string().contains("record_fragment"));
}

fn relay_process(exe: &std::path::Path, rules: Value) -> (Process, Endpoint) {
    let p = port_available(0).unwrap();
    let cfg = json!({"log":{"disabled":true},
        "inbounds":[{"type":"shadowsocks","listen":"127.0.0.1","listen_port":p,
            "method":"aes-128-gcm","password":"loopback-only"}],
        "route":{"rules":rules},"outbounds":[{"type":"direct","tag":"deliver"}]});
    let mut relay = Process::spawn(exe, "run", &cfg).unwrap();
    for _ in 0..80 {
        if TcpStream::connect(("127.0.0.1", p)).is_ok() {
            break;
        }
        thread::sleep(D::from_millis(25));
    }
    assert!(relay.running());
    (relay, local_endpoint(p))
}

#[test]
fn switching_grpc_selector_keeps_existing_tcp_stream() {
    let key = sample_keys()[0].replace("flow=xtls-rprx-vision", "type=grpc&serviceName=test");
    check_open_stream(&Endpoint::parse(&key).unwrap());
}

fn tls_vision(server: &str) -> Endpoint {
    Endpoint::parse(&format!(
        "vless://{ID}@{server}:443?type=tcp&security=tls&sni=www.example.org&flow=xtls-rprx-vision"
    ))
    .unwrap()
}

#[test]
fn switching_tls_vision_selector_keeps_existing_tcp_stream() {
    check_open_stream(&tls_vision("127.0.0.1"));
}

fn check_open_stream(endpoint: &Endpoint) {
    let exe = verify().unwrap();
    let ctl = Control::new(0).unwrap();
    let settings = Settings::default();
    let plan = Plan::new(endpoint, None, &settings);
    let mut cfg = ctl.config(&plan, &settings, false, 0);
    // Проверяем поведение селектора реального ядра без внешнего трафика.
    // Вместо двух удалённых выходов используются два локальных приёмника.
    let listener = || {
        let s = TcpListener::bind("127.0.0.1:0").unwrap();
        s.set_nonblocking(true).unwrap();
        s
    };
    let targets = [listener(), listener()];
    let mut relays = vec![];
    for (i, target) in targets.iter().enumerate() {
        let port = target.local_addr().unwrap().port();
        let (relay, local) = relay_process(
            &exe.path,
            json!([{
                "action":"route","outbound":"deliver","override_address":"127.0.0.1","override_port":port
            }]),
        );
        relays.push(relay);
        cfg["outbounds"][i] = local.outbound;
        cfg["outbounds"][i]["tag"] = json!(plan.0[i].tag);
    }
    let mut core = Process::spawn(&exe.path, "run", &cfg).unwrap();
    for _ in 0..80 {
        if ctl.stats().is_some() {
            break;
        }
        thread::sleep(D::from_millis(25));
    }
    assert!(core.running() && ctl.stats().is_some());
    let connect = |target: &TcpListener| {
        let mut client = TcpStream::connect(("127.0.0.1", ctl.port)).unwrap();
        client
            .write_all(b"CONNECT test.example:443 HTTP/1.1\r\nHost: test.example:443\r\n\r\nA")
            .unwrap();
        let until = Instant::now() + D::from_secs(3);
        let mut stream = loop {
            if let Ok((s, _)) = target.accept() {
                break s;
            }
            assert!(Instant::now() < until);
            thread::sleep(D::from_millis(5));
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(D::from_secs(2))).unwrap();
        let mut buf = [0];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(buf, *b"A");
        (client, stream)
    };
    let (mut original, mut server) = connect(&targets[0]);
    ctl.select(&plan.0[1].tag).unwrap();
    let _next = connect(&targets[1]);
    original.write_all(b"B").unwrap();
    let mut buf = [0];
    server.read_exact(&mut buf).unwrap();
    assert_eq!(buf, *b"B");
}

#[test]
fn game_udp_web_quic_and_direct_take_their_own_paths() {
    use crate::routing::Path;
    use std::net::UdpSocket;
    let exe = verify().unwrap();
    let ctl = Control::new(0).unwrap();
    for block_quic in [false, true] {
        let mut s = Settings::default();
        s.routes.default = if block_quic { Path::Vpn } else { Path::Direct };
        s.block_quic = block_quic;
        let key = sample_keys()[0].replace("flow=xtls-rprx-vision", "type=grpc&serviceName=test");
        let endpoint = Endpoint::parse(&key).unwrap();
        let plan = Plan::new(&endpoint, None, &s);
        let mut cfg = ctl.config(&plan, &s, true, 0);
        let compiled = s
            .routes
            .compile(false, Some("vip-interactive"), s.block_quic);
        let has_quic_reject = compiled
            .iter()
            .any(|r| r["network"] == "udp" && r["port"] == 443 && r["action"] == "reject");
        assert_eq!(has_quic_reject, block_quic);
        // Убираем TUN до запуска. Три входа и три приёмника только на loopback.
        let targets: Vec<_> = (0..3)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let ports: Vec<_> = targets
            .iter()
            .map(|s| s.local_addr().unwrap().port())
            .collect();
        let listeners: Vec<_> = (0..3)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let mut inputs = vec![];
        let mut entries = vec![];
        for (i, (addr, port)) in [
            ("127.0.0.2", 50235),
            ("127.0.0.2", 443),
            ("127.0.0.1", ports[2]),
        ]
        .iter()
        .enumerate()
        {
            let listen = listeners[i].local_addr().unwrap();
            entries.push(listen);
            inputs.push(json!({"type":"direct","tag":format!("udp-{i}"),"network":"udp",
                "listen":"127.0.0.1","listen_port":listen.port(),"override_address":addr,"override_port":port}));
        }
        cfg["inbounds"] = json!(inputs);
        cfg["route"]["auto_detect_interface"] = json!(false);
        let mut test_rules =
            vec![json!({"ip_cidr":["127.0.0.1/32"],"action":"route","outbound":"direct"})];
        if block_quic {
            test_rules.push(
                json!({"ip_cidr":["127.0.0.0/8"],"network":"udp","port":443,"action":"reject"}),
            );
        } else {
            test_rules.push(json!({"ip_cidr":["127.0.0.0/8"],"network":"udp","port":443,"action":"route","outbound":"vip"}));
        }
        test_rules.push(json!({"ip_cidr":["127.0.0.0/8"],"network":"udp","action":"route","outbound":"vip-interactive"}));
        test_rules.push(json!({"ip_cidr":["127.0.0.0/8"],"action":"route","outbound":"vip"}));
        test_rules.extend(compiled);
        cfg["route"]["rules"] = json!(test_rules);
        let mut relays = vec![];
        for (i, tag) in ["interactive-link-0", "link-0"].iter().enumerate() {
            let (relay, mut local) = relay_process(
                &exe.path,
                json!([{"network":"udp","action":"route",
                "outbound":"deliver","override_address":"127.0.0.1","override_port":ports[i]}]),
            );
            relays.push(relay);
            local.outbound["tag"] = json!(tag);
            *cfg["outbounds"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|ob| ob["tag"] == *tag)
                .unwrap() = local.outbound;
        }
        drop(listeners);
        let mut core = Process::spawn(&exe.path, "run", &cfg).unwrap();
        for _ in 0..80 {
            if ctl.stats().is_some() {
                break;
            }
            thread::sleep(D::from_millis(25));
        }
        assert!(core.running() && ctl.stats().is_some());
        ctl.set_dns_path(Some(&plan.0[0])).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        for (i, entry) in entries.iter().enumerate() {
            sender.send_to(&[i as u8], entry).unwrap();
        }
        for (i, listener) in targets.iter().enumerate() {
            if block_quic && i == 1 {
                listener
                    .set_read_timeout(Some(D::from_millis(350)))
                    .unwrap();
                let mut buf = [0; 16];
                assert!(
                    listener.recv_from(&mut buf).is_err(),
                    "QUIC не должен проходить при block_quic=true"
                );
            } else {
                listener.set_read_timeout(Some(D::from_secs(3))).unwrap();
                let mut buf = [0; 16];
                let (n, _) = listener
                    .recv_from(&mut buf)
                    .unwrap_or_else(|e| panic!("UDP {i} (block_quic={block_quic}): {e}"));
                assert_eq!(&buf[..n], &[i as u8]);
            }
        }
        core.stop();
        for mut relay in relays {
            relay.stop();
        }
    }
}

#[test]
fn real_split_routing_and_selector() {
    use crate::routing::Path;
    let exe = verify().unwrap();
    let direct = TcpListener::bind("127.0.0.1:0").unwrap();
    let vpn = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = direct.local_addr().unwrap().port();
    let vip_port = vpn.local_addr().unwrap().port();
    direct.set_nonblocking(true).unwrap();
    vpn.set_nonblocking(true).unwrap();
    let (_relay, main) = relay_process(
        &exe.path,
        json!([{"action":"route","outbound":"deliver",
        "network":"tcp","override_address":"127.0.0.1","override_port":vip_port}]),
    );
    let mut s = Settings::default();
    s.routes.insert("test.example", Path::Direct).unwrap();
    s.routes.insert("=via.test.example", Path::Vpn).unwrap();
    let ctl = Control::new(0).unwrap();
    let plan = Plan::new(&main, None, &s);
    let mut cfg = ctl.config(&plan, &s, false, 0);
    // Пользовательские правила запрещают loopback; для стенда добавляем
    // loopback-правила напрямую в скомпилированную таблицу ядра.
    let rules = cfg["route"]["rules"].as_array_mut().unwrap();
    let private_idx = rules
        .iter()
        .position(|r| r["ip_is_private"] == true)
        .unwrap();
    rules.insert(
        private_idx,
        json!({"ip_cidr":["127.0.0.0/8"],"action":"route","outbound":"vip"}),
    );
    rules.insert(
        private_idx,
        json!({"ip_cidr":["127.0.0.1/32"],"action":"route","outbound":"direct"}),
    );
    // Эти два фиктивных домена разрешаются внутри тестового ядра. Сокеты
    // принимают разные запросы, поэтому проверяется маршрут самого пакета.
    let hosts_map = json!({"test.example":"127.0.0.1","direct.test.example":"127.0.0.1"});
    for srv in cfg["dns"]["servers"].as_array_mut().unwrap() {
        if matches!(srv["tag"].as_str(), Some("via-vip" | "direct-dns")) {
            let tag = srv["tag"].clone();
            *srv = json!({"type":"hosts","tag":tag,"predefined":hosts_map});
        }
    }
    let mut core = Process::spawn(&exe.path, "run", &cfg).unwrap();
    for _ in 0..80 {
        if ctl.stats().is_some() {
            break;
        }
        thread::sleep(D::from_millis(25));
    }
    assert!(core.running() && ctl.stats().is_some());
    for (host, via_vpn) in [
        ("test.example", false),
        ("direct.test.example", false),
        ("via.test.example", true),
        ("nottest.example", true),
        ("127.0.0.1", false),
        ("127.0.0.2", true),
    ] {
        let mut client = TcpStream::connect(("127.0.0.1", ctl.port)).unwrap();
        client.set_read_timeout(Some(D::from_secs(3))).unwrap();
        write!(
            client,
            "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\nVIP"
        )
        .unwrap();
        let limit = Instant::now() + D::from_secs(3);
        let (actual, mut accepted) = loop {
            if let Ok((s, _)) = direct.accept() {
                break (false, s);
            }
            if let Ok((s, _)) = vpn.accept() {
                break (true, s);
            }
            assert!(Instant::now() < limit, "no data for {host}");
            thread::sleep(D::from_millis(5));
        };
        assert_eq!(actual, via_vpn, "wrong route for {host}");
        accepted.set_read_timeout(Some(D::from_secs(2))).unwrap();
        let mut bytes = [0; 3];
        accepted.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"VIP");
    }
}

#[test]
fn windows_process_route_on_loopback() {
    use crate::routing::Path;
    let exe = verify().unwrap();
    let direct = TcpListener::bind("127.0.0.1:0").unwrap();
    let dst = direct.local_addr().unwrap().port();
    direct.set_nonblocking(true).unwrap();
    let current = std::env::current_exe().unwrap();
    let main = local_endpoint(port_available(0).unwrap());
    for application in [
        current.file_name().unwrap().to_str().unwrap(),
        current.to_str().unwrap(),
    ] {
        let mut s = Settings::default();
        s.routes
            .insert(&application.to_uppercase(), Path::Direct)
            .unwrap();
        let ctl = Control::new(0).unwrap();
        let plan = Plan::new(&main, None, &s);
        let mut cfg = ctl.config(&plan, &s, false, 0);
        // Используем доменное имя, чтобы сработало именно правило процесса,
        // а не автоматический обход частных адресов (ip_is_private -> direct).
        let hosts_map = json!({"process-check.example":"127.0.0.1"});
        for srv in cfg["dns"]["servers"].as_array_mut().unwrap() {
            if matches!(srv["tag"].as_str(), Some("via-vip" | "direct-dns")) {
                let tag = srv["tag"].clone();
                *srv = json!({"type":"hosts","tag":tag,"predefined":hosts_map});
            }
        }
        let mut core = Process::spawn(&exe.path, "run", &cfg).unwrap();
        for _ in 0..80 {
            if ctl.stats().is_some() {
                break;
            }
            thread::sleep(D::from_millis(25));
        }
        assert!(core.running() && ctl.stats().is_some());
        let mut c = TcpStream::connect(("127.0.0.1", ctl.port)).unwrap();
        write!(
            c,
            "CONNECT process-check.example:{dst} HTTP/1.1\r\nHost: process-check.example:{dst}\r\n\r\nOK"
        )
        .unwrap();
        let limit = Instant::now() + D::from_secs(3);
        let mut dest = loop {
            if let Ok((stream, _)) = direct.accept() {
                break stream;
            }
            assert!(
                Instant::now() < limit,
                "Windows process rule didn't match: {application}"
            );
            thread::sleep(D::from_millis(5));
        };
        dest.set_read_timeout(Some(D::from_secs(3))).unwrap();
        let mut bytes = [0; 2];
        dest.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"OK");
    }
}

#[test]
fn private_ip_bypasses_process_vpn_rule() {
    use crate::routing::Path;
    let exe = verify().unwrap();
    let direct = TcpListener::bind("127.0.0.1:0").unwrap();
    let vpn = TcpListener::bind("127.0.0.1:0").unwrap();
    let dst = direct.local_addr().unwrap().port();
    let vip_port = vpn.local_addr().unwrap().port();
    direct.set_nonblocking(true).unwrap();
    vpn.set_nonblocking(true).unwrap();
    let (_relay, main) = relay_process(
        &exe.path,
        json!([{"action":"route","outbound":"deliver",
        "network":"tcp","override_address":"127.0.0.1","override_port":vip_port}]),
    );
    let current = std::env::current_exe().unwrap();
    let mut s = Settings::default();
    s.routes.default = Path::Direct;
    s.routes
        .insert(current.file_name().unwrap().to_str().unwrap(), Path::Vpn)
        .unwrap();
    let ctl = Control::new(0).unwrap();
    let plan = Plan::new(&main, None, &s);
    let mut core = ctl
        .start(
            &exe.path,
            &plan,
            &s,
            false,
            true,
            0,
            false,
            &AtomicBool::new(false),
        )
        .unwrap();
    assert!(core.running() && ctl.stats().is_some());
    let mut c = TcpStream::connect(("127.0.0.1", ctl.port)).unwrap();
    write!(
        c,
        "CONNECT 127.0.0.1:{dst} HTTP/1.1\r\nHost: 127.0.0.1:{dst}\r\n\r\nLO"
    )
    .unwrap();
    let limit = Instant::now() + D::from_secs(3);
    let mut dest = loop {
        if let Ok((stream, _)) = direct.accept() {
            break stream;
        }
        assert!(vpn.accept().is_err(), "127.0.0.1 leaked into VPN rule");
        assert!(Instant::now() < limit, "no local delivery");
        thread::sleep(D::from_millis(5));
    };
    dest.set_read_timeout(Some(D::from_secs(3))).unwrap();
    let mut bytes = [0; 2];
    dest.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"LO");
}

#[test]
#[ignore = "Два локальных узла и проверка HTTPS при отказе основного"]
fn real_failover_with_direct_default() {
    let exe = verify().unwrap();
    let (mut first, primary) = relay_process(&exe.path, json!([]));
    let (_second, backup) = relay_process(&exe.path, json!([]));
    let mut s = Settings::default();
    s.routes.default = crate::routing::Path::Direct;
    let ctl = Control::new(0).unwrap();
    let plan = Plan::new(&primary, Some(&backup), &s);
    let cancel = AtomicBool::new(false);
    let mut core = ctl
        .start(&exe.path, &plan, &s, false, true, 0, false, &cancel)
        .unwrap();
    assert_eq!(ctl.choose(&plan, &s.probe, 0, false, &cancel).unwrap().0, 0);
    first.stop();
    assert!(ctl.probe_link(&plan.0[0], &s.probe, &cancel).is_err());
    assert_eq!(ctl.choose(&plan, &s.probe, 0, true, &cancel).unwrap().0, 1);
    assert!(core.running());
    let query = format!("http://127.0.0.1:{}/proxies/vip", ctl.api);
    assert!(ctl.agent.get(&query).call().is_err());
    let r = ctl
        .agent
        .get(&query)
        .set("Authorization", &format!("Bearer {}", ctl.secret.as_str()))
        .call()
        .unwrap();
    let selection: Value = serde_json::from_reader(r.into_reader()).unwrap();
    assert_eq!(selection["now"], "link-1");
    // При повторном запуске основной уже недоступен.
    core.stop();
    let ctl = Control::new(0).unwrap();
    let _core = ctl
        .start(&exe.path, &plan, &s, false, true, 0, false, &cancel)
        .unwrap();
    assert_eq!(ctl.choose(&plan, &s.probe, 0, false, &cancel).unwrap().0, 1);
}

#[test]
#[ignore = "Проверка DNS через HTTPS внутри локального Shadowsocks, без TUN"]
fn real_dns_over_https() {
    let exe = verify().unwrap();
    let (_relay, primary) = relay_process(&exe.path, json!([]));
    let s = Settings::default();
    let ctl = Control::new(0).unwrap();
    let mut cfg = ctl.config(&Plan::new(&primary, None, &s), &s, false, 0);
    let port = port_available(0).unwrap();
    cfg["inbounds"].as_array_mut().unwrap().push(json!({
        "type":"direct","tag":"test-dns","listen":"127.0.0.1","listen_port":port,"network":"udp"}));
    cfg["route"]["rules"]
        .as_array_mut()
        .unwrap()
        .insert(0, json!({"inbound":"test-dns","action":"hijack-dns"}));
    let mut core = Process::spawn(&exe.path, "run", &cfg).unwrap();
    for _ in 0..80 {
        if ctl.stats().is_some() {
            break;
        }
        thread::sleep(D::from_millis(25));
    }
    assert!(core.running() && ctl.stats().is_some());
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client.connect(("127.0.0.1", port)).unwrap();
    client.set_read_timeout(Some(D::from_secs(8))).unwrap();
    let mut response = [0; 512];
    for _ in 0..2 {
        let start = Instant::now();
        let question = b"\x16\x13\x01\0\0\x01\0\0\0\0\0\0\x07example\x03org\0\0\x01\0\x01";
        client.send(question).unwrap();
        let n = client.recv(&mut response).unwrap();
        assert!(n > 12 && response[..2] == question[..2]);
        assert_eq!(response[3] & 15, 0, "DNS error");
        assert!(u16::from_be_bytes([response[6], response[7]]) > 0);
        println!("DoH {} мкс", start.elapsed().as_micros());
    }
}

#[test]
fn all_manual_protocols() {
    use crate::profile::{Form, TYPES};
    for (kind, expected) in TYPES.iter().enumerate() {
        let form = Form {
            kind,
            host: "2001:db8::1",
            port: "443",
            user: match kind {
                3 => "aes-128-gcm",
                4..=6 => "test@home",
                _ => ID,
            },
            pass: "Pa:ss/?# %+",
            sni: "server.example",
            security: 0,
            public_key: "",
            short_id: "",
            vision: false,
            transport: 1,
            path: "/socket#1",
            header: "front.example",
        };
        let e =
            Endpoint::parse(&form.key().unwrap()).unwrap_or_else(|err| panic!("{expected}: {err}"));
        assert_eq!(&e.protocol, expected);
        assert_eq!(e.address(), "[2001:db8::1]:443");
        if !matches!(kind, 0 | 8) {
            assert_eq!(e.outbound["password"], form.pass);
        }
        if matches!(kind, 0 | 2 | 8) {
            assert_eq!(e.outbound["transport"]["path"], form.path);
        }
    }
}
#[test]
fn busy_port_is_not_reused() {
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    assert!(Control::new(busy.local_addr().unwrap().port()).is_err());
}

#[test]
fn fail_closed_for_subscription_and_secrets() {
    for uri in [
        "https://example.org/user/token",
        "https://example.org/?token=test-password",
        "hy2://test-password@localhost?obfs=unknown",
        "vless://test-password@localhost:443",
    ] {
        let err = Endpoint::parse(uri).err().unwrap().to_string();
        assert!(!err.contains("test-password"));
    }
}

#[test]
fn cancelled_worker_exits_cleanly() {
    let p = Profile::new("hy2://demo@127.0.0.1:39812", "").unwrap();
    let worker = Worker::spawn(p, None, Settings::default(), true);
    worker.stop();
    loop {
        if let Event::End(error) = worker.recv.recv_timeout(D::from_secs(8)).unwrap() {
            assert!(error.is_none());
            break;
        }
    }
}

fn sample_keys() -> Vec<String> {
    vec![
        format!("vless://{ID}@example.org:443?security=reality&sni=www.example.org&fp=chrome&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0&sid=0123&flow=xtls-rprx-vision#test"),
        format!("vless://{ID}@example.org:443?type=ws&path=%2Fa&host=example.org&security=tls"),
        format!("vless://{ID}@[::1]:8000?security=none"),
        "hy2://test@localhost:443?insecure=1&obfs=salamander&obfs-password=test".into(),
        "hysteria2://test@localhost:443?sni=example.org".into(),
        format!("ss://{}@localhost:8080#Example",STANDARD.encode("aes-128-gcm:pass")),
        format!("ss://{}",STANDARD.encode("aes-256-gcm:pa:ss@localhost:8080")),
        "trojan://pass@localhost:443?type=grpc&serviceName=test".into(),
        "socks5://user:pass@127.0.0.1:8888".into(),
        "http://localhost:9000".into(),
        "https://user:pass@example.org:443".into(),
        format!("tuic://{ID}:pass@localhost:8081"),
        format!("vmess://{}",STANDARD.encode(json!({"add":"example.org","port":443,"id":ID,"aid":"0","net":"ws","path":"/abc","tls":"tls","ps":"Мой сервер"}).to_string())),
        format!("[Interface]\nAddress = 10.1.1.1/32\nPrivateKey = {}\n[Peer]\nPublicKey={}\nEndpoint = example.org:443\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive=25",STANDARD.encode([1;32]),STANDARD.encode([2;32])),
    ]
}

#[test]
fn validate_supported_configs_with_real_core() {
    let exe = verify().unwrap();
    let control = Control::new(0).unwrap();
    for (i, key) in sample_keys().iter().enumerate() {
        let e = Endpoint::parse(key).unwrap_or_else(|err| panic!("{i}: {err}"));
        for tun in [false, true] {
            let cfg = control.config(
                &Plan::new(&e, None, &Settings::default()),
                &Settings::default(),
                tun,
                0,
            );
            let mut child = Command::new(&exe.path)
                .args(["check", "-c", "stdin"])
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(cfg.to_string().as_bytes())
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "{} {i} tun={tun} {}",
                e.protocol,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[test]
fn reject_invalid_keys_and_fail_closed() {
    for raw in [
        "hy2://x@example.org?pinSHA256=test",
        "vless://a@example.org:443",
        "https://",
        "ftp://x.org",
        "hy2://@a.org",
        "ss://hello",
        "socks://x:0",
        "vless://cb697c6a-c3ee-4763-b186-19b0d45be993@example.org:443?security=reality",
        "trojan://abc@example.org?type=xhttp",
        "trojan://abc@example.org?security=none",
    ] {
        assert!(Endpoint::parse(raw).is_err(), "unexpected acceptance {raw}");
    }
}

#[test]
fn keys_and_subscription() {
    let keys = sample_keys();
    let list = Profile::list(&STANDARD.encode(keys[..13].join("\n"))).unwrap();
    assert_eq!(list.len(), 13);
    assert_eq!(list.last().unwrap().name, "Мой сервер");
    let e = Endpoint::parse("hy2://p%40ss%3Aword@host.org:8443#%D0%94%D0%BE%D0%BC").unwrap();
    assert_eq!(e.outbound["password"], "p@ss:word");
    assert_eq!(e.title, "Дом");
    assert!(Endpoint::parse("hy2://x@host.org").unwrap().outbound["tls"]["insecure"].is_null());
}

fn local_pair() -> (Process, Process, Control) {
    let exe = verify().unwrap();
    let port = port_available(0).unwrap();
    let server = json!({"log":{"disabled":true},"inbounds":[{"type":"shadowsocks","listen":"127.0.0.1","listen_port":port,"method":"aes-128-gcm","password":"loopback-only"}],"outbounds":[{"type":"direct"}]});
    let mut relay = Process::spawn(&exe.path, "run", &server).unwrap();
    for _ in 0..60 {
        if TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), D::from_millis(100)).is_ok() {
            break;
        }
        thread::sleep(D::from_millis(25));
    }
    assert!(relay.running());
    let e = Endpoint::parse(&format!("ss://aes-128-gcm:loopback-only@127.0.0.1:{port}")).unwrap();
    let s = Settings::default();
    let ctl = Control::new(0).unwrap();
    let plan = Plan::new(&e, None, &s);
    let mut cfg = ctl.config(&plan, &s, false, 0);
    let rules = cfg["route"]["rules"].as_array_mut().unwrap();
    let private_idx = rules
        .iter()
        .position(|r| r["ip_is_private"] == true)
        .unwrap();
    rules.insert(
        private_idx,
        json!({"ip_cidr":["127.0.0.1/32"],"action":"route","outbound":"vip"}),
    );
    let mut local = Process::spawn(&exe.path, "run", &cfg).unwrap();
    for _ in 0..80 {
        if ctl.ready() {
            break;
        }
        thread::sleep(D::from_millis(25));
    }
    assert!(local.running() && ctl.ready());
    (relay, local, ctl)
}

#[test]
fn round_trip_socks_and_http_over_shadowsocks() {
    let (_relay, mut local, ctl) = local_pair();
    let ctl = Arc::new(ctl);
    let (tx, rx) = mpsc::channel();
    let (done, stop) = mpsc::channel();
    let worker = {
        let ctl = Arc::clone(&ctl);
        thread::spawn(move || ctl.watch_traffic(&tx, stop))
    };
    // Снимок и первый тик /traffic должны предшествовать тестовой передаче.
    for _ in 0..2 {
        assert!(matches!(
            rx.recv_timeout(D::from_secs(4)),
            Ok(Event::Traffic(0, 0, _))
        ));
    }
    let dst = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = dst.local_addr().unwrap().port();
    dst.set_nonblocking(true).unwrap();
    for use_http in [false, true] {
        let mut client = TcpStream::connect(("127.0.0.1", ctl.port)).unwrap();
        client.set_read_timeout(Some(D::from_secs(3))).unwrap();
        if use_http {
            write!(
                client,
                "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            )
            .unwrap();
            let mut r = vec![];
            while !r.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                client.read_exact(&mut b).unwrap();
                r.push(b[0]);
            }
            assert!(String::from_utf8_lossy(&r).contains("200"));
        } else {
            client.write_all(&[5, 1, 0]).unwrap();
            let mut resp = [0u8; 2];
            client.read_exact(&mut resp).unwrap();
            assert_eq!(resp, [5, 0]);
            client
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, (port >> 8) as u8, port as u8])
                .unwrap();
            let mut ok = [0u8; 10];
            client.read_exact(&mut ok).unwrap();
            assert_eq!(ok[1], 0);
        }
        client.write_all(b"vip?").unwrap();
        let limit = Instant::now() + D::from_secs(3);
        let mut dest = loop {
            if let Ok((stream, _)) = dst.accept() {
                break stream;
            }
            assert!(Instant::now() < limit);
            thread::sleep(D::from_millis(20));
        };
        dest.set_read_timeout(Some(D::from_secs(3))).unwrap();
        let mut req = [0; 4];
        dest.read_exact(&mut req).unwrap();
        assert_eq!(&req, b"vip?");
        dest.write_all(b"vip!").unwrap();
        client.read_exact(&mut req).unwrap();
        assert_eq!(&req, b"vip!");
    }
    let (a, b) = ctl.stats().unwrap();
    assert!(a > 0 && b > 0);
    let limit = Instant::now() + D::from_secs(4);
    loop {
        let sample = rx
            .recv_timeout(limit.saturating_duration_since(Instant::now()))
            .unwrap();
        if matches!(sample, Event::Traffic(down, up, _) if (down, up) == (a, b)) {
            break;
        }
    }
    drop(done);
    local.stop();
    worker.join().unwrap();
    assert!(
        TcpStream::connect_timeout(&([127, 0, 0, 1], ctl.port).into(), D::from_millis(150))
            .is_err()
    );
}

#[test]
#[ignore = "Делает HTTPS-запрос через временный локальный сервер"]
fn real_https() {
    let (_relay, _local, ctl) = local_pair();
    let ms = probe(
        &format!("http://127.0.0.1:{}", ctl.port),
        &Settings::default().probe,
        &AtomicBool::new(false),
        D::from_secs(10),
    )
    .unwrap();
    println!("HTTPS: {ms} ms");
}

#[cfg(feature = "standalone")]
#[test]
fn restores_packed_core_in_isolation() {
    let dir = std::env::temp_dir().join(format!("vip-vpn-test-{:016x}", getrandom::u64().unwrap()));
    assert!(!dir.exists());
    let verified = unpack_core(&dir).unwrap();
    let path = verified.path.clone();
    assert!(valid_core(&path).unwrap());
    assert_eq!(path, unpack_core(&dir).unwrap().path);
    drop(verified);
    std::fs::write(&path, b"invalid test file").unwrap();
    let restored = unpack_core(&dir).unwrap();
    assert_eq!(path, restored.path);
    drop(restored);
    assert!(valid_core(&path).unwrap());
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn independent_control_tokens() {
    let ctl = Control::new(0).unwrap();
    assert_eq!(ctl.secret.len(), 64);
    assert_eq!(ctl.probe_token.len(), 64);
    assert_ne!(ctl.secret.as_str(), ctl.probe_token.as_str());
    let hashed = format!("{:x}", Sha256::digest(ctl.secret.as_bytes()));
    assert_ne!(ctl.probe_token.as_str(), hashed);
}

#[test]
fn stderr_redaction_strips_secrets() {
    let raw = format!(
        "error dialing 198.51.100.7 with uuid {ID}\npassword: super-secret-value\nAuthorization: Bearer abcdef0123456789abcdef\nhttp://user:pass@example.org:443\nshort_id=0123456789abcdef0123456789abcdef"
    );
    let redacted = redact_stderr(raw.as_bytes());
    for leak in [
        "198.51.100.7",
        ID,
        "super-secret-value",
        "abcdef0123456789abcdef",
        "user:pass",
    ] {
        assert!(!redacted.contains(leak), "leaked {leak} in {redacted}");
    }
    assert!(redacted.contains("[скрыто]"));
}

#[test]
fn strip_extended_prefix_handles_dos_and_unc() {
    assert_eq!(
        strip_extended_prefix(r"\\?\C:\Program Files\vip\sing-box.exe".into()),
        PathBuf::from(r"C:\Program Files\vip\sing-box.exe")
    );
    assert_eq!(
        strip_extended_prefix(r"\\?\UNC\server\share\sing-box.exe".into()),
        PathBuf::from(r"\\server\share\sing-box.exe")
    );
}

#[test]
fn config_hardening_app_user_optimistic_dns_and_initial_selector() {
    let ctl = Control::new(0).unwrap();
    let main = Endpoint::parse(&sample_keys()[0]).unwrap();
    let s = Settings::default();
    let plan = Plan::new(&main, None, &s);
    let cfg = ctl.config(&plan, &s, true, 1);
    let clash = &cfg["experimental"]["clash_api"];
    assert_eq!(clash["access_control_allow_origin"], json!([]));
    assert_eq!(clash["access_control_allow_private_network"], false);
    assert_eq!(
        cfg["dns"]["optimistic"],
        json!({"enabled":true,"timeout":"1h"})
    );
    let health = cfg["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["tag"] == "health")
        .unwrap();
    let users = health["users"].as_array().unwrap();
    assert!(users
        .iter()
        .any(|u| u["username"] == "app" && u["password"] == ctl.probe_token.as_str()));
    assert!(cfg["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["tag"] == "local" && i["type"] == "mixed"));
    let rules = cfg["route"]["rules"].as_array().unwrap();
    let app_pos = rules
        .iter()
        .position(|r| {
            r["inbound"] == "health"
                && r["auth_user"] == "app"
                && r["action"] == "route"
                && r["outbound"] == "vip"
        })
        .unwrap();
    let resolve_pos = rules
        .iter()
        .position(|r| {
            r["auth_user"] == "app" && r["action"] == "resolve" && r["server"] == "via-vip"
        })
        .unwrap();
    let private_pos = rules
        .iter()
        .position(|r| {
            r["auth_user"] == "app"
                && r["action"] == "reject"
                && r["ip_cidr"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("169.254.0.0/16"))
        })
        .unwrap();
    let reject_pos = rules
        .iter()
        .position(|r| {
            r["inbound"] == "health" && r["action"] == "reject" && r["auth_user"].is_null()
        })
        .unwrap();
    assert!(resolve_pos < private_pos && private_pos < app_pos && app_pos < reject_pos);
    let vip = cfg["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "vip")
        .unwrap();
    assert_eq!(vip["default"], plan.0[1].tag);
}

#[test]
fn interactive_group_decoupled_from_reserve_and_tls_retry() {
    let ctl = Control::new(0).unwrap();
    let s = Settings {
        tls_retry: false,
        ..Default::default()
    };
    let grpc_key = sample_keys()[0].replace("flow=xtls-rprx-vision", "type=grpc&serviceName=svc");
    let grpc = Endpoint::parse(&grpc_key).unwrap();
    let plan = Plan::new(&grpc, None, &s);
    assert!(!plan.primary_soft_pair());
    assert!(plan.supports_interactive());
    let cfg = ctl.config(&plan, &s, true, 0);
    assert_eq!(cfg["dns"]["servers"][1]["detour"], "vip-interactive");
    let http_key = sample_keys()[1].replace("type=ws", "type=h2");
    let http = Endpoint::parse(&http_key).unwrap();
    let http_plan = Plan::new(&http, None, &s);
    assert!(!http_plan.primary_soft_pair());
    assert!(http_plan.supports_interactive());
    let http_cfg = ctl.config(&http_plan, &s, true, 0);
    assert_eq!(http_cfg["dns"]["servers"][1]["detour"], "vip-interactive");
}

#[test]
fn wireguard_reserve_avoids_vip_dns_deadlock() {
    let ctl = Control::new(0).unwrap();
    let s = Settings {
        tls_retry: false,
        ..Default::default()
    };
    let keys = sample_keys();
    let grpc =
        Endpoint::parse(&keys[0].replace("flow=xtls-rprx-vision", "type=grpc&serviceName=svc"))
            .unwrap();
    let wg = Endpoint::parse(&keys[13]).unwrap();
    let plan = Plan::new(&grpc, Some(&wg), &s);
    let wg_link = plan.0.iter().find(|l| l.reserve).unwrap();
    let cfg = ctl.config(&plan, &s, true, 0);
    let expected_dns = format!("via-{}", wg_link.tag);
    assert!(cfg["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["tag"] == expected_dns && d["detour"] == wg_link.tag));
    let rules = cfg["route"]["rules"].as_array().unwrap();
    let resolve_pos = rules
        .iter()
        .position(|r| {
            r["inbound"] == "health"
                && r["auth_user"] == wg_link.tag
                && r["action"] == "resolve"
                && r["server"] == expected_dns
        })
        .unwrap();
    let route_pos = rules
        .iter()
        .position(|r| {
            r["inbound"] == "health"
                && r["auth_user"] == wg_link.tag
                && r["action"] == "route"
                && r["outbound"] == wg_link.tag
        })
        .unwrap();
    assert!(resolve_pos < route_pos);
    // WireGuard резерв находится в endpoints, не в outbounds.
    assert!(cfg["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["tag"] == wg_link.tag));
    assert!(!cfg["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["tag"] == wg_link.tag || o["tag"] == format!("interactive-{}", wg_link.tag)));
}

#[test]
fn android_app_rules_round_trip_and_are_ignored_on_windows() {
    use crate::routing::{is_valid_android_package, Path, Policy, Target};
    assert!(is_valid_android_package("com.example.Messenger_2"));
    assert!(is_valid_android_package("ru.sberbankmobile"));
    for bad in [
        "",
        "single",
        "1com.example",
        "com..example",
        "com.example-app",
        "com.bad\nname",
        "ru.приложение",
    ] {
        assert!(!is_valid_android_package(bad), "expected invalid: {bad}");
    }
    let long_pkg = format!("com.{}", "a".repeat(252));
    assert!(!is_valid_android_package(&long_pkg));

    let raw = r#"{
        "format": "vip-vpn-config",
        "version": 1,
        "settings": {
            "routes": {
                "default": "Vpn",
                "rules": [
                    {"target": {"App": "com.example.Messenger"}, "path": "Direct"},
                    {"target": {"Domain": "example.org"}, "path": "Direct"}
                ]
            }
        },
        "profiles": []
    }"#;
    let parsed = crate::store::Bundle::parse(raw).unwrap();
    assert_eq!(parsed.settings.routes.rules.len(), 2);
    assert_eq!(
        parsed.settings.routes.rules[0].target,
        Target::App("com.example.Messenger".into())
    );
    assert_eq!(
        parsed.settings.routes.rules[0].target.display(),
        "app:com.example.Messenger"
    );
    assert_eq!(
        Target::parse("APP:com.example.Messenger").unwrap(),
        Target::App("com.example.Messenger".into())
    );
    let compact_routes = serde_json::to_string(&parsed.settings.routes).unwrap();
    assert!(compact_routes.contains(r#"{"App":"com.example.Messenger"}"#));
    let exported = crate::store::Bundle::export_settings(&parsed.settings).unwrap();
    let reparsed = crate::store::Bundle::parse(&exported).unwrap();
    assert_eq!(reparsed.settings.routes.rules.len(), 2);
    let compiled = parsed.settings.routes.compile(true, None, false);
    let text = serde_json::to_string(&compiled).unwrap();
    assert!(!text.contains("Messenger"));
    assert!(!text.contains("package_name"));
    assert!(text.contains("example.org"));

    let mut invalid_policy = Policy::default();
    invalid_policy.rules.push(crate::routing::Rule {
        target: Target::App("bad".into()),
        path: Path::Direct,
    });
    assert!(invalid_policy.validate().is_err());
    assert!(Target::parse("app:com.example.exe").is_ok());
}

#[test]
fn settings_auto_pause_fields_round_trip() {
    let raw = r#"{
        "format": "vip-vpn-config",
        "version": 1,
        "settings": {
            "auto_pause": true,
            "auto_pause_packages": ["ru.sberbankmobile", "com.example.bank"]
        },
        "profiles": []
    }"#;
    let parsed = crate::store::Bundle::parse(raw).unwrap();
    assert!(parsed.settings.auto_pause);
    assert_eq!(
        parsed.settings.auto_pause_packages,
        vec!["ru.sberbankmobile", "com.example.bank"]
    );
    let exported = crate::store::Bundle::export_settings(&parsed.settings).unwrap();
    let reparsed = crate::store::Bundle::parse(&exported).unwrap();
    assert!(reparsed.settings.auto_pause);
    assert_eq!(
        reparsed.settings.auto_pause_packages,
        parsed.settings.auto_pause_packages
    );
    // По умолчанию поля не засоряют экспорт Windows.
    let default_export = crate::store::Bundle::export_settings(&Settings::default()).unwrap();
    assert!(!default_export.contains("auto_pause"));
}

#[test]
fn profiles_backup_fallback_and_corrupt_profile_quarantine() {
    let dir = std::env::temp_dir().join(format!(
        "vip-vpn-store-bak-{}-{}",
        getrandom::u64().unwrap(),
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let primary = dir.join("profiles.dpapi");
    let backup = crate::store::backup_path(&primary);
    assert_eq!(
        backup.file_name().and_then(|n| n.to_str()),
        Some("profiles.dpapi.bak")
    );

    let good1 = Profile::new("hy2://pass1@one.example.org", "One").unwrap();
    let good2 = Profile::new("hy2://pass2@two.example.org", "Two").unwrap();
    let mut state = crate::store::State::default();
    state.settings.reserve = Some(good1.identity());
    state.merge(vec![good1.clone(), good2.clone()]).unwrap();
    state.selected = 1;
    let mut plain = serde_json::to_vec(&state).unwrap();
    let sealed = crate::store::protect(&mut plain, true).unwrap();
    std::fs::write(&primary, &sealed).unwrap();
    crate::store::backup_file(&primary, &backup).unwrap();

    // Повреждённый основной файл откатывается на profiles.dpapi.bak.
    std::fs::write(&primary, b"corrupted-dpapi-bytes").unwrap();
    let recovered = crate::store::load_state_with_backup(&primary).unwrap();
    assert_eq!(recovered.profiles.len(), 2);
    assert_eq!(recovered.selected, 1);

    // Один битый профиль отбрасывается без падения запуска, reserve сбрасывается.
    let mixed = json!({
        "profiles": [
            {"name": "One", "key": "hy2://pass1@one.example.org"},
            {"name": "Bad", "key": "not-a-valid-key"},
            {"name": "Two", "key": good2.key}
        ],
        "selected": 2,
        "settings": {"reserve": good1.identity()}
    });
    let mut mixed_bytes = serde_json::to_vec(&mixed).unwrap();
    let quarantined = crate::store::recover_state(&mixed_bytes).unwrap();
    assert_eq!(quarantined.profiles.len(), 2);
    assert_eq!(quarantined.selected, 1);
    assert_eq!(quarantined.current().unwrap().name, "Two");

    let reserve_dropped = json!({
        "profiles": [
            {"name": "Bad", "key": "not-a-valid-key"},
            {"name": "Two", "key": good2.key}
        ],
        "selected": 0,
        "settings": {"reserve": good1.identity()}
    });
    mixed_bytes = serde_json::to_vec(&reserve_dropped).unwrap();
    let quarantined = crate::store::recover_state(&mixed_bytes).unwrap();
    assert_eq!(quarantined.profiles.len(), 1);
    assert_eq!(quarantined.selected, 0);
    assert!(quarantined.settings.reserve.is_none());

    // Полностью пустой или сломанный JSON по-прежнему отклоняется.
    assert!(crate::store::recover_state(b"").is_err());
    assert!(crate::store::recover_state(b"{broken").is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tun_ipv6_reject_follows_ip_is_private_and_preserves_explicit_rules() {
    use crate::routing::{Path, Policy};
    let mut policy = Policy::default();
    policy.insert("[2001:db8::]/32", Path::Vpn).unwrap();
    policy.insert("example.org", Path::Direct).unwrap();
    let rules = policy.compile(true, None, false);
    let user_v6 = rules
        .iter()
        .position(|r| r["ip_cidr"] == json!(["2001:db8::/32"]) && r["outbound"] == "vip")
        .unwrap();
    let priv_pos = rules
        .iter()
        .position(|r| r["ip_is_private"] == true && r["outbound"] == "direct")
        .unwrap();
    let v6_reject = rules
        .iter()
        .position(|r| r["ip_cidr"] == json!(["::/0"]) && r["action"] == "reject")
        .unwrap();
    let sniff_pos = rules.iter().position(|r| r["action"] == "sniff").unwrap();
    assert!(priv_pos < user_v6);
    assert!(user_v6 < v6_reject);
    assert!(v6_reject < sniff_pos);
    // В локальном/system режиме правило ::/0 -> reject не добавляется.
    assert!(!policy
        .compile(false, None, false)
        .iter()
        .any(|r| r["ip_cidr"] == json!(["::/0"]) && r["action"] == "reject"));
    // При block_quic=true QUIC reject добавляется для VPN-правил и default=Vpn.
    let quic_rules = policy.compile(true, None, true);
    assert!(quic_rules
        .iter()
        .any(|r| r["network"] == "udp" && r["port"] == 443 && r["action"] == "reject"));
}

#[test]
fn autostart_waits_for_network_and_manual_failure_does_not_loop() {
    let mut calls = 0;
    let mut delays = Vec::new();
    let result = choose_at_start(
        true,
        || {
            calls += 1;
            if calls == 6 {
                Ok((1, 123))
            } else {
                bail!("Сеть ещё не появилась.")
            }
        },
        |delay, first| {
            assert_eq!(first, delays.is_empty());
            delays.push(delay.as_secs());
            true
        },
    );
    assert_eq!(result.unwrap(), (1, 123));
    assert_eq!(delays, [2, 5, 10, 30, 30]);
    assert!(choose_at_start(false, || bail!("Сбой."), |_, _| panic!("Лишний повтор")).is_err());
    let cancelled = AtomicBool::new(true);
    assert!(choose_at_start(
        true,
        || bail!("Сбой."),
        |delay, _| wait_unless_cancelled(delay, &cancelled)
    )
    .is_err());
}

#[test]
fn preflight_serves_authenticated_loopback_only() {
    let exe = verify().unwrap();
    let settings = Settings::default();
    let ctl = Control::new(0).unwrap();
    let plan = Plan::new(&local_endpoint(1), None, &settings);
    let mut cfg = ctl.config(&plan, &settings, false, 0);
    restrict_to_health(&mut cfg).unwrap();
    assert!(cfg["experimental"].get("cache_file").is_none());
    assert_eq!(cfg["inbounds"].as_array().unwrap().len(), 1);
    assert_eq!(cfg["inbounds"][0]["tag"], "health");
    assert_eq!(cfg["inbounds"][0]["listen_port"], ctl.health);
    cfg["inbounds"][0]["users"] = json!([]);
    assert!(restrict_to_health(&mut cfg).is_err());
    let cancel = AtomicBool::new(false);
    let mut proc = ctl
        .start(&exe.path, &plan, &settings, false, true, 0, true, &cancel)
        .unwrap();
    assert!(proc.running());
    let local = TcpListener::bind(("127.0.0.1", ctl.port)).unwrap();
    assert!(TcpStream::connect(("127.0.0.1", ctl.health)).is_ok());
    ctl.select_link(&plan, 0, None).unwrap();
    drop(local);
    let port = ctl.port;
    let ctl = ctl.after_preflight(&mut proc).unwrap();
    assert!(!proc.running());
    assert_eq!(ctl.port, port);
    // Как между двумя фазами подключения, но без TUN и WFP. API нового
    // процесса должен принять выбор сразу после остановки предыдущего.
    let mut second = ctl
        .start(&exe.path, &plan, &settings, false, false, 0, false, &cancel)
        .unwrap();
    ctl.select_link(&plan, 0, None).unwrap();
    assert!(TcpStream::connect(("127.0.0.1", ctl.port)).is_ok());
    second.stop();
    cancel.store(true, Ordering::Release);
    assert!(ctl
        .start(&exe.path, &plan, &settings, false, false, 0, false, &cancel)
        .is_err());
}

#[test]
fn first_slow_failure_alerts_without_speculation_and_keeps_dns_on_reset_err() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let health_port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = socket.read(&mut buf);
        thread::sleep(D::from_millis(1450));
        listener.set_nonblocking(true).unwrap();
        // Прошлый клиент стартовал бы второй вариант уже на 1200 мс.
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let _ = write!(
            socket,
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
        );
    });

    let mut ctl = Control::new(0).unwrap();
    ctl.health = health_port;
    ctl.api = 0;
    let grpc_key = sample_keys()[0].replace("flow=xtls-rprx-vision", "type=grpc&serviceName=svc");
    let endpoint = Endpoint::parse(&grpc_key).unwrap();
    let settings = Settings::default();
    let plan = Plan::new(&endpoint, None, &settings);
    assert!(plan.primary_soft_pair());
    let (tx, rx) = mpsc::channel();
    let cancel = AtomicBool::new(false);
    let mut monitor = health::Monitor::new(&ctl, &plan, &settings, false, &tx, &cancel);
    monitor.slow = true;
    monitor.compare_after = Instant::now();
    monitor.next = Instant::now();
    let switched = monitor.poll(0);
    server.join().unwrap();
    assert!(switched.is_none());
    assert_eq!(monitor.failures, 1);
    assert!(monitor.alerted);
    assert!(matches!(rx.try_recv(), Ok(Event::Alert(_))));

    // Ошибка сброса отдельного DNS-пути оставляет dns_active = true и перепланирует проверку.
    let non_interactive = Endpoint::parse(&sample_keys()[0]).unwrap();
    let plain_plan = Plan::new(&non_interactive, None, &settings);
    let mut dns_monitor = health::Monitor::new(&ctl, &plain_plan, &settings, true, &tx, &cancel);
    dns_monitor.split_dns = true;
    dns_monitor.dns_active = true;
    dns_monitor.dns(0);
    assert!(dns_monitor.dns_active);
    assert!(dns_monitor.dns_check.is_some());
}

#[test]
fn switching_primary_grpc_with_reserve_keeps_existing_tcp_stream() {
    let key = sample_keys()[0].replace("flow=xtls-rprx-vision", "type=grpc&serviceName=test");
    check_open_stream_with_reserve(&Endpoint::parse(&key).unwrap());
}

#[test]
fn switching_primary_tls_vision_with_reserve_keeps_existing_tcp_stream() {
    check_open_stream_with_reserve(&tls_vision("127.0.0.1"));
}

fn check_open_stream_with_reserve(endpoint: &Endpoint) {
    let exe = verify().unwrap();
    let ctl = Control::new(0).unwrap();
    let reserve = local_endpoint(9011);
    let settings = Settings::default();
    let plan = Plan::new(endpoint, Some(&reserve), &settings);
    assert!(plan.has_nested_primary());
    assert_eq!(plan.0.len(), 3);
    let mut cfg = ctl.config(&plan, &settings, false, 0);
    let listener = || {
        let s = TcpListener::bind("127.0.0.1:0").unwrap();
        s.set_nonblocking(true).unwrap();
        s
    };
    let targets = [listener(), listener(), listener()];
    let mut relays = vec![];
    for (i, target) in targets.iter().enumerate() {
        let port = target.local_addr().unwrap().port();
        let (relay, mut local) = relay_process(
            &exe.path,
            json!([{
                "action":"route","outbound":"deliver","override_address":"127.0.0.1","override_port":port
            }]),
        );
        relays.push(relay);
        let tag = plan.0[i].tag.clone();
        local.outbound["tag"] = json!(tag);
        *cfg["outbounds"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|ob| ob["tag"] == tag)
            .unwrap() = local.outbound;
    }
    let mut core = Process::spawn(&exe.path, "run", &cfg).unwrap();
    for _ in 0..80 {
        if ctl.stats().is_some() {
            break;
        }
        thread::sleep(D::from_millis(25));
    }
    assert!(core.running() && ctl.stats().is_some());
    let connect = |target: &TcpListener| {
        let mut client = TcpStream::connect(("127.0.0.1", ctl.port)).unwrap();
        client
            .write_all(b"CONNECT test.example:443 HTTP/1.1\r\nHost: test.example:443\r\n\r\nA")
            .unwrap();
        let until = Instant::now() + D::from_secs(3);
        let mut stream = loop {
            if let Ok((s, _)) = target.accept() {
                break s;
            }
            assert!(Instant::now() < until);
            thread::sleep(D::from_millis(5));
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(D::from_secs(2))).unwrap();
        let mut buf = [0];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(buf, *b"A");
        (client, stream)
    };
    let read_now = |group: &str| -> String {
        let r = ctl
            .agent
            .get(&format!("http://127.0.0.1:{}/proxies/{group}", ctl.api))
            .set("Authorization", &format!("Bearer {}", ctl.secret.as_str()))
            .call()
            .unwrap();
        let selection: Value = serde_json::from_reader(r.into_reader()).unwrap();
        selection["now"].as_str().unwrap().to_owned()
    };
    let (mut original, mut server) = connect(&targets[0]);
    assert_eq!(read_now("vip"), "vip-primary");
    assert_eq!(read_now("vip-primary"), "link-0");

    // Мягкое переключение 0 -> 1 внутри vip-primary не рвёт открытый TCP-поток.
    ctl.select_link(&plan, 1, Some(0)).unwrap();
    assert_eq!(read_now("vip"), "vip-primary");
    assert_eq!(read_now("vip-primary"), "link-1");
    let _next = connect(&targets[1]);
    original.write_all(b"B").unwrap();
    let mut buf = [0];
    server.read_exact(&mut buf).unwrap();
    assert_eq!(buf, *b"B");

    // Переключение на резервный VPS меняет внешний селектор vip на link-2.
    ctl.select_link(&plan, 2, Some(1)).unwrap();
    assert_eq!(read_now("vip"), "link-2");
    let _backup = connect(&targets[2]);
    core.stop();
    for mut relay in relays {
        relay.stop();
    }
}

#[test]
fn bootstrap_and_direct_dns_use_utls_and_ru_rules() {
    use crate::routing::Path;
    let core = verify().unwrap();
    let ctl = Control::new(0).unwrap();
    let main = Endpoint::parse(&sample_keys()[0]).unwrap();
    let mut s = Settings {
        dns: "77.88.8.1".to_owned(),
        ..Settings::default()
    };
    s.routes.default = Path::Direct;
    s.routes.insert("vpn.example.org", Path::Vpn).unwrap();
    s.routes.insert("direct.example.org", Path::Direct).unwrap();
    let plan = Plan::new(&main, None, &s);
    let cfg = ctl.config(&plan, &s, true, 0);
    let dns_servers = cfg["dns"]["servers"].as_array().unwrap();
    let find_dns = |tag: &str| dns_servers.iter().find(|d| d["tag"] == tag).unwrap();
    let bootstrap = find_dns("bootstrap");
    assert_eq!(bootstrap["type"], "https");
    assert_eq!(bootstrap["tls"]["server_name"], "common.dot.dns.yandex.net");
    assert_eq!(
        bootstrap["tls"]["utls"],
        json!({"enabled":true,"fingerprint":"chrome"})
    );
    let direct_dns = find_dns("direct-dns");
    assert_eq!(direct_dns["type"], "https");
    assert_eq!(direct_dns["server"], "77.88.8.8");
    assert_eq!(
        direct_dns["tls"]["server_name"],
        "common.dot.dns.yandex.net"
    );
    assert_eq!(
        direct_dns["tls"]["utls"],
        json!({"enabled":true,"fingerprint":"chrome"})
    );
    let direct_out = cfg["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "direct")
        .unwrap();
    assert_eq!(direct_out["domain_resolver"], "direct-dns");
    assert!(cfg["dns"].get("independent_cache").is_none());
    let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
    assert!(dns_rules.iter().any(
        |r| r["domain_suffix"] == json!(["direct.example.org"]) && r["server"] == "direct-dns"
    ));
    assert!(dns_rules
        .iter()
        .any(|r| r["domain_suffix"] == json!(["vpn.example.org"]) && r["server"] == "via-vip"));
    assert!(dns_rules
        .iter()
        .any(|r| r["domain_suffix"].as_array().is_some_and(|domains| [
            ".ru",
            ".xn--p1ai",
            ".su",
            "vk.com",
            "steamcontent.com"
        ]
        .iter()
        .all(|domain| domains.contains(&json!(domain))))
            && r["server"] == "direct-dns"));
    let mut check = Process::spawn(&core.path, "check", &cfg).unwrap();
    assert!(check.wait().unwrap());

    // При отключённом DoH прямой DNS использует UDP Яндекс, но не type:"local".
    s.secure_dns = false;
    let plain_cfg = ctl.config(&Plan::new(&main, None, &s), &s, true, 0);
    let plain_direct = plain_cfg["dns"]["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["tag"] == "direct-dns")
        .unwrap();
    assert_eq!(plain_direct["type"], "udp");
    assert_eq!(plain_direct["server"], "77.88.8.8");
    let mut check = Process::spawn(&core.path, "check", &plain_cfg).unwrap();
    assert!(check.wait().unwrap());
}

#[test]
fn tls_vision_preserves_identity_dns_and_probe_policy() {
    let ctl = Control::new(0).unwrap();
    let settings = Settings::default();
    let reserve = local_endpoint(9011);
    let core = verify().unwrap();
    for (server, literal) in [("vpn.example.org", false), ("192.0.2.1", true)] {
        let endpoint = tls_vision(server);
        endpoint.check_security(true).unwrap();
        for backup in [None, Some(&reserve)] {
            let plan = Plan::new(&endpoint, backup, &settings);
            assert!(plan.primary_soft_pair());
            assert!(!plan.supports_interactive());
            assert_eq!(plan.primary_sibling(0), Some(1));
            assert_eq!(plan.primary_sibling(1), Some(0));
            assert_eq!(plan.primary_sibling(2), None);
            assert!(!(0..3).any(|i| plan.uses_fast_probes(i)));
            let cfg = ctl.config(&plan, &settings, true, 1);
            let outputs = cfg["outbounds"].as_array().unwrap();
            let find = |tag: &str| outputs.iter().find(|ob| ob["tag"] == tag).unwrap();
            let vip = find("vip");
            let pair = if backup.is_some() {
                assert_eq!(vip["interrupt_exist_connections"], true);
                assert_eq!(vip["outbounds"], json!(["vip-primary", "link-2"]));
                assert_eq!(vip["default"], "vip-primary");
                find("vip-primary")
            } else {
                vip
            };
            assert_eq!(pair["outbounds"], json!(["link-0", "link-1"]));
            assert_eq!(pair["interrupt_exist_connections"], false);
            assert_eq!(pair["default"], "link-1");
            assert_eq!(cfg["dns"]["servers"][1]["detour"], "vip");
            for (tag, resolver) in [("link-0", "bootstrap"), ("link-1", "direct-dns")] {
                let ob = find(tag);
                assert_eq!(ob["type"], "vless");
                assert_eq!(ob["server"], server);
                assert_eq!(ob["server_port"], 443);
                assert_eq!(ob["flow"], "xtls-rprx-vision");
                assert!(ob["uuid"] == endpoint.outbound["uuid"]);
                assert_eq!(ob["tls"]["enabled"], true);
                assert_eq!(ob["tls"]["server_name"], "www.example.org");
                assert_eq!(ob["tls"]["min_version"], "1.2");
                assert_ne!(ob["tls"]["insecure"], true);
                assert!(ob["tls"]["reality"].is_null());
                if literal {
                    assert!(ob.get("domain_resolver").is_none());
                } else {
                    assert_eq!(ob["domain_resolver"]["server"], resolver);
                }
            }
            assert!(find("link-0")["tls"]["record_fragment"].is_null());
            assert_eq!(find("link-1")["tls"]["record_fragment"], true);
            let mut check = Process::spawn(&core.path, "check", &cfg).unwrap();
            assert!(check.wait().unwrap());
        }
    }
}

#[test]
fn tls_vision_excludes_insecure_legacy_bridge_and_other_profiles() {
    let settings = Settings::default();
    let endpoint = tls_vision("vpn.example.org");
    let other = tls_vision("other.example.org");
    let no_retry = Settings {
        tls_retry: false,
        ..Settings::default()
    };
    assert!(!Plan::new(&endpoint, Some(&other), &no_retry).primary_soft_pair());
    assert!(!Plan::new_with_bridge(&endpoint, None, Some(&other), &settings).primary_soft_pair());
    let mut mixed = Plan::new(&endpoint, None, &settings);
    mixed.0[1] = Plan::new(&other, None, &settings).0.remove(1);
    assert!(!mixed.primary_soft_pair());
    for params in [
        "security=tls",
        "security=none&flow=xtls-rprx-vision",
        "security=tls&flow=xtls-rprx-vision&insecure=1",
        "security=tls&flow=xtls-rprx-vision&type=ws",
    ] {
        let key = format!("vless://{ID}@vpn.example.org:443?{params}");
        let excluded = Endpoint::parse(&key).unwrap();
        let plan = Plan::new(&excluded, None, &settings);
        assert_eq!(plan.0.len(), 2);
        assert!(!plan.primary_soft_pair());
    }
}

#[test]
fn vision_soft_pair_uses_verified_default_without_persisted_selector() {
    let ctl = Control::new(0).unwrap();
    let main = Endpoint::parse(&sample_keys()[0]).unwrap();
    let reserve = local_endpoint(port_available(0).unwrap());
    let s = Settings::default();
    let plan = Plan::new(&main, Some(&reserve), &s);
    assert!(plan.primary_soft_pair());
    assert!(plan.uses_fast_probes(0) && plan.uses_fast_probes(1));
    assert!(!plan.uses_fast_probes(2));
    assert_eq!(plan.primary_sibling(0), Some(1));
    assert_eq!(plan.primary_sibling(1), Some(0));
    assert_eq!(plan.primary_sibling(2), None);
    assert!(!plan.supports_interactive());
    let cfg = ctl.config(&plan, &s, false, 1);
    assert!(cfg["experimental"].get("cache_file").is_none());
    assert_eq!(cfg["dns"]["cache_capacity"], 4096);
    let outs = cfg["outbounds"].as_array().unwrap();
    let primary = outs.iter().find(|o| o["tag"] == "vip-primary").unwrap();
    assert_eq!(primary["default"], "link-1");
    assert_eq!(primary["interrupt_exist_connections"], false);
    assert_eq!(outs[0]["flow"], "xtls-rprx-vision");
    assert_eq!(outs[0]["flow"], outs[1]["flow"]);
    assert_eq!(outs[0]["tls"]["reality"], outs[1]["tls"]["reality"]);
    assert_eq!(outs[0]["tls"]["utls"]["fingerprint"], "chrome");
    assert_eq!(outs[1]["tls"]["utls"]["fingerprint"], "firefox");
    let core = verify().unwrap();
    assert!(Process::spawn(&core.path, "check", &cfg)
        .unwrap()
        .wait()
        .unwrap());
}

#[test]
fn domain_rule_beats_public_ip_rule_in_compiled_config() {
    use crate::routing::Path;
    let core = verify().unwrap();
    let ctl = Control::new(0).unwrap();
    let main = Endpoint::parse(&sample_keys()[0]).unwrap();
    let mut s = Settings::default();
    s.routes.insert("203.0.113.0/24", Path::Direct).unwrap();
    s.routes.insert("10.0.0.0/8", Path::Vpn).unwrap();
    s.routes.insert("special.example.org", Path::Vpn).unwrap();
    let plan = Plan::new(&main, None, &s);
    let cfg = ctl.config(&plan, &s, true, 0);
    let rules = cfg["route"]["rules"].as_array().unwrap();
    let priv_user = rules
        .iter()
        .position(|r| r["ip_cidr"] == json!(["10.0.0.0/8"]) && r["outbound"] == "vip")
        .unwrap();
    let ip_priv = rules
        .iter()
        .position(|r| r["ip_is_private"] == true && r["outbound"] == "direct")
        .unwrap();
    let dom = rules
        .iter()
        .position(|r| {
            r["domain_suffix"] == json!(["special.example.org"]) && r["outbound"] == "vip"
        })
        .unwrap();
    let pub_ip = rules
        .iter()
        .position(|r| r["ip_cidr"] == json!(["203.0.113.0/24"]) && r["outbound"] == "direct")
        .unwrap();
    assert!(priv_user < ip_priv);
    assert!(ip_priv < dom);
    assert!(dom < pub_ip);
    let mut check = Process::spawn(&core.path, "check", &cfg).unwrap();
    assert!(check.wait().unwrap());
}

#[test]
fn real_dns_soa_and_uncached_probe_keep_tun_override() {
    use crate::routing::Path;
    use std::net::UdpSocket;
    let ctl = Control::new(0).unwrap();
    let mut settings = Settings {
        probe: "https://probe.example.org/".into(),
        ..Settings::default()
    };
    settings.routes.default = Path::Direct;
    settings
        .routes
        .insert("probe.example.org", Path::Direct)
        .unwrap();
    settings
        .routes
        .insert("secure.example.org", Path::Vpn)
        .unwrap();
    let key = sample_keys()[0].replace("flow=xtls-rprx-vision", "type=grpc&serviceName=test");
    let main = Endpoint::parse(&key).unwrap();
    let plan = Plan::new(&main, None, &settings);
    let mut cfg = ctl.config(&plan, &settings, true, 0);
    // Воспроизводим именно DNS-правила TUN. Тестовые вход и резолверы
    // слушают только loopback и не используют ни WinDNS, ни внешний сервер.
    let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream.set_read_timeout(Some(D::from_secs(5))).unwrap();
    let port = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    cfg["inbounds"] = json!([{"type":"direct","tag":"vpn-in","listen":"127.0.0.1",
        "listen_port":port,"network":"udp","override_address":"127.0.0.1","override_port":53}]);
    cfg["route"] = json!({"default_domain_resolver":"via-vip","rules":[{"inbound":"vpn-in","action":"hijack-dns"}]});
    cfg["outbounds"] = json!([{"type":"direct","tag":"direct"}]);
    cfg["dns"]["servers"] = json!([
        {"type":"udp","tag":"via-vip","server":"127.0.0.1","server_port":upstream.local_addr().unwrap().port()},
        {"type":"hosts","tag":"local-hosts","predefined":{"localhost":"127.0.0.1"}},
        {"type":"hosts","tag":"direct-dns","predefined":{"probe.example.org":"192.0.2.77"}}
    ]);
    let core = verify().unwrap();
    let mut child = Process::spawn(&core.path, "run", &cfg).unwrap();
    let startup = local_api(D::from_millis(40));
    let end = Instant::now() + D::from_secs(8);
    while !ctl.ready_with(&startup) {
        assert!(
            child.running() && Instant::now() < end,
            "{}",
            child.take_stderr()
        );
        thread::sleep(D::from_millis(25));
    }
    let ask = |kind: u16| {
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(D::from_millis(1500))).unwrap();
        let mut query = vec![0x51, 0x52, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x05probe\x07example\x03org\x00");
        query.extend_from_slice(&kind.to_be_bytes());
        query.extend_from_slice(&[0, 1]);
        client.send_to(&query, ("127.0.0.1", port)).unwrap();
        let mut buf = [0u8; 1024];
        let n = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..2], &query[..2]);
        assert_eq!(buf[3] & 15, 0);
        buf[..n].to_vec()
    };
    for kind in [28, 64, 65] {
        let reply = ask(kind);
        assert_eq!(&reply[6..10], &[0, 0, 0, 1], "нет SOA для типа {kind}");
        assert!(reply
            .windows(8)
            .any(|bytes| bytes == [0, 6, 0, 1, 0, 0, 0, 60]));
    }
    // Запрос с того же имени из TUN обязан следовать прямому правилу.
    assert!(ask(1).ends_with(&[192, 0, 2, 77]));
    let respond = thread::spawn(move || {
        for _ in 0..2 {
            let mut query = [0; 1024];
            let (n, sender) = upstream.recv_from(&mut query).unwrap();
            let mut reply = query[..n].to_vec();
            reply[2] = 0x81;
            reply[3] = 0x80;
            reply[7] = 1;
            assert_eq!(reply[11], 0);
            reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 9, 9, 9, 9]);
            upstream.send_to(&reply, sender).unwrap();
        }
    });
    let cancel = AtomicBool::new(false);
    assert!(ctl.check_dns(&settings, &cancel));
    assert!(ctl.check_dns(&settings, &cancel));
    respond.join().unwrap();
    child.stop();
}
