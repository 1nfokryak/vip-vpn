//! Только ручной замер. Обычный прогон тестов не открывает хранилище владельца.
//! VIP_MEASURE_INTERFACE задаёт физический адаптер для соединения с одним VPS.
use super::*;

const PROBE: &str = "https://www.gstatic.com/generate_204";
const DOWNLOAD: &str = "https://speed.cloudflare.com/__down?bytes=2097152";

fn transfer_kbps(bytes: u64, elapsed: D) -> Option<u64> {
    (bytes != 0 && !elapsed.is_zero())
        .then(|| (bytes as f64 * 8.0 / elapsed.as_secs_f64() / 1000.0).round() as u64)
}

#[test]
fn throughput_uses_only_payload_time() {
    assert_eq!(transfer_kbps(2_097_152, D::from_millis(500)), Some(33554));
    assert_eq!(transfer_kbps(8, D::ZERO), None);
    assert_eq!(transfer_kbps(0, D::from_millis(1)), None);
}

fn download(proxy: &str, url: &str, exact_bytes: Option<u64>) -> Option<(u64, u64)> {
    let agent = ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .proxy(ureq::Proxy::new(proxy).ok()?)
        .https_only(true)
        .redirects(0)
        .timeout(D::from_secs(12))
        .build();
    let start = Instant::now();
    let resp = agent
        .get(url)
        .set("Accept-Encoding", "identity")
        .call()
        .ok()?;
    if resp.status() != 200 {
        return None;
    }
    let mut body = resp.into_reader();
    // Отделяем установку соединения, TLS и ожидание первого байта тела.
    body.read_exact(&mut [0u8; 1]).ok()?;
    let payload_start = Instant::now();
    let first = payload_start.duration_since(start).as_millis() as u64;
    let limit = exact_bytes.map_or(16 * 1024 * 1024, |n| n.saturating_add(1));
    let bytes = std::io::copy(&mut body.take(limit - 1), &mut std::io::sink()).ok()?;
    let elapsed = payload_start.elapsed();
    let count = bytes + 1;
    let ok = match exact_bytes {
        Some(expected) => count == expected,
        None => count > 0,
    };
    ok.then_some((first, transfer_kbps(bytes, elapsed)?))
}

fn measure_url() -> Result<(String, Option<u64>)> {
    match std::env::var("VIP_MEASURE_URL") {
        Ok(custom) if !custom.trim().is_empty() => {
            let trimmed = custom.trim().to_owned();
            ensure!(
                trimmed.starts_with("https://"),
                "VIP_MEASURE_URL должен использовать HTTPS."
            );
            Ok((trimmed, None))
        }
        _ => Ok((DOWNLOAD.to_owned(), Some(2_097_152))),
    }
}

#[test]
#[ignore = "Только вручную с VIP_MEASURE_INTERFACE. Загрузка 8 МиБ через отдельное ядро."]
fn isolated_link_measurement() -> Result<()> {
    let Ok(interface) = std::env::var("VIP_MEASURE_INTERFACE") else {
        eprintln!("Замер пропущен. Физический интерфейс не задан.");
        return Ok(());
    };
    ensure!(!interface.trim().is_empty() && !interface.eq_ignore_ascii_case("VIP-VPN"));
    let state = crate::store::State::load()?;
    let profile = state.current().context("Выберите профиль.")?;
    let endpoint = Endpoint::parse(&profile.key)?;
    endpoint.check_security(true)?;
    ensure!(
        matches!(endpoint.outbound["type"].as_str(), Some("vless" | "anytls"))
            && endpoint.server.parse::<std::net::Ipv4Addr>().is_ok()
    );
    let plan = Plan::new(&endpoint, None, &state.settings);
    ensure!(
        (1..=2).contains(&plan.0.len()) && state.settings.strict && state.settings.bridge.is_none()
    );
    let (download_url, expected_bytes) = measure_url()?;
    // При активной защите разрешён только проверенный EXE из каталога
    // клиента. Запускаем отдельный процесс с тем же закреплённым хешем.
    let installed = crate::store::app_dir()?
        .join("core")
        .join(&HASH[..16])
        .join("sing-box.exe");
    let core = if installed.is_file() {
        open_verified(&installed)?.context("Установленное ядро не прошло проверку SHA-256.")?
    } else {
        verify()?
    };
    let ctl = Control::new(0)?;
    let mut cfg = ctl.config(&plan, &state.settings, false, 0);
    cfg["inbounds"]
        .as_array_mut()
        .context("Нет входов")?
        .retain(|v| v["tag"] == "health");
    cfg["inbounds"][0]["users"]
        .as_array_mut()
        .context("Нет пользователей")?
        .retain(|u| u["username"] != "app");
    // Только текущий сервер и его варианты, без direct, резерва, TUN и DNS хоста.
    let out = cfg["outbounds"].as_array_mut().context("Нет выходов")?;
    out.retain(|v| plan.0.iter().any(|link| link.tag == v["tag"]));
    ensure!(out.len() == plan.0.len());
    for item in out {
        ensure!(
            item["server"] == endpoint.server
                && item["type"] == endpoint.outbound["type"]
                && item["tls"]["enabled"] == true
                && item["detour"].is_null()
        );
        item["bind_interface"] = json!(interface);
    }
    ensure!(cfg["inbounds"].as_array().is_some_and(|v| v.len() == 1));
    ensure!(
        cfg["inbounds"][0]["listen"] == "127.0.0.1"
            && cfg["inbounds"][0]["users"]
                .as_array()
                .is_some_and(|u| u.len() == plan.0.len())
    );
    let rules = cfg["route"]["rules"].as_array_mut().context("Нет правил")?;
    rules.retain(|r| r["inbound"] == "health" && r["auth_user"] != "app");
    ensure!(rules.len() == plan.0.len() + 1 && rules[plan.0.len()]["action"] == "reject");
    cfg["route"] = json!({"rules":rules, "final":plan.0[0].tag});
    if std::env::var("VIP_MEASURE_DNS").as_deref() == Ok("1") {
        ensure!(
            state.settings.secure_dns && state.settings.dns == "9.9.9.9",
            "Сравнение доступно для профиля с защищённым Quad9."
        );
        return compare_dns(&core.path, &plan.0[0].tag, &cfg, &state.settings);
    }
    cfg.as_object_mut().context("План")?.remove("dns");
    // Проверяем именно изменённую конфигурацию, которая пойдёт в run.
    let mut check = Process::spawn(&core.path, "check", &cfg)?;
    ensure!(check.wait()?, "Проверка плана замера не прошла.");
    let mut child = Process::spawn(&core.path, "run", &cfg)?;
    let start = Instant::now();
    let startup = local_api(D::from_millis(45));
    while !ctl.ready_with(&startup) {
        ensure!(
            child.running() && start.elapsed() < D::from_secs(6),
            "Ядро не готово."
        );
        thread::sleep(D::from_millis(40));
    }
    let cancel = AtomicBool::new(false);
    let sample = |i: usize| {
        ctl.timed_probe(&plan.0[i], PROBE, &cancel, D::from_secs(4))
            .ok()
    };
    let pair = || {
        thread::scope(|s| {
            let second = (plan.0.len() == 2).then(|| s.spawn(|| sample(1)));
            let mut values = vec![sample(0)];
            if let Some(task) = second {
                values.push(task.join().unwrap_or(None));
            }
            values
        })
    };
    let warm = pair();
    println!("Прогрев мс {warm:?}");
    ensure!(
        warm.iter().all(Option::is_some),
        "Не удалось проверить все варианты."
    );
    for _ in 0..7 {
        thread::sleep(D::from_millis(550));
        println!("HTTPS мс {:?}", pair());
    }
    for i in [0, plan.0.len() - 1, plan.0.len() - 1, 0] {
        thread::sleep(D::from_secs(2));
        let proxy = Zeroizing::new(format!(
            "http://{}:{}@127.0.0.1:{}",
            plan.0[i].tag,
            ctl.probe_token.as_str(),
            ctl.health
        ));
        let (load, probes) = thread::scope(|s| {
            let task = s.spawn(|| download(&proxy, &download_url, expected_bytes));
            thread::sleep(D::from_millis(100));
            let probes = pair();
            (task.join().unwrap_or(None), probes)
        });
        println!("Канал {i}, (первый байт мс, кбит/с) {load:?}, HTTPS мс {probes:?}");
        ensure!(load.is_some(), "Загрузка прервана, проба остановлена.");
    }
    child.stop();
    Ok(())
}

// Изменяем только протокол внутри изолированного клиента. Оба варианта
// используют тот же VPS, запрос и сертификат. У ядра нет прямого выхода.
fn compare_dns(core: &Path, link: &str, config: &Value, settings: &Settings) -> Result<()> {
    let cancel = AtomicBool::new(false);
    for kind in ["https", "tls", "tls", "https"] {
        let ctl = Control::new(0)?;
        let mut cfg = config.clone();
        let mut dns = cfg["dns"]["servers"][1].clone();
        ensure!(dns["type"] == "https" && dns["tag"] == "via-vip" && dns["server"] == "9.9.9.9");
        if kind == "tls" {
            dns["type"] = json!("tls");
            dns["server_port"] = json!(853);
            dns.as_object_mut().unwrap().remove("path");
        }
        dns["detour"] = json!(link);
        cfg["dns"] =
            json!({"servers":[dns],"final":"via-vip","strategy":"ipv4_only","disable_cache":true});
        cfg["experimental"]["clash_api"]["external_controller"] =
            json!(format!("127.0.0.1:{}", ctl.api));
        cfg["experimental"]["clash_api"]["secret"] = json!(ctl.secret.as_str());
        // Не принимаем трафик приложений во время DNS-замера.
        cfg["inbounds"] = json!([]);
        cfg["route"] = json!({"final":link,"default_domain_resolver":"via-vip"});
        ensure!(
            Process::spawn(core, "check", &cfg)?.wait()?,
            "Ядро отклонило конфигурацию проверки DNS."
        );
        let mut proc = Process::spawn(core, "run", &cfg)?;
        let deadline = Instant::now() + D::from_secs(8);
        let startup = local_api(D::from_millis(45));
        while !ctl.ready_with(&startup) {
            ensure!(
                proc.running() && Instant::now() < deadline,
                "Не удалось запустить замер DNS."
            );
            thread::sleep(D::from_millis(40));
        }
        let mut times = vec![];
        for _ in 0..9 {
            let start = Instant::now();
            let ok = ctl.check_dns(settings, &cancel);
            times.push(ok.then(|| start.elapsed().as_millis()));
            if !ok {
                break;
            }
            thread::sleep(D::from_millis(125));
        }
        println!("DNS {kind}, мс {times:?}");
        proc.stop();
    }
    Ok(())
}
