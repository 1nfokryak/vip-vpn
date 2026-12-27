//! Только ручной замер. Обычный прогон тестов не открывает хранилище владельца.
//! VIP_MEASURE_INTERFACE задаёт физический адаптер для соединения с одним VPS.
use super::*;

const PROBE: &str = "https://www.gstatic.com/generate_204";
const DOWNLOAD: &str = "https://speed.cloudflare.com/__down?bytes=2097152";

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
    let first = start.elapsed().as_millis() as u64;
    let limit = exact_bytes.map_or(16 * 1024 * 1024, |n| n.saturating_add(1));
    let count = std::io::copy(&mut resp.into_reader().take(limit), &mut std::io::sink()).ok()?;
    let elapsed = start.elapsed();
    let ok = match exact_bytes {
        Some(expected) => count == expected,
        None => count > 0,
    };
    ok.then(|| {
        (
            first,
            (count as f64 * 8.0 / elapsed.as_secs_f64() / 1000.0) as u64,
        )
    })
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
    ensure!(endpoint.protocol == "VLESS" && endpoint.server.parse::<std::net::Ipv4Addr>().is_ok());
    let plan = Plan::new(&endpoint, None, &state.settings);
    ensure!(plan.primary_grpc_pair() && state.settings.strict && state.settings.reserve.is_none());
    let (download_url, expected_bytes) = measure_url()?;
    let core = verify()?;
    let ctl = Control::new(0)?;
    let mut cfg = ctl.config(&plan, &state.settings, true, 0, None);
    cfg["inbounds"]
        .as_array_mut()
        .context("Нет входов")?
        .retain(|v| v["tag"] == "health");
    cfg["inbounds"][0]["users"]
        .as_array_mut()
        .context("Нет пользователей")?
        .retain(|u| u["username"] != "app");
    cfg["outbounds"]
        .as_array_mut()
        .context("Нет выходов")?
        .retain(|v| v["type"] == "vless");
    // Сохраняем ровно два варианта исходного профиля, без direct, TUN и DNS хоста.
    let out = cfg["outbounds"].as_array_mut().context("Нет выходов")?;
    out.retain(|v| plan.0.iter().any(|link| link.tag == v["tag"]));
    ensure!(out.len() == 2);
    for item in out {
        ensure!(item["server"] == endpoint.server && item["tls"]["enabled"] == true);
        item["bind_interface"] = json!(interface);
    }
    ensure!(cfg["inbounds"].as_array().is_some_and(|v| v.len() == 1));
    ensure!(
        cfg["inbounds"][0]["listen"] == "127.0.0.1"
            && cfg["inbounds"][0]["users"]
                .as_array()
                .is_some_and(|u| u.len() == 2)
    );
    let rules = cfg["route"]["rules"].as_array_mut().context("Нет правил")?;
    rules.retain(|r| r["inbound"] == "health" && r["auth_user"] != "app");
    ensure!(rules.len() == 3 && rules[2]["action"] == "reject");
    cfg["route"] = json!({"rules":rules, "final":plan.0[0].tag});
    cfg.as_object_mut().context("План")?.remove("dns");
    // Проверяем именно изменённую конфигурацию, которая пойдёт в run.
    let mut check = Process::spawn(&core.path, "check", &cfg)?;
    ensure!(check.wait()?, "Проверка плана замера не прошла.");
    let mut child = Process::spawn(&core.path, "run", &cfg)?;
    let start = Instant::now();
    while !ctl.ready() {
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
            let a = s.spawn(|| sample(0));
            let b = sample(1);
            [a.join().unwrap_or(None), b]
        })
    };
    let warm = pair();
    println!("Прогрев мс {warm:?}");
    ensure!(
        warm.iter().all(Option::is_some),
        "Не удалось проверить оба соединения."
    );
    for _ in 0..7 {
        thread::sleep(D::from_millis(550));
        println!("HTTPS мс {:?}", pair());
    }
    for i in [0, 1, 1, 0] {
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
