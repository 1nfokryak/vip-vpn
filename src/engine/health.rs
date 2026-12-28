use super::*;
use std::collections::{HashMap, HashSet};

const CONFIRM: D = D::from_secs(3);
const COOLDOWN: D = D::from_secs(60);
const SLOW_MS: u64 = 1200;
const GRPC_TIMEOUT: D = D::from_secs(4);
// Джиттер укладывается в бюджет ожидания tools/reserve.py (32 с + 10 с < 50 с).
const IDLE_MIN_MS: u64 = 18_000;
const IDLE_MAX_MS: u64 = 32_000;
const IDLE_FALLBACK_MS: u64 = 22_000;
const PASSIVE_RECHECK: D = D::from_secs(5);
const ACTIVE_RX_WINDOW: D = D::from_secs(30);
const STALL_COOLDOWN: D = D::from_secs(10);
const FREEZE_SCAN_INTERVAL: D = D::from_secs(4);
const FREEZE_MIN_BYTES: u64 = 10_240;
const FREEZE_MAX_BYTES: u64 = 26_624;
const FREEZE_MIN_UPLOAD: u64 = 200;
const FREEZE_STUCK_FOR: D = D::from_secs(3);
const FREEZE_MAX_AGE: D = D::from_secs(30);
const FREEZE_MIN_FLOWS: usize = 2;

fn next_idle_delay() -> D {
    let mut buf = [0u8; 8];
    let ms = if getrandom::fill(&mut buf).is_ok() {
        let span = IDLE_MAX_MS - IDLE_MIN_MS + 1;
        IDLE_MIN_MS + (u64::from_le_bytes(buf) % span)
    } else {
        IDLE_FALLBACK_MS
    };
    D::from_millis(ms)
}

fn update_freeze_tracker(
    tracker: &mut HashMap<String, (u64, Instant, Instant)>,
    conns: &[(String, u64, u64)],
    now: Instant,
) -> Vec<String> {
    let mut active = HashSet::new();
    for (id, upload, download) in conns {
        if *upload >= FREEZE_MIN_UPLOAD && (FREEZE_MIN_BYTES..=FREEZE_MAX_BYTES).contains(download)
        {
            active.insert(id.as_str());
            match tracker.get_mut(id) {
                Some((prev_down, stuck_since, _first_seen)) => {
                    if *prev_down != *download {
                        *prev_down = *download;
                        *stuck_since = now;
                    }
                }
                None => {
                    tracker.insert(id.clone(), (*download, now, now));
                }
            }
        }
    }
    tracker.retain(|id, _| active.contains(id.as_str()));
    let stuck: Vec<String> = tracker
        .iter()
        .filter(|(_, (_, stuck_since, first_seen))| {
            now.duration_since(*stuck_since) >= FREEZE_STUCK_FOR
                && now.duration_since(*first_seen) < FREEZE_MAX_AGE
        })
        .map(|(id, _)| id.clone())
        .collect();
    if stuck.len() >= FREEZE_MIN_FLOWS {
        stuck
    } else {
        Vec::new()
    }
}

pub(super) struct Monitor<'a> {
    ctl: &'a Control,
    plan: &'a Plan,
    settings: &'a Settings,
    tx: &'a Sender<Event>,
    cancel: &'a AtomicBool,
    pub(super) next: Instant,
    pub(super) failures: u8,
    pub(super) alerted: bool,
    api_failures: u8,
    pub(super) slow: bool,
    pub(super) compare_after: Instant,
    pub(super) split_dns: bool,
    pub(super) dns_active: bool,
    pub(super) dns_check: Option<Instant>,
    pulse: Option<Arc<traffic::TrafficPulse>>,
    last_stall_probe: Option<Instant>,
    last_freeze_scan: Instant,
    freeze_tracker: HashMap<String, (u64, Instant, Instant)>,
}

impl<'a> Monitor<'a> {
    pub fn new(
        ctl: &'a Control,
        plan: &'a Plan,
        settings: &'a Settings,
        tun: bool,
        tx: &'a Sender<Event>,
        cancel: &'a AtomicBool,
    ) -> Self {
        let now = Instant::now();
        Self {
            ctl,
            plan,
            settings,
            tx,
            cancel,
            next: now + next_idle_delay(),
            failures: 0,
            alerted: false,
            api_failures: 0,
            slow: false,
            compare_after: now,
            split_dns: tun && plan.separate_dns(settings),
            dns_active: false,
            dns_check: None,
            pulse: None,
            last_stall_probe: None,
            last_freeze_scan: now,
            freeze_tracker: HashMap::new(),
        }
    }

    pub(super) fn set_pulse(&mut self, pulse: Arc<traffic::TrafficPulse>) {
        self.pulse = Some(pulse);
    }

    fn clamp_next(&mut self, candidate: Instant) {
        self.next = self
            .dns_check
            .map_or(candidate, |dns_t| candidate.min(dns_t));
    }

    fn stopped(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    // Зависание проверяем сразу после первого тайм-аута HTTPS. При живом API
    // ядра или успешном HTTPS оставляем процесс и все соединения на месте.
    fn check_api(&mut self) {
        if self.failures == 0 || self.stopped() || self.ctl.ready() {
            self.api_failures = 0;
        } else {
            self.api_failures = self.api_failures.saturating_add(1);
        }
    }

    pub fn unresponsive(&self) -> bool {
        self.api_failures >= 2
    }

    // Проверяем A-запись хоста из настроек через сам DNS-клиент ядра.
    // Если отдельный канал не работает, DoH остаётся внутри основного VPN.
    pub fn dns(&mut self, current: usize) {
        if self.split_dns && !self.stopped() {
            let link = self.plan.0.get(current);
            if link.is_some_and(Plan::is_interactive) {
                let selected = self.ctl.set_dns_path(link).is_ok();
                self.verify_dns(selected);
            } else if self.ctl.set_dns_path(None).is_err() {
                self.dns_active = true;
                self.dns_check = Some(Instant::now() + CONFIRM);
            } else {
                self.dns_active = false;
                self.dns_check = None;
            }
        }
    }

    fn verify_dns(&mut self, selected: bool) {
        if selected && self.ctl.check_dns(self.settings, self.cancel) {
            self.dns_active = true;
            self.dns_check = Some(Instant::now() + COOLDOWN);
        } else if !self.stopped() {
            if self.ctl.set_dns_path(None).is_err() {
                self.dns_active = true;
                self.dns_check = Some(Instant::now() + CONFIRM);
            } else {
                self.dns_active = false;
                self.dns_check = Some(Instant::now() + COOLDOWN);
            }
        }
    }

    fn candidate(
        &self,
        current: usize,
        slow_ms: Option<u64>,
        pending: Option<PendingProbe>,
    ) -> Option<(usize, u64)> {
        let url = &self.settings.probe;
        let Some(sibling) = self.plan.primary_sibling(current) else {
            // На назначенный владельцем резерв переходим только при отказе.
            return self
                .ctl
                .choose(self.plan, url, current, true, self.cancel)
                .ok();
        };
        let link = &self.plan.0[sibling];
        let probe_res = pending
            .unwrap_or_else(|| self.ctl.start_probe(link, url, GRPC_TIMEOUT))
            .wait(self.cancel);
        if self.stopped() {
            return None;
        }
        if let Ok(ms) = probe_res {
            if slow_ms.is_some_and(|old| !worth_switching(old, ms)) {
                return None;
            }
            self.ctl
                .select_link(self.plan, sibling, Some(current))
                .ok()?;
            return Some((sibling, ms));
        }
        // На медленный ответ никогда не уводим трафик на резервный сервер.
        if slow_ms.is_some() {
            return None;
        }
        // Обе линии основного gRPC-сервера не ответили — пробуем резервный сервер.
        self.ctl
            .choose_excluding(
                self.plan,
                url,
                current,
                true,
                &[current, sibling],
                self.cancel,
            )
            .ok()
    }

    // Возвращаем событие подключения только при восстановлении или смене пути.
    // Обычные успехи обновляют показание без сброса таймера и записей в журнал.
    pub fn poll(&mut self, current: usize) -> Option<(usize, u64)> {
        if self.stopped() {
            return None;
        }
        let now = Instant::now();
        // 1. Быстрое пробуждение при одностороннем зависании (TX есть, RX нет).
        let stall_triggered = self.pulse.as_ref().is_some_and(|p| {
            p.is_stalled()
                && self
                    .last_stall_probe
                    .is_none_or(|t| now.duration_since(t) >= STALL_COOLDOWN)
        });
        if stall_triggered {
            if let Some(p) = &self.pulse {
                p.clear_stall();
            }
            self.last_stall_probe = Some(now);
        }

        // 2. Пассивное обнаружение зависания нескольких TCP-потоков на 16 КБ.
        if self.failures == 0
            && !stall_triggered
            && now.duration_since(self.last_freeze_scan) >= FREEZE_SCAN_INTERVAL
            && self
                .pulse
                .as_ref()
                .is_some_and(|p| p.had_recent_rx(ACTIVE_RX_WINDOW) || p.is_stalled())
        {
            self.last_freeze_scan = now;
            if let Some(conns) = self.ctl.tcp_vip_connections() {
                let stuck = update_freeze_tracker(&mut self.freeze_tracker, &conns, now);
                if !stuck.is_empty() {
                    let _ = self.tx.send(Event::Alert(
                        "Обнаружено зависание потоков (16 КБ). Переключение канала…".into(),
                    ));
                    let switched = self.candidate(current, None, None);
                    for id in &stuck {
                        self.ctl.close_connection(id);
                    }
                    self.freeze_tracker.clear();
                    if let Some(path) = switched {
                        let done = Instant::now();
                        self.failures = 0;
                        self.alerted = false;
                        self.slow = false;
                        self.compare_after = done + COOLDOWN;
                        self.clamp_next(done + next_idle_delay());
                        return Some(path);
                    }
                }
            }
        }

        // 3. Обычный дедлайн следующей проверки.
        if !stall_triggered && now < self.next {
            return None;
        }

        // 4. При живом входящем трафике пропускаем активную HTTPS-пробу.
        if self.failures == 0
            && !self.slow
            && !stall_triggered
            && self
                .pulse
                .as_ref()
                .is_some_and(|p| p.had_recent_rx(ACTIVE_RX_WINDOW))
        {
            if self.dns_check.is_some_and(|t| now >= t) {
                if self.dns_active {
                    self.verify_dns(true);
                } else {
                    self.dns(current);
                }
            }
            self.clamp_next(Instant::now() + PASSIVE_RECHECK);
            return None;
        }

        // 5. Активная проверка HTTPS.
        let sibling = self.plan.primary_sibling(current);
        let grpc = sibling.is_some();
        let timeout = if grpc { GRPC_TIMEOUT } else { D::from_secs(10) };
        let start = |index: usize| {
            self.ctl
                .start_probe(&self.plan.0[index], &self.settings.probe, timeout)
        };
        let mut pending = None;
        let active = start(current);
        let can_speculate =
            grpc && ((self.slow && Instant::now() >= self.compare_after) || self.failures > 0);
        let result = if let (true, Some(alt)) = (can_speculate, sibling) {
            // Только при повторной затяжной проверке. Пока ждём основной путь,
            // проверяем второе соединение с тем же сервером. Маршрут не меняем
            // до подтверждения обеих проб. Отдельный резерв здесь не участвует.
            active.wait_with(self.cancel, D::from_millis(SLOW_MS), || {
                pending = Some(start(alt));
            })
        } else {
            active.wait(self.cancel)
        };
        if self.stopped() {
            return None;
        }
        let mut online = None;
        match result {
            Ok(ms) => {
                if self.failures > 0 {
                    online = Some((current, ms));
                } else {
                    let _ = self.tx.send(Event::Latency(ms));
                }
                self.failures = 0;
                self.alerted = false;
                let slow = grpc && ms >= SLOW_MS && Instant::now() >= self.compare_after;
                if slow && self.slow {
                    if let Some(switched) = self.candidate(current, Some(ms), pending.take()) {
                        online = Some(switched);
                    }
                    self.compare_after = Instant::now() + COOLDOWN;
                    self.slow = false;
                } else if let Some(speculative) = pending.take() {
                    // Восстановление после сбоя прошло медленно, но параллельная
                    // проба второго пути уже запущена — используем её сразу.
                    if let Some(switched) = self.candidate(current, Some(ms), Some(speculative)) {
                        online = Some(switched);
                        self.compare_after = Instant::now() + COOLDOWN;
                        self.slow = false;
                    } else {
                        self.slow = slow;
                    }
                } else {
                    self.slow = slow;
                }
                if online.is_none() && self.dns_check.is_some_and(|t| Instant::now() >= t) {
                    if self.dns_active {
                        self.verify_dns(true);
                    } else {
                        self.dns(current);
                    }
                }
            }
            Err(_) => {
                self.slow = false;
                self.failures = self.failures.saturating_add(1);
                let speculative = pending.take();
                let switched = if self.failures == 1 && speculative.is_none() {
                    None
                } else {
                    self.candidate(current, None, speculative)
                };
                if let Some(path) = switched {
                    online = Some(path);
                    self.failures = 0;
                    self.alerted = false;
                    self.compare_after = Instant::now() + COOLDOWN;
                } else if !self.alerted {
                    self.alerted = true;
                    let msg = if self.failures == 1 {
                        "Нет ответа HTTPS. Повторная проверка через 3 с."
                    } else {
                        "Нет ответа HTTPS. Повторная проверка."
                    };
                    let _ = self.tx.send(Event::Alert(msg.into()));
                }
            }
        }
        // Гарантируем, что спекулятивная проба не останется незадействованной.
        debug_assert!(pending.is_none());
        self.check_api();
        let interval = match self.failures {
            0 if self.slow => CONFIRM,
            0 => next_idle_delay(),
            1 => CONFIRM,
            2 => D::from_secs(10),
            3 => D::from_secs(20),
            _ => D::from_secs(30),
        };
        self.clamp_next(Instant::now() + interval);
        online
    }
}

fn worth_switching(old: u64, new: u64) -> bool {
    new < SLOW_MS && new <= old / 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_probe_is_lazy_and_can_finish_before_a_slow_primary() {
        let cancel = AtomicBool::new(false);
        let trial = |rx| PendingProbe {
            recv: rx,
            started: Instant::now(),
            timeout: D::from_secs(2),
        };
        let (tx, rx) = mpsc::channel();
        tx.send((true, 51)).unwrap();
        let healthy = trial(rx);
        assert_eq!(
            healthy
                .wait_with(&cancel, D::from_millis(10), || panic!("лишняя проба"))
                .unwrap(),
            51
        );

        // Канал имитирует подтверждение задержки. Резервный замер завершается
        // до получения основного. Единственное решение принимается после обоих.
        let (tx, rx) = mpsc::channel();
        let slow = trial(rx);
        let mut pending = None;
        let current = slow
            .wait_with(&cancel, D::from_millis(15), || {
                let (alt_tx, alt_rx) = mpsc::channel();
                pending = Some(trial(alt_rx));
                alt_tx.send((true, 180)).unwrap();
                tx.send((true, 2400)).unwrap();
            })
            .unwrap();
        let alternative = pending.unwrap().wait(&cancel).unwrap();
        assert!(worth_switching(current, alternative));
        cancel.store(true, Ordering::Release);
        let (_, rx) = mpsc::channel();
        assert!(trial(rx)
            .wait_with(&cancel, D::ZERO, || panic!("проба отменена"))
            .is_err());
    }

    #[test]
    fn slow_path_needs_a_clear_improvement() {
        assert!(worth_switching(1900, 180));
        assert!(!worth_switching(1900, 1000));
        assert!(!worth_switching(6000, 2000));
    }

    #[test]
    fn restart_requires_repeated_https_and_api_failures() {
        let mut ctl = Control::new(0).unwrap();
        // Недоступный служебный порт без обращения к работающему ядру.
        ctl.api = 0;
        let plan = Plan(vec![]);
        let settings = Settings::default();
        let (tx, _rx) = mpsc::channel();
        let stopped = AtomicBool::new(false);
        let mut monitor = Monitor::new(&ctl, &plan, &settings, false, &tx, &stopped);
        for failures in [0, 0, 1, 0, 1] {
            monitor.failures = failures;
            monitor.check_api();
            assert!(!monitor.unresponsive());
        }
        // Два подряд отказа /version после тайм-аута HTTPS вызывают перезапуск.
        monitor.failures = 2;
        monitor.check_api();
        assert!(monitor.unresponsive());
        monitor.failures = 0;
        monitor.check_api();
        assert!(!monitor.unresponsive());
    }

    #[test]
    fn dns_fallback_reschedules_cooldown() {
        let mut ctl = Control::new(0).unwrap();
        ctl.api = 0;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        ctl.api = port;
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let _ = socket.set_read_timeout(Some(D::from_secs(3)));
            let mut req = Vec::new();
            let mut chunk = [0u8; 1024];
            let header_end = loop {
                let n = socket.read(&mut chunk).unwrap_or(0);
                if n == 0 {
                    break None;
                }
                req.extend_from_slice(&chunk[..n]);
                if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos + 4);
                }
            };
            if let Some(end) = header_end {
                let headers = String::from_utf8_lossy(&req[..end]).to_ascii_lowercase();
                let content_len = headers
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                while req.len() < end + content_len {
                    let n = socket.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req.extend_from_slice(&chunk[..n]);
                }
            }
            let _ = write!(
                socket,
                "HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            );
            let _ = socket.flush();
            let _ = socket.shutdown(std::net::Shutdown::Write);
        });
        let plan = Plan(vec![]);
        let settings = Settings::default();
        let (tx, _rx) = mpsc::channel();
        let stopped = AtomicBool::new(false);
        let mut monitor = Monitor::new(&ctl, &plan, &settings, false, &tx, &stopped);
        monitor.dns_active = true;
        monitor.verify_dns(false);
        server.join().unwrap();
        assert!(!monitor.dns_active);
        let next = monitor.dns_check.expect("fallback must reschedule check");
        assert!(next > Instant::now() + D::from_secs(30));
    }

    #[test]
    fn idle_delay_is_jittered_within_reserve_budget() {
        let min = D::from_millis(IDLE_MIN_MS);
        let max = D::from_millis(IDLE_MAX_MS);
        let samples: Vec<D> = (0..20).map(|_| next_idle_delay()).collect();
        for d in &samples {
            assert!(*d >= min && *d <= max, "delay out of range: {d:?}");
        }
        assert!(
            samples.windows(2).any(|w| w[0] != w[1]),
            "expected jittered idle delays to vary"
        );
    }

    #[test]
    fn freeze_tracker_detects_two_stuck_flows_and_ignores_single_or_long_poll() {
        let t0 = Instant::now();
        let mut tracker = HashMap::new();
        let two_flows = vec![
            ("f1".to_owned(), 300, 16_384),
            ("f2".to_owned(), 400, 15_000),
            ("small".to_owned(), 50, 16_384),
            ("big".to_owned(), 500, 40_000),
        ];

        // Первое наблюдение — ещё рано.
        assert!(update_freeze_tracker(&mut tracker, &two_flows, t0).is_empty());
        assert_eq!(tracker.len(), 2);

        // Один зависший поток игнорируется.
        let one_flow = vec![("f1".to_owned(), 300, 16_384)];
        assert!(update_freeze_tracker(&mut tracker, &one_flow, t0 + D::from_secs(4)).is_empty());

        // Два зависших потока >= 3 с и < 30 с — срабатывает детектор.
        let mut tracker = HashMap::new();
        assert!(update_freeze_tracker(&mut tracker, &two_flows, t0).is_empty());
        let mut stuck = update_freeze_tracker(&mut tracker, &two_flows, t0 + D::from_secs(3));
        stuck.sort();
        assert_eq!(stuck, vec!["f1".to_owned(), "f2".to_owned()]);

        // Изменение download сбрасывает отсчёт stuck_since, но сохраняет first_seen.
        let moved = vec![
            ("f1".to_owned(), 300, 16_500),
            ("f2".to_owned(), 400, 15_000),
        ];
        assert!(update_freeze_tracker(&mut tracker, &moved, t0 + D::from_secs(4)).is_empty());

        // Потоки старше FREEZE_MAX_AGE (long-poll) игнорируются.
        assert!(update_freeze_tracker(&mut tracker, &moved, t0 + D::from_secs(31)).is_empty());
    }

    #[test]
    fn clamp_next_honors_earlier_dns_retry() {
        let mut ctl = Control::new(0).unwrap();
        ctl.api = 0;
        let plan = Plan(vec![]);
        let settings = Settings::default();
        let (tx, _rx) = mpsc::channel();
        let stopped = AtomicBool::new(false);
        let mut monitor = Monitor::new(&ctl, &plan, &settings, false, &tx, &stopped);

        let now = Instant::now();
        let dns_retry = now + CONFIRM;
        let regular = now + D::from_secs(25);
        monitor.dns_check = Some(dns_retry);
        monitor.clamp_next(regular);
        assert_eq!(monitor.next, dns_retry);

        let earlier = now + D::from_secs(1);
        monitor.clamp_next(earlier);
        assert_eq!(monitor.next, earlier);
    }

    #[test]
    fn traffic_pulse_skips_active_probe_and_stall_wakes_immediately() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let health_port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let mut ctl = Control::new(0).unwrap();
        ctl.api = 0;
        ctl.health = health_port;
        let ep = Endpoint::parse("ss://aes-128-gcm:loopback-only@127.0.0.1:1").unwrap();
        let settings = Settings::default();
        let plan = Plan::new(&ep, None, &settings);
        let (tx, rx) = mpsc::channel();
        let stopped = AtomicBool::new(false);
        let pulse = Arc::new(traffic::TrafficPulse::new());
        let mut monitor = Monitor::new(&ctl, &plan, &settings, false, &tx, &stopped);
        monitor.set_pulse(pulse.clone());

        // Живой RX пропускает активную HTTPS-пробу даже после наступления next.
        pulse.record(1024, 0);
        monitor.next = Instant::now() - D::from_secs(1);
        let before = Instant::now();
        assert!(monitor.poll(0).is_none());
        assert_eq!(monitor.failures, 0);
        assert!(monitor.next >= before + PASSIVE_RECHECK - D::from_millis(50));
        assert!(listener.accept().is_err());

        // Два тика TX без RX будят монитор немедленно даже при next в будущем.
        pulse.record(0, 512);
        pulse.record(0, 512);
        let proxy_hit = std::sync::Arc::new(AtomicBool::new(false));
        let hit_flag = proxy_hit.clone();
        let proxy_server = thread::spawn(move || {
            let deadline = Instant::now() + D::from_secs(3);
            while Instant::now() < deadline {
                if let Ok((s, _)) = listener.accept() {
                    hit_flag.store(true, Ordering::Release);
                    let _ = s.shutdown(std::net::Shutdown::Both);
                    break;
                }
                thread::sleep(D::from_millis(5));
            }
        });
        assert!(monitor.poll(0).is_none());
        proxy_server.join().unwrap();
        assert!(proxy_hit.load(Ordering::Acquire));
        assert!(!pulse.is_stalled());
        assert_eq!(monitor.failures, 1);
        assert!(matches!(rx.try_recv(), Ok(Event::Alert(_))));
        assert!(monitor.next <= Instant::now() + CONFIRM + D::from_millis(200));
    }
}
