use super::*;

const REGULAR: D = D::from_secs(15);
const CONFIRM: D = D::from_secs(3);
const COOLDOWN: D = D::from_secs(60);
const SLOW_MS: u64 = 1200;
const GRPC_TIMEOUT: D = D::from_secs(4);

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
            next: now + REGULAR,
            failures: 0,
            alerted: false,
            api_failures: 0,
            slow: false,
            compare_after: now,
            split_dns: tun && plan.separate_dns(settings),
            dns_active: false,
            dns_check: None,
        }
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
        if Instant::now() < self.next || self.stopped() {
            return None;
        }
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
                    online = self.candidate(current, Some(ms), pending.take());
                    self.compare_after = Instant::now() + COOLDOWN;
                    self.slow = false;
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
        debug_assert!(pending.is_none() || self.failures == 0);
        self.check_api();
        self.next = Instant::now()
            + match self.failures {
                0 if self.slow => CONFIRM,
                0 => REGULAR,
                1 => CONFIRM,
                2 => D::from_secs(10),
                3 => D::from_secs(20),
                _ => D::from_secs(30),
            };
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
}
