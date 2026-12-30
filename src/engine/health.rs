use super::*;
use windows_sys::Win32::{
    System::SystemInformation::GetTickCount,
    UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO},
};

const CONFIRM: D = D::from_secs(3);
const SLOW_MS: u64 = 1200;
const PAIR_TIMEOUT: D = D::from_secs(4);

fn probe_timeout(fast: bool) -> D {
    if fast {
        PAIR_TIMEOUT
    } else {
        D::from_secs(10)
    }
}

fn idle_for_two_minutes(tick: u32, last: u32) -> bool {
    // Оба счётчика 32-битные. При переполнении разность остаётся корректной.
    // Будущая отметка ввода считается активностью, а не долгим простоем.
    (120_000..=i32::MAX as u32).contains(&tick.wrapping_sub(last))
}

fn user_idle() -> bool {
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    unsafe { GetLastInputInfo(&mut info) != 0 && idle_for_two_minutes(GetTickCount(), info.dwTime) }
}

fn jitter() -> u32 {
    getrandom::u32().unwrap_or_default()
}

fn cooldown() -> D {
    D::from_secs(50 + u64::from(jitter() % 21))
}

fn interval(failures: u8, slow: bool, idle: bool, sample: u32) -> D {
    if idle {
        return D::from_secs(120 + u64::from(sample % 121));
    }
    match failures {
        0 if slow => CONFIRM,
        0 => D::from_secs(13 + u64::from(sample % 7)),
        1 => CONFIRM,
        2 => D::from_secs(10),
        3 => D::from_secs(20),
        _ => D::from_secs(30),
    }
}

pub(super) struct Monitor<'a> {
    ctl: &'a Control,
    plan: &'a Plan,
    settings: &'a Settings,
    tx: &'a Sender<Event>,
    cancel: &'a AtomicBool,
    pub(super) next: Instant,
    idle: bool,
    input_check: Instant,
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
        let idle = user_idle();
        Self {
            ctl,
            plan,
            settings,
            tx,
            cancel,
            next: now + interval(0, false, idle, jitter()),
            idle,
            input_check: now + D::from_secs(1),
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
    // Если отдельный канал не работает, DNS остаётся внутри основного VPN.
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
            self.dns_check = Some(Instant::now() + cooldown());
        } else if !self.stopped() {
            if self.ctl.set_dns_path(None).is_err() {
                self.dns_active = true;
                self.dns_check = Some(Instant::now() + CONFIRM);
            } else {
                self.dns_active = false;
                self.dns_check = Some(Instant::now() + cooldown());
            }
        }
    }

    fn candidate(&self, current: usize, slow_ms: Option<u64>) -> Option<(usize, u64)> {
        let url = &self.settings.probe;
        let Some(sibling) = self.plan.primary_sibling(current) else {
            // На назначенный владельцем резерв переходим только при отказе.
            return self
                .ctl
                .choose(self.plan, url, current, true, self.cancel)
                .ok();
        };
        let link = &self.plan.0[sibling];
        let timeout = probe_timeout(self.plan.uses_fast_probes(sibling));
        let probe_res = self.ctl.timed_probe(link, url, self.cancel, timeout);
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
        // Обе линии основного сервера не ответили — пробуем резервный сервер.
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

    fn resume_if_active(&mut self, now: Instant, idle: bool) {
        self.input_check = now + D::from_secs(1);
        if self.idle && !idle {
            self.idle = false;
            // Возврат к ПК не должен оставлять просроченную проверку на минуты.
            self.next = self.next.min(now + CONFIRM);
        }
    }

    // Возвращаем событие подключения только при восстановлении или смене пути.
    // Обычные успехи обновляют показание без сброса таймера и записей в журнал.
    pub fn poll(&mut self, current: usize) -> Option<(usize, u64)> {
        let now = Instant::now();
        if self.stopped() {
            return None;
        }
        if self.idle && now >= self.input_check {
            self.resume_if_active(now, user_idle());
        }
        if now < self.next {
            return None;
        }
        let fast = self.plan.uses_fast_probes(current);
        let timeout = probe_timeout(fast);
        // Короткое ожидание само по себе не повод для ещё одного соединения.
        // Оцениваем только завершённые проверки, без параллельной пробы.
        let result = self.ctl.timed_probe(
            &self.plan.0[current],
            &self.settings.probe,
            self.cancel,
            timeout,
        );
        if self.stopped() {
            return None;
        }
        self.idle = user_idle();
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
                let slow = fast && ms >= SLOW_MS && Instant::now() >= self.compare_after;
                if slow && self.slow {
                    online = self.candidate(current, Some(ms));
                    self.compare_after = Instant::now() + cooldown();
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
                let switched = if self.failures == 1 {
                    None
                } else {
                    self.candidate(current, None)
                };
                if let Some(path) = switched {
                    online = Some(path);
                    self.failures = 0;
                    self.alerted = false;
                    self.compare_after = Instant::now() + cooldown();
                } else if !self.alerted {
                    self.alerted = true;
                    let msg = if self.failures == 1 && !self.idle {
                        "Нет ответа HTTPS. Повторная проверка через 3 с."
                    } else {
                        "Нет ответа HTTPS. Повторная проверка."
                    };
                    let _ = self.tx.send(Event::Alert(msg.into()));
                }
            }
        }
        self.check_api();
        self.next = Instant::now() + interval(self.failures, self.slow, self.idle, jitter());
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
    fn pending_probe_honors_completion_and_cancellation() {
        let cancel = AtomicBool::new(false);
        let trial = |rx| PendingProbe {
            recv: rx,
            started: Instant::now(),
            timeout: D::from_secs(2),
        };
        let (tx, rx) = mpsc::channel();
        tx.send((true, 51)).unwrap();
        let healthy = trial(rx);
        assert_eq!(healthy.wait(&cancel).unwrap(), 51);
        cancel.store(true, Ordering::Release);
        let (_, rx) = mpsc::channel();
        assert!(trial(rx).wait(&cancel).is_err());
    }

    #[test]
    fn idle_intervals_cover_failures_and_active_checks_are_bounded() {
        assert!(!idle_for_two_minutes(120_000, 1));
        assert!(idle_for_two_minutes(120_000, 0));
        assert!(idle_for_two_minutes(10, u32::MAX - 119_990));
        assert!(!idle_for_two_minutes(10, 11));
        for sample in 0..=241 {
            assert!((13..=19).contains(&interval(0, false, false, sample).as_secs()));
            for failures in [0, 1, 2, 3, 4, u8::MAX] {
                for slow in [false, true] {
                    assert!((120..=240).contains(&interval(failures, slow, true, sample).as_secs()));
                }
            }
        }
        assert_eq!(interval(0, true, false, 0), CONFIRM);
        for (failures, delay) in [(1, 3), (2, 10), (3, 20), (4, 30)] {
            assert_eq!(interval(failures, false, false, 0), D::from_secs(delay));
        }
    }

    #[test]
    fn returning_to_pc_resumes_checks_without_tight_loop() {
        let ctl = Control::new(0).unwrap();
        let plan = Plan(vec![]);
        let settings = Settings::default();
        let (tx, _rx) = mpsc::channel();
        let stopped = AtomicBool::new(false);
        let mut monitor = Monitor::new(&ctl, &plan, &settings, false, &tx, &stopped);
        let now = Instant::now();
        let idle_next = now + D::from_secs(171);
        monitor.next = idle_next;
        monitor.idle = true;
        monitor.resume_if_active(now, true);
        assert_eq!(monitor.next, idle_next);
        monitor.resume_if_active(now, false);
        assert_eq!(monitor.next, now + CONFIRM);
        monitor.resume_if_active(now + D::from_secs(1), false);
        assert_eq!(monitor.next, now + CONFIRM);
        assert!(!monitor.idle);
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
        use std::io::{BufRead, BufReader};

        let mut ctl = Control::new(0).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        ctl.api = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(D::from_secs(3))).unwrap();
            // Заголовки и тело PUT могут прийти разными пакетами. Если
            // закрыть сокет с непрочитанным телом, Windows сбросит ответ.
            let mut request = BufReader::new(&socket);
            let mut length = None;
            for line in request.by_ref().lines() {
                let line = line.unwrap();
                if line.is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
            }
            let length = length.expect("В PUT отсутствует размер тела");
            assert!(length <= 4096);
            let mut body = vec![0; length];
            request.read_exact(&mut body).unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"name":"vip"})
            );
            write!(
                socket,
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            socket.shutdown(std::net::Shutdown::Write).unwrap();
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
