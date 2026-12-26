use super::*;

const REGULAR: D = D::from_secs(15);
const CONFIRM: D = D::from_secs(3);
const COOLDOWN: D = D::from_secs(60);
const SLOW_MS: u64 = 1200;

pub(super) struct Monitor<'a> {
    ctl: &'a Control,
    plan: &'a Plan,
    settings: &'a Settings,
    tx: &'a Sender<Event>,
    cancel: &'a AtomicBool,
    next: Instant,
    failures: u8,
    slow: bool,
    compare_after: Instant,
    split_dns: bool,
    dns_check: Option<Instant>,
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
            slow: false,
            compare_after: now,
            split_dns: tun && plan.separate_dns(settings),
            dns_check: None,
        }
    }

    fn stopped(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    // Проверяем A-запись хоста из настроек через сам DNS-клиент ядра.
    // Если отдельный канал не работает, DoH остаётся внутри основного VPN.
    pub fn dns(&mut self, current: usize) {
        if self.split_dns && !self.stopped() {
            let selected = self.ctl.set_dns_path(Some(&self.plan.0[current])).is_ok();
            self.verify_dns(selected);
        }
    }

    fn verify_dns(&mut self, selected: bool) {
        if selected && self.ctl.check_dns(self.settings) {
            self.dns_check = Some(Instant::now() + COOLDOWN);
        } else if !self.stopped() {
            self.dns_check = None;
            if self.ctl.set_dns_path(None).is_err() {
                self.dns_check = Some(Instant::now() + CONFIRM);
            }
        }
    }

    fn candidate(&self, current: usize, slow_ms: Option<u64>) -> Option<(usize, u64)> {
        let url = &self.settings.probe;
        if !self.plan.same_server_grpc() {
            // На назначенный владельцем резерв переходим только при отказе.
            return self
                .ctl
                .choose(self.plan, url, current, true, self.cancel)
                .ok();
        }
        let index = 1 - current;
        let link = &self.plan.0[index];
        let ms = self
            .ctl
            .timed_probe(link, url, self.cancel, D::from_secs(4))
            .ok()?;
        if self.stopped() || slow_ms.is_some_and(|old| !worth_switching(old, ms)) {
            return None;
        }
        self.ctl.select(&link.tag).ok()?;
        Some((index, ms))
    }

    // Возвращаем событие подключения только при восстановлении или смене пути.
    // Обычные успехи обновляют показание без сброса таймера и записей в журнал.
    pub fn poll(&mut self, current: usize) -> Option<(usize, u64)> {
        if Instant::now() < self.next || self.stopped() {
            return None;
        }
        let grpc = self.plan.same_server_grpc();
        let timeout = D::from_secs(if grpc { 4 } else { 10 });
        let result = self.ctl.timed_probe(
            &self.plan.0[current],
            &self.settings.probe,
            self.cancel,
            timeout,
        );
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
                let slow = grpc && ms >= SLOW_MS && Instant::now() >= self.compare_after;
                if slow && self.slow {
                    online = self.candidate(current, Some(ms));
                    self.compare_after = Instant::now() + COOLDOWN;
                    self.slow = false;
                } else {
                    self.slow = slow;
                }
                if online.is_none() && self.dns_check.is_some_and(|t| Instant::now() >= t) {
                    self.verify_dns(true);
                }
            }
            Err(_) => {
                self.slow = false;
                self.failures = self.failures.saturating_add(1);
                if self.failures == 1 {
                    let _ = self.tx.send(Event::Alert(
                        "Нет ответа HTTPS. Повторная проверка через 3 с.".into(),
                    ));
                } else if let Some(path) = self.candidate(current, None) {
                    online = Some(path);
                    self.failures = 0;
                    self.compare_after = Instant::now() + COOLDOWN;
                }
            }
        }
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
    fn slow_path_needs_a_clear_improvement() {
        assert!(worth_switching(1900, 180));
        assert!(!worth_switching(1900, 1000));
        assert!(!worth_switching(6000, 2000));
    }
}
