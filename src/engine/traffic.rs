//! Поток статистики не управляет туннелем. Обрыв самого потока повторяет
//! только подписку, а проверка HTTPS и дочернего процесса идёт независимо.
use super::*;
use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicU32, AtomicU64};

const PULSE_RX_THRESHOLD: u64 = 128;
const PULSE_STALL_TX_THRESHOLD: u64 = 256;
const PULSE_STALL_TICKS: u32 = 2;

/// Лёгкий атомарный пульс трафика: при живом входящем потоке позволяет пропускать
/// лишние активные HTTPS-пробы, а при одностороннем зависании (TX без RX) —
/// будить монитор сразу.
pub(super) struct TrafficPulse {
    origin: Instant,
    last_rx_ms: AtomicU64,
    stall_ticks: AtomicU32,
}

impl TrafficPulse {
    pub(super) fn new() -> Self {
        Self {
            origin: Instant::now(),
            last_rx_ms: AtomicU64::new(0),
            stall_ticks: AtomicU32::new(0),
        }
    }

    pub(super) fn record(&self, down: u64, up: u64) {
        if down >= PULSE_RX_THRESHOLD {
            let elapsed = self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
            self.last_rx_ms.store(elapsed.max(1), Ordering::Release);
            self.stall_ticks.store(0, Ordering::Release);
        } else if up >= PULSE_STALL_TX_THRESHOLD && down == 0 {
            let _ = self
                .stall_ticks
                .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                    Some(v.saturating_add(1))
                });
        } else {
            self.stall_ticks.store(0, Ordering::Release);
        }
    }

    pub(super) fn had_recent_rx(&self, within: D) -> bool {
        let last = self.last_rx_ms.load(Ordering::Acquire);
        if last == 0 {
            return false;
        }
        let now_ms = self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
        now_ms.saturating_sub(last) <= within.as_millis().min(u64::MAX as u128) as u64
    }

    pub(super) fn is_stalled(&self) -> bool {
        self.stall_ticks.load(Ordering::Acquire) >= PULSE_STALL_TICKS
    }

    pub(super) fn clear_stall(&self) {
        self.stall_ticks.store(0, Ordering::Release);
    }
}

#[derive(serde::Deserialize)]
struct Delta {
    down: u64,
    up: u64,
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct ConnMeta {
    network: String,
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct ConnItem {
    id: String,
    upload: u64,
    download: u64,
    chains: Vec<String>,
    metadata: ConnMeta,
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct ConnSnapshot {
    connections: Vec<ConnItem>,
}

fn parse_tcp_vip_connections(reader: impl Read) -> Option<Vec<(String, u64, u64)>> {
    let snapshot: ConnSnapshot = serde_json::from_reader(reader).ok()?;
    let items = snapshot
        .connections
        .into_iter()
        .filter(|c| {
            c.metadata.network.eq_ignore_ascii_case("tcp")
                && c.chains.iter().any(|ch| ch == "vip" || ch == "vip-primary")
        })
        .map(|c| (c.id, c.upload, c.download))
        .collect();
    Some(items)
}

fn next_delta(reader: &mut impl BufRead, line: &mut Vec<u8>) -> Option<Delta> {
    line.clear();
    reader.take(256).read_until(b'\n', line).ok()?;
    if !line.ends_with(b"\n") {
        return None;
    }
    serde_json::from_slice(line).ok()
}

impl Control {
    // У /connections нет режима «только счётчики». Запрашиваем исходные
    // значения один раз на подписку, без сохранения данных о соединениях.
    pub(super) fn stats(&self) -> Option<(u64, u64)> {
        let r = self
            .agent
            .get(&format!("http://127.0.0.1:{}/connections", self.api))
            .set("Authorization", &format!("Bearer {}", self.secret.as_str()))
            .call()
            .ok()?;
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Totals {
            download_total: u64,
            upload_total: u64,
        }
        let reader = BufReader::new(r.into_reader().take(8 * 1024 * 1024));
        let v: Totals = serde_json::from_reader(reader).ok()?;
        Some((v.download_total, v.upload_total))
    }

    pub(super) fn tcp_vip_connections(&self) -> Option<Vec<(String, u64, u64)>> {
        let r = self
            .agent
            .get(&format!("http://127.0.0.1:{}/connections", self.api))
            .set("Authorization", &format!("Bearer {}", self.secret.as_str()))
            .call()
            .ok()?;
        let reader = BufReader::new(r.into_reader().take(8 * 1024 * 1024));
        parse_tcp_vip_connections(reader)
    }

    pub(super) fn close_connection(&self, id: &str) -> bool {
        if id.is_empty()
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return false;
        }
        self.agent
            .delete(&format!("http://127.0.0.1:{}/connections/{id}", self.api))
            .set("Authorization", &format!("Bearer {}", self.secret.as_str()))
            .call()
            .is_ok_and(|r| (200..300).contains(&r.status()))
    }

    #[cfg(test)]
    pub(super) fn watch_traffic(&self, tx: &Sender<Event>, stop: Receiver<()>) {
        self.watch_traffic_with_pulse(tx, stop, None);
    }

    pub(super) fn watch_traffic_with_pulse(
        &self,
        tx: &Sender<Event>,
        stop: Receiver<()>,
        pulse: Option<&TrafficPulse>,
    ) {
        // /traffic присылает одну строку JSON в секунду. Ограничиваем именно
        // время одного чтения, без общего таймаута для долгого соединения.
        let agent = ureq::AgentBuilder::new()
            .try_proxy_from_env(false)
            .redirects(0)
            .timeout_connect(D::from_millis(800))
            .timeout_write(D::from_millis(800))
            .timeout_read(D::from_secs(3))
            .build();
        let url = format!("http://127.0.0.1:{}/traffic", self.api);
        let auth = format!("Bearer {}", self.secret.as_str());
        let running = || matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty));
        let mut line = Vec::with_capacity(64);
        let (mut down, mut up) = (0u64, 0u64);
        while running() {
            if down == 0 && up == 0 {
                if let Some((rx, sent)) = self.stats() {
                    down = rx;
                    up = sent;
                    if tx.send(Event::Traffic(down, up)).is_err() {
                        return;
                    }
                }
            }
            if !running() {
                return;
            }
            if let Ok(r) = agent.get(&url).set("Authorization", &auth).call() {
                let mut reader = BufReader::new(r.into_reader());
                while running() {
                    let Some(delta) = next_delta(&mut reader, &mut line) else {
                        break;
                    };
                    if let Some(p) = pulse {
                        p.record(delta.down, delta.up);
                    }
                    down = down.saturating_add(delta.down);
                    up = up.saturating_add(delta.up);
                    if tx.send(Event::Traffic(down, up)).is_err() {
                        return;
                    }
                }
            }
            if !matches!(
                stop.recv_timeout(D::from_secs(5)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_or_oversized_sample_ends_only_subscription() {
        let mut line = Vec::new();
        for sample in [
            b"".as_slice(),
            b"{\"down\":1,\"up\":2}",
            b"{\"down\":-1,\"up\":2}\n",
            b"{\"down\":42}\n",
            &[b'0'; 1024],
        ] {
            assert!(next_delta(&mut &sample[..], &mut line).is_none());
            assert!(line.len() <= 256);
        }
    }

    #[test]
    fn one_snapshot_and_one_stream_produce_cumulative_totals() {
        for (snapshot, initial) in [
            (
                r#"{"downloadTotal":1234,"uploadTotal":4321,"connections":[]}"#,
                Some((1234, 4321)),
            ),
            ("invalid", None),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let mut ctl = Control::new(0).unwrap();
            ctl.api = listener.local_addr().unwrap().port();
            let (tx, rx) = mpsc::channel();
            let (done, stop) = mpsc::channel();
            let worker = thread::spawn(move || ctl.watch_traffic(&tx, stop));
            let sample = "{\"up\":17,\"down\":57}\n".repeat(10);
            for (endpoint, body) in [("/connections", snapshot), ("/traffic", sample.as_str())] {
                let limit = Instant::now() + D::from_secs(3);
                let mut socket = loop {
                    if let Ok((s, _)) = listener.accept() {
                        break s;
                    }
                    assert!(Instant::now() < limit);
                    thread::sleep(D::from_millis(5));
                };
                socket.set_read_timeout(Some(D::from_secs(2))).unwrap();
                let mut request = BufReader::new(&socket).lines();
                let first = request.next().unwrap().unwrap();
                assert!(first.starts_with(&format!("GET {endpoint} ")));
                let mut authenticated = false;
                for field in request {
                    let name = field.unwrap();
                    if name.is_empty() {
                        break;
                    }
                    authenticated |= name
                        .to_ascii_lowercase()
                        .starts_with("authorization: bearer ");
                }
                assert!(authenticated);
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            let (down, up) = initial.unwrap_or_default();
            for index in u64::from(initial.is_none())..=10 {
                let event = rx.recv_timeout(D::from_secs(2)).unwrap();
                assert!(
                    matches!(event, Event::Traffic(d, u) if d == down + 57 * index && u == up + 17 * index)
                );
            }
            drop(done);
            worker.join().unwrap();
            assert!(listener.accept().is_err());
        }
    }

    #[test]
    fn connections_snapshot_is_not_re_seeded_after_traffic_reconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut ctl = Control::new(0).unwrap();
        ctl.api = port;
        let (tx, rx) = mpsc::channel();
        let (done, stop) = mpsc::channel();
        let worker = thread::spawn(move || ctl.watch_traffic(&tx, stop));
        let mut requests = Vec::new();
        for (expected_path, body) in [
            (
                "/connections",
                r#"{"downloadTotal":100,"uploadTotal":50,"connections":[]}"#,
            ),
            ("/traffic", "{\"up\":5,\"down\":10}\n"),
            ("/traffic", "{\"up\":3,\"down\":7}\n"),
        ] {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(D::from_secs(2))).unwrap();
            let mut reader = BufReader::new(&socket);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let path = line.split_whitespace().nth(1).unwrap_or("").to_owned();
            assert_eq!(path, expected_path);
            requests.push(path);
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
        assert_eq!(requests, ["/connections", "/traffic", "/traffic"]);
        let events: Vec<_> = (0..3)
            .map(|_| rx.recv_timeout(D::from_secs(8)).unwrap())
            .collect();
        assert!(matches!(events[0], Event::Traffic(100, 50)));
        assert!(matches!(events[1], Event::Traffic(110, 55)));
        assert!(matches!(events[2], Event::Traffic(117, 58)));
        drop(done);
        worker.join().unwrap();
    }

    #[test]
    fn traffic_pulse_tracks_rx_stall_and_resets() {
        let pulse = TrafficPulse::new();
        assert!(!pulse.had_recent_rx(D::from_secs(30)));
        assert!(!pulse.is_stalled());

        // Малый RX (< 128) не считается живым входящим трафиком.
        pulse.record(127, 0);
        assert!(!pulse.had_recent_rx(D::from_secs(30)));

        // Полноценный RX обновляет время и сбрасывает счётчик зависания.
        pulse.record(128, 0);
        assert!(pulse.had_recent_rx(D::from_secs(5)));
        assert!(!pulse.is_stalled());

        // Один тик TX без RX ещё не считается зависанием.
        pulse.record(0, 256);
        assert!(!pulse.is_stalled());
        // Простой сбрасывает серию.
        pulse.record(0, 0);
        pulse.record(0, 512);
        assert!(!pulse.is_stalled());
        // Два подряд тика TX >= 256 и RX == 0 включают признак зависания.
        pulse.record(0, 300);
        assert!(pulse.is_stalled());

        pulse.clear_stall();
        assert!(!pulse.is_stalled());

        // Повторное зависание сбрасывается приходом RX.
        pulse.record(0, 400);
        pulse.record(0, 400);
        assert!(pulse.is_stalled());
        pulse.record(200, 0);
        assert!(!pulse.is_stalled());
    }

    #[test]
    fn tcp_vip_connections_filters_and_tolerates_missing_fields() {
        let body = r#"{
            "connections": [
                {"id": "c-1", "upload": 300, "download": 16384, "chains": ["link-0", "vip"], "metadata": {"network": "tcp"}},
                {"id": "c-2", "upload": 500, "download": 15000, "chains": ["vip-primary"], "metadata": {"network": "TCP"}},
                {"id": "c-udp", "upload": 500, "download": 15000, "chains": ["vip"], "metadata": {"network": "udp"}},
                {"id": "c-direct", "upload": 500, "download": 15000, "chains": ["direct"], "metadata": {"network": "tcp"}},
                {"id": "c-missing"}
            ]
        }"#;
        let parsed = parse_tcp_vip_connections(body.as_bytes()).unwrap();
        assert_eq!(
            parsed,
            vec![
                ("c-1".to_owned(), 300, 16384),
                ("c-2".to_owned(), 500, 15000)
            ]
        );
        assert!(parse_tcp_vip_connections(b"{}".as_slice())
            .unwrap()
            .is_empty());
        assert!(parse_tcp_vip_connections(b"not-json".as_slice()).is_none());
    }

    #[test]
    fn close_connection_rejects_unsafe_ids() {
        let mut ctl = Control::new(0).unwrap();
        ctl.api = 0;
        for bad in [
            "",
            "../version",
            "a/b",
            "id?x=1",
            "id with space",
            "id#frag",
        ] {
            assert!(!ctl.close_connection(bad));
        }
    }
}
