//! Поток статистики не управляет туннелем. Обрыв самого потока повторяет
//! только подписку, а проверка HTTPS и дочернего процесса идёт независимо.
use super::*;
use std::io::{BufRead, BufReader};

#[derive(serde::Deserialize)]
struct Delta {
    down: u64,
    up: u64,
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

    pub(super) fn watch_traffic(&self, tx: &Sender<Event>, stop: Receiver<()>) {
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
                    if tx.send(Event::Traffic(down, up, [0, 0])).is_err() {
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
                    down = down.saturating_add(delta.down);
                    up = up.saturating_add(delta.up);
                    if tx
                        .send(Event::Traffic(down, up, [delta.down, delta.up]))
                        .is_err()
                    {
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
                    matches!(event, Event::Traffic(d, u, rate) if d == down + 57 * index && u == up + 17 * index && rate == if index == 0 {[0,0]} else {[57,17]})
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
        assert!(matches!(events[0], Event::Traffic(100, 50, [0, 0])));
        assert!(matches!(events[1], Event::Traffic(110, 55, [10, 5])));
        assert!(matches!(events[2], Event::Traffic(117, 58, [7, 3])));
        drop(done);
        worker.join().unwrap();
    }
}
