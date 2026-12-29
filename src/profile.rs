use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use url::{Host, Url};
use uuid::Uuid;

pub const MAX_PROFILES: usize = 512;
pub const TYPES: &[&str] = &[
    "VLESS",
    "Hysteria 2",
    "Trojan",
    "Shadowsocks",
    "SOCKS5",
    "HTTP",
    "HTTPS",
    "TUIC",
    "VMess",
];

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub key: String,
}
impl Drop for Profile {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
    }
}

pub struct Endpoint {
    pub title: String,
    pub protocol: &'static str,
    pub server: String,
    pub port: u16,
    pub outbound: Value,
    pub warning: Option<&'static str>,
}

fn unesc(s: &str) -> Result<String> {
    let s = percent_decode_str(s)
        .decode_utf8()
        .map_err(|_| anyhow!("Проверьте кодировку ключа."))?;
    ensure!(
        !s.chars().any(char::is_control),
        "В ключе есть управляющие символы."
    );
    Ok(s.into_owned())
}

fn esc(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}
fn decode(s: &str) -> Result<Vec<u8>> {
    [STANDARD, URL_SAFE, STANDARD_NO_PAD, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|e| e.decode(s).ok())
        .context("Неверная кодировка Base64.")
}
fn b64text(s: &str) -> Result<String> {
    String::from_utf8(decode(s)?)
        .ok()
        .context("Ожидается текст UTF-8.")
}
fn check_host(s: &str) -> Result<String> {
    let s = s.trim();
    ensure!(
        !s.is_empty()
            && s.len() <= 255
            && !s.contains([' ', '/', '\\', '@', '#', '?', '%'])
            && !s.chars().any(char::is_control),
        "Укажите IP или доменное имя без пути и порта."
    );
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return Ok(ip.to_string());
    }
    let h = Host::parse(s).ok().context("Неверный адрес сервера.")?;
    Ok(h.to_string().trim_matches(['[', ']']).to_string())
}

fn with_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
fn name_for(s: &str, host: &str) -> String {
    let n: String = s
        .trim()
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(*c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
        })
        .take(72)
        .collect();
    if n.is_empty() {
        host.to_owned()
    } else {
        n
    }
}
fn uuid(s: &str) -> Result<String> {
    Ok(Uuid::parse_str(s)
        .ok()
        .context("Неверный UUID. Проверьте идентификатор клиента.")?
        .to_string())
}
fn required(s: &str) -> Result<&str> {
    ensure!(!s.is_empty(), "Не указан пароль или ключ.");
    Ok(s)
}
fn parse_duration_ms(raw: &str, label: &str) -> Result<(String, u64)> {
    let s = raw.trim();
    let digits_len = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    ensure!(
        digits_len > 0 && digits_len <= 6 && s.is_ascii(),
        "Неверный интервал {label}. Используйте формат вроде 30s, 1m или 500ms."
    );
    let value = s[..digits_len]
        .parse::<u64>()
        .ok()
        .filter(|&v| v > 0)
        .with_context(|| format!("Интервал {label} должен быть больше нуля."))?;
    let unit = &s[digits_len..];
    let mult = match unit {
        "ms" => 1u64,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => bail!("Неверная единица времени в {label}. Доступны ms, s, m, h."),
    };
    let ms = value
        .checked_mul(mult)
        .with_context(|| format!("Слишком большой интервал {label}."))?;
    Ok((format!("{value}{unit}"), ms))
}
fn parse_port_ranges(raw: &str) -> Result<Vec<String>> {
    let mut ranges = Vec::new();
    for part in raw.split(',') {
        let token = part.trim();
        ensure!(
            !token.is_empty(),
            "Пустой диапазон портов в параметре mport."
        );
        ensure!(
            ranges.len() < 64,
            "Слишком много диапазонов портов в параметре mport (максимум 64)."
        );
        if let Some((a, b)) = token.split_once(['-', ':']) {
            let start = a
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .context("Начальный порт в mport должен быть от 1 до 65535.")?;
            let end = b
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .context("Конечный порт в mport должен быть от 1 до 65535.")?;
            ensure!(
                start <= end,
                "В диапазоне портов mport начало должно быть не больше конца."
            );
            ranges.push(format!("{start}:{end}"));
        } else {
            let port = token
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .context("Порт в mport должен быть от 1 до 65535.")?;
            ranges.push(format!("{port}:{port}"));
        }
    }
    ensure!(!ranges.is_empty(), "Не указаны порты в параметре mport.");
    Ok(ranges)
}
fn parse_mbps(raw: &str, label: &str) -> Result<u64> {
    let trimmed = raw.trim();
    let num = if trimmed.len() >= 4
        && trimmed.as_bytes()[trimmed.len() - 4..].eq_ignore_ascii_case(b"mbps")
    {
        trimmed[..trimmed.len() - 4].trim()
    } else {
        trimmed
    };
    let val = num
        .parse::<u64>()
        .ok()
        .filter(|&v| (1..=10_000).contains(&v))
        .with_context(|| format!("Параметр {label} должен быть от 1 до 10000 Мбит/с."))?;
    Ok(val)
}

#[derive(Default)]
struct Params(BTreeMap<String, String>);
impl Params {
    fn get(&self, key: &str) -> &str {
        self.0.get(key).map(String::as_str).unwrap_or_default()
    }
    fn first<'a>(&'a self, keys: &[&str], default: &'a str) -> &'a str {
        keys.iter()
            .map(|k| self.get(k))
            .find(|v| !v.is_empty())
            .unwrap_or(default)
    }
    fn enabled(&self, key: &str) -> bool {
        matches!(self.get(key), "true" | "1" | "yes")
    }
}

impl Endpoint {
    pub fn check_security(&self, strict: bool) -> Result<()> {
        if strict {
            if let Some(reason) = self.warning {
                bail!("Защита отклонила профиль. {reason}\n\nПроверьте параметры сервера. Для совместимости можно снять строгую проверку в настройках.");
            }
        }
        Ok(())
    }

    /// Возвращает некритические предупреждения о заметности профиля для DPI.
    pub fn dpi_warnings(&self) -> Vec<&'static str> {
        let mut warnings = Vec::new();
        let tls = &self.outbound["tls"];
        let reality = tls["reality"]["enabled"] == true;
        let server_name = tls["server_name"].as_str().unwrap_or("");
        if self.protocol == "VLESS"
            && reality
            && self.outbound.get("transport").is_none_or(Value::is_null)
            && self.outbound["flow"].as_str().unwrap_or("").is_empty()
        {
            warnings.push(
                "VLESS + REALITY поверх TCP без xtls-rprx-vision создаёт характерный TLS-in-TLS паттерн.",
            );
        }
        if reality && tls["reality"]["short_id"].as_str().unwrap_or("").is_empty() {
            warnings.push("У профиля REALITY пустой short_id — это может упростить фильтрацию.");
        }
        if self.protocol == "Hysteria 2"
            && self.outbound["obfs"]["type"].as_str() != Some("salamander")
        {
            warnings
                .push("Hysteria 2 без obfs=salamander передаёт немаскированные заголовки QUIC.");
        }
        if tls["enabled"] == true && !reality && server_name.parse::<std::net::IpAddr>().is_ok() {
            warnings.push("В SNI указан IP-адрес вместо домена (нарушение RFC 6066).");
        }
        if reality {
            let lc = server_name.trim_end_matches('.').to_ascii_lowercase();
            const BLOCKED_SNIS: &[&str] = &[
                "google.com",
                "youtube.com",
                "discord.com",
                "cloudflare.com",
                "instagram.com",
                "facebook.com",
            ];
            if BLOCKED_SNIS.iter().any(|d| {
                lc.strip_suffix(d)
                    .is_some_and(|p| p.is_empty() || p.ends_with('.'))
            }) {
                warnings.push(
                    "SNI REALITY указывает на популярный заблокированный/гиперскейл-домен (риск несоответствия ASN).",
                );
            }
        }
        warnings
    }

    #[cfg(test)]
    pub fn address(&self) -> String {
        with_port(&self.server, self.port)
    }
    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        ensure!(!raw.is_empty(), "Вставьте ключ подключения.");
        ensure!(raw.len() <= 32768, "Слишком длинный ключ.");
        if raw.to_ascii_lowercase().starts_with("[interface]") {
            return wireguard(raw);
        }
        ensure!(
            !raw.chars().any(char::is_control),
            "Вставьте один ключ без переносов строк."
        );
        let (scheme, rest) = raw
            .split_once("://")
            .context("Вставьте полный ключ со схемой, например vless://…")?;
        let scheme = scheme.to_ascii_lowercase();
        let mut normalized = String::new();
        if scheme == "vmess" && !rest.contains('@') {
            return vmess(rest);
        }
        if scheme == "ss" && !rest.split(['#', '?']).next().unwrap_or("").contains('@') {
            let at = rest.find(['#', '?']).unwrap_or(rest.len());
            let full = b64text(rest[..at].trim_end_matches('/'))?;
            let (creds, h) = full
                .rsplit_once('@')
                .context("В ключе Shadowsocks нет адреса.")?;
            normalized = format!(
                "ss://{}@{}{}",
                URL_SAFE_NO_PAD.encode(creds),
                h,
                &rest[at..]
            );
        }
        let raw = if normalized.is_empty() {
            raw
        } else {
            &normalized
        };
        let u = Url::parse(raw)
            .ok()
            .context("Проверьте адрес, порт и формат ссылки.")?;
        if matches!(scheme.as_str(), "http" | "https") {
            ensure!(u.path()=="/" && u.query().is_none_or(|q|q.split('&').all(|field|field.starts_with("security=")||field.starts_with("sni="))),
                "Это похоже на адрес подписки. Используйте кнопку «Подписка» для загрузки списка по HTTPS.");
        }
        let server = check_host(u.host_str().context("В ключе нет адреса.")?)?;
        let port = u
            .port_or_known_default()
            .or_else(|| {
                matches!(
                    scheme.as_str(),
                    "hy2" | "hysteria2" | "trojan" | "tuic" | "anytls"
                )
                .then_some(443)
            })
            .context("Укажите порт.")?;
        ensure!(port > 0, "Порт должен быть от 1 до 65535.");
        let mut query_map = BTreeMap::new();
        for (k, v) in u.query_pairs() {
            ensure!(
                !k.chars().any(char::is_control) && !v.chars().any(char::is_control),
                "В параметрах ключа есть управляющие символы."
            );
            query_map.insert(k.to_lowercase(), v.into_owned());
        }
        let p = Params(query_map);
        let title = name_for(&unesc(u.fragment().unwrap_or(""))?, &server);
        let user = unesc(u.username())?;
        let pass = u.password().map(unesc).transpose()?;
        let auth = match &pass {
            Some(v) => format!("{user}:{v}"),
            None => user.clone(),
        };
        let mut warning = None;
        let (protocol, mut ob) = match scheme.as_str() {
            "vless" => {
                let enc = p.get("encryption");
                ensure!(
                    enc.is_empty() || enc == "none",
                    "Этот вариант шифрования VLESS не поддерживается."
                );
                let flow = p.get("flow");
                ensure!(
                    matches!(flow, "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443"),
                    "Неизвестный параметр flow."
                );
                let mut ob = json!({"type":"vless","uuid":uuid(&user)?,"flow":flow.trim_end_matches("-udp443")});
                let pe = p.get("packetencoding");
                if !pe.is_empty() {
                    ensure!(
                        matches!(pe, "packetaddr" | "xudp" | "none"),
                        "Неизвестное значение packetEncoding."
                    );
                    if pe != "none" {
                        ob["packet_encoding"] = json!(pe);
                    }
                }
                ("VLESS", ob)
            }
            "vmess" => {
                let aid_raw = p.get("aid");
                let aid = if aid_raw.is_empty() {
                    0u32
                } else {
                    aid_raw
                        .parse::<u32>()
                        .ok()
                        .context("Проверьте параметр aid VMess.")?
                };
                if aid > 0 {
                    warning = Some("VMess с alter_id > 0 использует устаревший режим безопасности. Рекомендуется alter_id = 0.");
                }
                (
                    "VMess",
                    json!({"type":"vmess","uuid":uuid(&user)?,"security":p.first(&["scy"],"auto"),"alter_id":aid}),
                )
            }
            "trojan" => (
                "Trojan",
                json!({"type":"trojan","password":required(&auth)?}),
            ),
            "hysteria2" | "hy2" => {
                let mut ob = json!({"type":"hysteria2","password":required(&auth)?});
                if !p.get("obfs").is_empty() {
                    ensure!(
                        p.get("obfs") == "salamander",
                        "Неизвестный тип маскировки Hysteria 2."
                    );
                    ob["obfs"] = json!({"type":"salamander","password":required(p.first(&["obfs-password","obfspassword"],""))?});
                }
                let mport = p.get("mport");
                if !mport.is_empty() {
                    ob["server_ports"] = json!(parse_port_ranges(mport)?);
                    let custom_hop = p.first(&["hop_interval", "hopinterval"], "");
                    let (hop_min, hop_min_ms) = if custom_hop.is_empty() {
                        ("25s".to_owned(), 25_000u64)
                    } else {
                        parse_duration_ms(custom_hop, "hop_interval")?
                    };
                    ob["hop_interval"] = json!(hop_min);
                    let custom_hop_max = p.first(&["hop_interval_max", "hopintervalmax"], "");
                    if !custom_hop_max.is_empty() {
                        let (hop_max, hop_max_ms) =
                            parse_duration_ms(custom_hop_max, "hop_interval_max")?;
                        ensure!(
                            hop_max_ms >= hop_min_ms,
                            "Параметр hop_interval_max должен быть не меньше hop_interval."
                        );
                        ob["hop_interval_max"] = json!(hop_max);
                    } else if custom_hop.is_empty() {
                        ob["hop_interval_max"] = json!("55s");
                    }
                }
                let up = p.first(&["upmbps", "up_mbps", "up"], "");
                if !up.is_empty() {
                    ob["up_mbps"] = json!(parse_mbps(up, "up_mbps")?);
                }
                let down = p.first(&["downmbps", "down_mbps", "down"], "");
                if !down.is_empty() {
                    ob["down_mbps"] = json!(parse_mbps(down, "down_mbps")?);
                }
                let bbr = p.first(&["bbr", "bbr_profile"], "");
                if !bbr.is_empty() {
                    ensure!(
                        matches!(bbr, "conservative" | "standard" | "aggressive"),
                        "Неизвестный профиль BBR для Hysteria 2."
                    );
                    ob["bbr_profile"] = json!(bbr);
                }
                ("Hysteria 2", ob)
            }
            "anytls" => {
                let (idle_check, _) =
                    parse_duration_ms(p.first(&["idlecheck"], "30s"), "idleCheck")?;
                let (idle_timeout, _) =
                    parse_duration_ms(p.first(&["idletimeout"], "45s"), "idleTimeout")?;
                let min_idle_raw = p.get("minidle");
                let min_idle = if min_idle_raw.is_empty() {
                    5u64
                } else {
                    min_idle_raw
                        .parse::<u64>()
                        .ok()
                        .filter(|&v| (1..=16).contains(&v))
                        .context("Параметр minIdle AnyTLS должен быть от 1 до 16.")?
                };
                (
                    "AnyTLS",
                    json!({
                        "type":"anytls",
                        "password":required(&auth)?,
                        "idle_session_check_interval":idle_check,
                        "idle_session_timeout":idle_timeout,
                        "min_idle_session":min_idle
                    }),
                )
            }
            "tuic" => {
                let cc = p.first(&["congestion_control", "congestion"], "cubic");
                ensure!(
                    matches!(cc, "cubic" | "new_reno" | "bbr"),
                    "Неизвестный алгоритм congestion_control для TUIC."
                );
                let mode = p.first(&["udp_relay_mode"], "native");
                ensure!(
                    matches!(mode, "native" | "quic"),
                    "Неизвестный режим udp_relay_mode для TUIC."
                );
                (
                    "TUIC",
                    json!({"type":"tuic","uuid":uuid(&user)?,"password":required(pass.as_deref().unwrap_or(""))?,"congestion_control":cc,"udp_relay_mode":mode}),
                )
            }
            "ss" => {
                ensure!(
                    p.get("plugin").is_empty(),
                    "Плагины Shadowsocks не поддерживаются."
                );
                let cred = if auth.contains(':') {
                    auth.clone()
                } else {
                    b64text(&auth)?
                };
                let (method, pw) = cred
                    .split_once(':')
                    .context("Укажите метод и пароль Shadowsocks.")?;
                ensure!(
                    matches!(
                        method,
                        "aes-128-gcm"
                            | "aes-192-gcm"
                            | "aes-256-gcm"
                            | "chacha20-ietf-poly1305"
                            | "xchacha20-ietf-poly1305"
                            | "2022-blake3-aes-128-gcm"
                            | "2022-blake3-aes-256-gcm"
                            | "2022-blake3-chacha20-poly1305"
                    ),
                    "Неизвестный метод Shadowsocks. Используйте AEAD."
                );
                (
                    "Shadowsocks",
                    json!({"type":"shadowsocks","method":method,"password":required(pw)?}),
                )
            }
            "socks5" | "socks" | "http" | "https" => {
                if scheme != "https" {
                    warning=Some("У этого прокси нет шифрования канала до сервера. Используйте его только в доверенной сети.");
                }
                let name = match scheme.as_str() {
                    "http" => "HTTP",
                    "https" => "HTTPS",
                    _ => "SOCKS5",
                };
                let mut ob = json!({"type":if name=="SOCKS5"{"socks"}else{"http"},"username":user,"password":pass.as_deref().unwrap_or("")});
                if name == "SOCKS5" {
                    ob["version"] = json!("5");
                }
                (name, ob)
            }
            _ => bail!("Неподдерживаемый тип ключа. Откройте справку для списка форматов."),
        };
        ob["server"] = json!(server);
        ob["server_port"] = json!(port);
        ob["tag"] = json!("vip");
        if matches!(protocol, "VLESS" | "Trojan" | "VMess") {
            ensure!(
                matches!(p.get("headertype"), "" | "none"),
                "Заголовок TCP не поддерживается."
            );
            let path = p.first(&["path"], "/");
            let host = p.get("host");
            match p.get("type") {
                "" | "tcp" | "raw" => {}
                "ws" | "websocket" => {
                    let mut tr = json!({"type":"ws","path":path});
                    if !host.is_empty() {
                        tr["headers"] = json!({"Host":host});
                    }
                    ob["transport"] = tr;
                }
                "grpc" => {
                    // gRPC-lite использует ReadIdleTimeout HTTP/2. Короткий PING
                    // нарушает лимит Xray даже при живом, но молчащем потоке.
                    ob["tcp_keep_alive"] = json!("15s");
                    ob["tcp_keep_alive_interval"] = json!("2s");
                    ob["transport"] = json!({
                        "type":"grpc",
                        "service_name":p.first(&["servicename","service_name","path"],"").trim_start_matches('/'),
                        "idle_timeout":"5m15s",
                        "ping_timeout":"10s",
                        "permit_without_stream":false
                    });
                }
                "http" | "h2" => {
                    ob["transport"] = json!({"type":"http","host":host.split(',').filter(|s|!s.is_empty()).collect::<Vec<_>>(),"path":path});
                }
                "httpupgrade" => {
                    ob["transport"] = json!({"type":"httpupgrade","host":host,"path":path});
                }
                _ => bail!(
                    "Транспорт не поддерживается. Доступны TCP, WS, gRPC, HTTP и HTTPUpgrade."
                ),
            }
        }
        let sec = p.first(
            &["security", "tls"],
            match protocol {
                "VLESS" | "VMess" | "SOCKS5" | "Shadowsocks" | "HTTP" => "none",
                _ => "tls",
            },
        );
        ensure!(
            matches!(sec, "tls" | "reality" | "none" | "1"),
            "Неизвестный режим TLS."
        );
        if sec != "none" {
            ensure!(
                !matches!(protocol, "HTTP" | "SOCKS5" | "Shadowsocks"),
                "Неверное сочетание протокола и TLS."
            );
            let sni = p.first(&["sni", "servername", "peer"], &server);
            let mut tls = json!({"enabled":true,"server_name":sni});
            let fp = p.get("fp");
            if !fp.is_empty() {
                ensure!(
                    matches!(
                        fp,
                        "chrome"
                            | "firefox"
                            | "edge"
                            | "safari"
                            | "360"
                            | "qq"
                            | "ios"
                            | "android"
                            | "random"
                            | "randomized"
                    ),
                    "Неизвестный профиль uTLS (fp)."
                );
            }
            let use_reality =
                sec == "reality" || (protocol == "AnyTLS" && !p.get("pbk").is_empty());
            if use_reality {
                let key = p.get("pbk");
                ensure!(
                    decode(key).is_ok_and(|v| v.len() == 32)
                        && !p.first(&["sni", "servername", "peer"], "").is_empty(),
                    "Для REALITY укажите SNI и корректный публичный ключ."
                );
                let sid = p.get("sid");
                ensure!(
                    sid.len() <= 16
                        && sid.len().is_multiple_of(2)
                        && sid.bytes().all(|c| c.is_ascii_hexdigit()),
                    "Неверный short ID REALITY."
                );
                tls["reality"] = json!({"enabled":true,"public_key":key,"short_id":sid});
            }
            if !matches!(protocol, "TUIC" | "Hysteria 2") {
                tls["utls"] = json!({
                    "enabled":true,
                    "fingerprint":if fp.is_empty() { "chrome" } else { fp }
                });
            }
            let alpn = p.first(&["alpn"], if protocol == "TUIC" { "h3" } else { "" });
            if !alpn.is_empty() {
                tls["alpn"] = json!(alpn.split(',').map(str::trim).collect::<Vec<_>>());
            }
            ensure!(
                p.first(
                    &[
                        "pinsha256",
                        "pinnedpeercertificatesha256",
                        "pcs",
                        "pin-sha256"
                    ],
                    ""
                )
                .is_empty(),
                "Ядро 1.14.11 не поддерживает проверку pinSHA256 по сертификату. Импорт отменён."
            );
            if p.enabled("insecure") || p.enabled("allowinsecure") || p.enabled("skip-cert-verify")
            {
                ensure!(!use_reality, "Нельзя отключить проверку REALITY.");
                warning=Some("В ключе отключена проверка сертификата TLS. Подлинность сервера не проверяется. Используйте только доверенный профиль.");
                tls["insecure"] = json!(true);
            }
            ob["tls"] = tls;
        } else {
            ensure!(
                !matches!(
                    protocol,
                    "Hysteria 2" | "TUIC" | "HTTPS" | "Trojan" | "AnyTLS"
                ),
                "Этот протокол требует TLS."
            );
            if protocol == "VLESS" {
                warning =
                    Some("В ключе VLESS нет TLS или REALITY. Транспорт до сервера не зашифрован.");
            }
            if protocol == "VMess"
                && !matches!(
                    ob["security"].as_str(),
                    Some("auto" | "aes-128-gcm" | "chacha20-poly1305")
                )
            {
                warning = Some("VMess без TLS требует современного шифрования AEAD.");
            }
        }
        Ok(Self {
            title,
            protocol,
            server,
            port,
            outbound: ob,
            warning,
        })
    }
}

fn vmess(encoded: &str) -> Result<Endpoint> {
    let v: Value = serde_json::from_str(&b64text(encoded.split('#').next().unwrap_or_default())?)
        .ok()
        .context("Некорректный JSON VMess.")?;
    let field = |k: &str| v[k].as_str().unwrap_or("");
    let port = v["port"]
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .or_else(|| field("port").parse().ok())
        .context("Неверный порт VMess.")?;
    let host = check_host(field("add"))?;
    let aid = v["aid"]
        .as_u64()
        .unwrap_or_else(|| field("aid").parse().unwrap_or(0));
    let mut s = format!(
        "vmess://{}@{}?aid={aid}",
        uuid(field("id"))?,
        with_port(&host, port)
    );
    for (from, to) in [
        ("net", "type"),
        ("scy", "scy"),
        ("tls", "security"),
        ("sni", "sni"),
        ("host", "host"),
        ("path", "path"),
        ("fp", "fp"),
        ("alpn", "alpn"),
        ("type", "headerType"),
    ] {
        if !field(from).is_empty() {
            s += &format!("&{to}={}", esc(field(from)));
        }
    }
    Endpoint::parse(&format!("{}#{}", s, esc(field("ps"))))
}

fn check_wg_cidr(s: &str) -> Result<()> {
    let (addr, prefix) = s
        .split_once('/')
        .context("Укажите адрес WireGuard с маской CIDR.")?;
    let ip = addr
        .parse::<std::net::IpAddr>()
        .ok()
        .context("Неверный IP в конфигурации WireGuard.")?;
    let max_bits = match ip {
        std::net::IpAddr::V4(_) => 32u8,
        std::net::IpAddr::V6(_) => 128u8,
    };
    prefix
        .parse::<u8>()
        .ok()
        .filter(|b| *b <= max_bits)
        .context("Неверная маска CIDR в конфигурации WireGuard.")?;
    Ok(())
}

fn wireguard(text: &str) -> Result<Endpoint> {
    let mut sections = Vec::new();
    let mut current_section = String::new();
    let mut items = BTreeMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            ensure!(line.ends_with(']'), "Проверьте заголовок секции WireGuard.");
            current_section = line.to_lowercase();
            sections.push(current_section.clone());
            continue;
        }
        let (k, v) = line.split_once('=').context("Неверная строка WireGuard.")?;
        let key = k.trim().to_ascii_lowercase();
        let allowed = match current_section.as_str() {
            "[interface]" => matches!(key.as_str(), "privatekey" | "address" | "mtu" | "dns"),
            "[peer]" => matches!(
                key.as_str(),
                "endpoint" | "publickey" | "presharedkey" | "allowedips" | "persistentkeepalive"
            ),
            _ => false,
        };
        ensure!(
            allowed,
            "В конфигурации WireGuard есть неподдерживаемые параметры или неверная секция."
        );
        ensure!(
            items.insert(key, v.trim()).is_none(),
            "Укажите по одной строке для каждого поля WireGuard."
        );
    }
    ensure!(
        sections == ["[interface]", "[peer]"],
        "Нужен WireGuard с одним [Peer]."
    );
    let val = |k: &str| items.get(k).copied().unwrap_or("");
    let u = Url::parse(&format!("wg://{}", val("endpoint")))
        .ok()
        .context("Неверный Endpoint WireGuard.")?;
    let server = check_host(u.host_str().context("Не указан сервер.")?)?;
    let port = u
        .port()
        .filter(|p| *p > 0)
        .context("Не указан порт WireGuard.")?;
    for k in ["privatekey", "publickey", "presharedkey"] {
        if k != "presharedkey" || !val(k).is_empty() {
            ensure!(
                decode(val(k)).is_ok_and(|v| v.len() == 32),
                "Неверный ключ WireGuard."
            );
        }
    }
    let list = |k: &str| {
        val(k)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
    };
    let ips = list("allowedips");
    for cidr in &ips {
        check_wg_cidr(cidr)?;
    }
    ensure!(
        ips.contains(&"0.0.0.0/0") || ips.contains(&"::/0"),
        "Требуется полная маршрутизация WireGuard (AllowedIPs)."
    );
    let addr = list("address");
    ensure!(!addr.is_empty(), "Укажите Address WireGuard.");
    for cidr in &addr {
        check_wg_cidr(cidr)?;
    }
    let mut peer =
        json!({"address":server,"port":port,"public_key":val("publickey"),"allowed_ips":ips});
    if !val("presharedkey").is_empty() {
        peer["pre_shared_key"] = json!(val("presharedkey"));
    }
    if !val("persistentkeepalive").is_empty() {
        peer["persistent_keepalive_interval"] = json!(val("persistentkeepalive")
            .parse::<u16>()
            .ok()
            .context("Проверьте PersistentKeepalive.")?);
    }
    let mut outbound = json!({"type":"wireguard","tag":"vip","system":false,"address":addr,"private_key":val("privatekey"),"peers":[peer]});
    if !val("mtu").is_empty() {
        let mtu = val("mtu")
            .parse::<u16>()
            .ok()
            .filter(|m| (1280..=1500).contains(m))
            .context("MTU WireGuard должен быть от 1280 до 1500.")?;
        outbound["mtu"] = json!(mtu);
    }
    Ok(Endpoint {
        title: server.clone(),
        server,
        port,
        outbound,
        protocol: "WireGuard",
        warning: None,
    })
}

impl Profile {
    /// Привязываем доверие к самому ключу. Имя и позиция в списке могут меняться.
    pub fn identity(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(self.key.as_bytes()).into()
    }
    pub fn new(key: &str, name: &str) -> Result<Self> {
        let key = key.trim().trim_start_matches('\u{feff}').trim();
        let e = Endpoint::parse(key)?;
        Ok(Self {
            key: key.to_owned(),
            name: name_for(name, &e.title),
        })
    }

    pub fn list(raw: &str) -> Result<Vec<Self>> {
        let text = raw.trim().trim_start_matches('\u{feff}').trim();
        ensure!(
            !text.is_empty() && text.len() <= 1048576,
            "Нужен непустой список до 1 МБ."
        );
        if text.to_ascii_lowercase().starts_with("[interface]") {
            return Ok(vec![Self::new(text, "")?]);
        }
        let decoded;
        let text = if !text.contains("://") {
            decoded = b64text(&text.split_whitespace().collect::<String>())?;
            decoded.trim()
        } else {
            text
        };
        let mut profiles = vec![];
        for (i, k) in text.lines().enumerate() {
            let k = k.trim();
            if k.is_empty() || k.starts_with('#') {
                continue;
            }
            ensure!(
                profiles.len() < MAX_PROFILES,
                "Максимум {MAX_PROFILES} профилей."
            );
            profiles.push(Self::new(k, "").map_err(|e| anyhow!("Строка {}. {e}", i + 1))?);
        }
        ensure!(!profiles.is_empty(), "В списке нет ключей.");
        Ok(profiles)
    }
}

// Ручной ввод преобразуется в ту же ссылку, которую принимает импорт.
pub struct Form<'a> {
    pub kind: usize,
    pub host: &'a str,
    pub port: &'a str,
    pub user: &'a str,
    pub pass: &'a str,
    pub sni: &'a str,
    pub security: usize,
    pub public_key: &'a str,
    pub short_id: &'a str,
    pub vision: bool,
    pub transport: usize,
    pub path: &'a str,
    pub header: &'a str,
}

impl Form<'_> {
    pub fn key(&self) -> Result<String> {
        let scheme = [
            "vless", "hy2", "trojan", "ss", "socks5", "http", "https", "tuic", "vmess",
        ][self.kind];
        let host = check_host(self.host)?;
        let port = self
            .port
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .context("Порт должен быть от 1 до 65535.")?;
        let auth = match self.kind {
            0 | 8 => uuid(self.user.trim())?,
            1 | 2 => esc(required(self.pass)?),
            3 => URL_SAFE_NO_PAD.encode(format!("{}:{}", self.user.trim(), required(self.pass)?)),
            4..=6 if self.user.is_empty() && self.pass.is_empty() => String::new(),
            _ => format!("{}:{}", esc(self.user.trim()), esc(self.pass)),
        };
        let mut key = format!(
            "{scheme}://{}{}",
            if auth.is_empty() {
                String::new()
            } else {
                format!("{auth}@")
            },
            with_port(&host, port)
        );
        if matches!(self.kind, 0 | 1 | 2 | 6 | 7 | 8) {
            let tls = if matches!(self.kind, 0 | 8) {
                ["tls", "reality", "none"][self.security]
            } else {
                "tls"
            };
            key += &format!("?security={tls}&sni={}", esc(self.sni.trim()));
            if tls == "reality" {
                key += &format!(
                    "&pbk={}&sid={}&fp=chrome",
                    esc(self.public_key.trim()),
                    esc(self.short_id.trim())
                );
            }
            if self.kind == 0 && self.vision && self.transport == 0 && tls != "none" {
                key += "&flow=xtls-rprx-vision";
            }
            if matches!(self.kind, 0 | 2 | 8) && self.transport != 0 {
                key += &format!(
                    "&type={}&path={}&host={}",
                    ["tcp", "ws", "grpc", "httpupgrade"][self.transport],
                    esc(self.path),
                    esc(self.header.trim())
                );
            }
        }
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "cb697c6a-c3ee-4763-b186-19b0d45be993";

    #[test]
    fn query_control_chars_and_allowlists_are_enforced() {
        assert!(Endpoint::parse(&format!(
            "vless://{ID}@example.org:443?security=tls&sni=example.org%0d%0aInjected"
        ))
        .is_err());
        assert!(Endpoint::parse(&format!(
            "vless://{ID}@example.org:443?security=tls&fp=unknown"
        ))
        .is_err());
        assert!(Endpoint::parse(&format!(
            "vless://{ID}@example.org:443?security=tls&packetEncoding=bad"
        ))
        .is_err());
        assert!(Endpoint::parse(&format!(
            "tuic://{ID}:pass@example.org:443?congestion_control=reno"
        ))
        .is_err());
        assert!(Endpoint::parse(&format!(
            "tuic://{ID}:pass@example.org:443?udp_relay_mode=tcp"
        ))
        .is_err());
        let ok = Endpoint::parse(&format!(
            "vless://{ID}@example.org:443?security=tls&packetEncoding=xudp&type=grpc&serviceName=svc"
        ))
        .unwrap();
        assert_eq!(ok.outbound["packet_encoding"], "xudp");
        assert_eq!(ok.outbound["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(ok.outbound["transport"]["idle_timeout"], "5m15s");
        assert_eq!(ok.outbound["transport"]["ping_timeout"], "10s");
        assert_eq!(ok.outbound["transport"]["permit_without_stream"], false);
        let tuic = Endpoint::parse(&format!(
            "tuic://{ID}:pass@example.org:443?congestion_control=bbr&udp_relay_mode=quic"
        ))
        .unwrap();
        assert_eq!(tuic.outbound["congestion_control"], "bbr");
        assert_eq!(tuic.outbound["udp_relay_mode"], "quic");
    }

    #[test]
    fn default_utls_and_vmess_alter_id_strict_warning() {
        let trojan = Endpoint::parse("trojan://secret@example.org:443?sni=example.org").unwrap();
        assert_eq!(trojan.outbound["tls"]["utls"]["enabled"], true);
        assert_eq!(trojan.outbound["tls"]["utls"]["fingerprint"], "chrome");
        let https = Endpoint::parse("https://user:pass@example.org:443").unwrap();
        assert_eq!(https.outbound["tls"]["utls"]["enabled"], true);
        assert_eq!(https.outbound["tls"]["utls"]["fingerprint"], "chrome");
        let vmess_legacy =
            Endpoint::parse(&format!("vmess://{ID}@example.org:443?security=tls&aid=4")).unwrap();
        assert!(vmess_legacy.check_security(true).is_err());
        assert!(vmess_legacy.check_security(false).is_ok());
        let vmess_ok =
            Endpoint::parse(&format!("vmess://{ID}@example.org:443?security=tls&aid=0")).unwrap();
        assert!(vmess_ok.check_security(true).is_ok());
    }

    #[test]
    fn wireguard_validates_sections_cidrs_and_mtu() {
        let priv_k = STANDARD.encode([1u8; 32]);
        let pub_k = STANDARD.encode([2u8; 32]);
        let valid = format!(
            "[Interface]\nAddress = 10.1.1.1/32\nPrivateKey = {priv_k}\nMTU = 1380\n[Peer]\nPublicKey = {pub_k}\nEndpoint = example.org:51820\nAllowedIPs = 0.0.0.0/0, ::/0"
        );
        let e = Endpoint::parse(&valid).unwrap();
        assert_eq!(e.outbound["mtu"], 1380);
        // Ключ Peer внутри [Interface]
        let wrong_section = format!(
            "[Interface]\nAddress = 10.1.1.1/32\nPrivateKey = {priv_k}\nPublicKey = {pub_k}\n[Peer]\nEndpoint = example.org:51820\nAllowedIPs = 0.0.0.0/0"
        );
        assert!(Endpoint::parse(&wrong_section).is_err());
        // Неверный CIDR
        let bad_cidr = format!(
            "[Interface]\nAddress = 10.1.1.1\nPrivateKey = {priv_k}\n[Peer]\nPublicKey = {pub_k}\nEndpoint = example.org:51820\nAllowedIPs = 0.0.0.0/0"
        );
        assert!(Endpoint::parse(&bad_cidr).is_err());
        // MTU вне 1280..=1500
        let bad_mtu = format!(
            "[Interface]\nAddress = 10.1.1.1/32\nPrivateKey = {priv_k}\nMTU = 1200\n[Peer]\nPublicKey = {pub_k}\nEndpoint = example.org:51820\nAllowedIPs = 0.0.0.0/0"
        );
        assert!(Endpoint::parse(&bad_mtu).is_err());
        let huge_mtu = format!(
            "[Interface]\nAddress = 10.1.1.1/32\nPrivateKey = {priv_k}\nMTU = 1501\n[Peer]\nPublicKey = {pub_k}\nEndpoint = example.org:51820\nAllowedIPs = 0.0.0.0/0"
        );
        assert!(Endpoint::parse(&huge_mtu).is_err());
    }

    #[test]
    fn anytls_parses_defaults_reality_and_rejects_invalid() {
        let pbk = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let e = Endpoint::parse("anytls://secret@example.org#MyAny").unwrap();
        assert_eq!(e.protocol, "AnyTLS");
        assert_eq!(e.port, 443);
        assert_eq!(e.title, "MyAny");
        assert_eq!(e.outbound["type"], "anytls");
        assert_eq!(e.outbound["password"], "secret");
        assert_eq!(e.outbound["idle_session_check_interval"], "30s");
        assert_eq!(e.outbound["idle_session_timeout"], "45s");
        assert_eq!(e.outbound["min_idle_session"], 5);
        assert_eq!(e.outbound["tls"]["utls"]["fingerprint"], "chrome");

        let r = Endpoint::parse(&format!(
            "anytls://secret@example.org:8443?sni=cdn.example.org&pbk={pbk}&sid=a1b2&fp=firefox&idleCheck=20s&idleTimeout=1m&minIdle=8"
        ))
        .unwrap();
        assert_eq!(r.outbound["idle_session_check_interval"], "20s");
        assert_eq!(r.outbound["idle_session_timeout"], "1m");
        assert_eq!(r.outbound["min_idle_session"], 8);
        assert_eq!(r.outbound["tls"]["reality"]["enabled"], true);
        assert_eq!(r.outbound["tls"]["reality"]["short_id"], "a1b2");
        assert_eq!(r.outbound["tls"]["utls"]["fingerprint"], "firefox");

        for bad in [
            "anytls://@example.org:443",
            "anytls://secret@example.org:443?security=none",
            "anytls://secret@example.org:443?idleCheck=0s",
            "anytls://secret@example.org:443?idleTimeout=abc",
            "anytls://secret@example.org:443?minIdle=0",
            "anytls://secret@example.org:443?minIdle=17",
            &format!("anytls://secret@example.org:443?sni=a.org&pbk={pbk}&insecure=1"),
        ] {
            assert!(Endpoint::parse(bad).is_err(), "expected err for {bad}");
        }
    }

    #[test]
    fn hysteria2_port_hopping_bandwidth_and_bbr() {
        let e = Endpoint::parse(
            "hy2://pass@example.org:443?mport=20000-20010,30000:30005,40000&upmbps=50mbps&down=200&bbr=aggressive",
        )
        .unwrap();
        assert_eq!(
            e.outbound["server_ports"],
            json!(["20000:20010", "30000:30005", "40000:40000"])
        );
        assert_eq!(e.outbound["hop_interval"], "25s");
        assert_eq!(e.outbound["hop_interval_max"], "55s");
        assert_eq!(e.outbound["up_mbps"], 50);
        assert_eq!(e.outbound["down_mbps"], 200);
        assert_eq!(e.outbound["bbr_profile"], "aggressive");
        assert!(e.check_security(true).is_ok());

        let custom_hop =
            Endpoint::parse("hy2://pass@example.org:443?mport=5000-6000&hop_interval=90s").unwrap();
        assert_eq!(custom_hop.outbound["hop_interval"], "90s");
        assert!(custom_hop.outbound.get("hop_interval_max").is_none());

        for bad in [
            "hy2://pass@example.org:443?mport=3000-2000",
            "hy2://pass@example.org:443?mport=0-100",
            "hy2://pass@example.org:443?mport=100-70000",
            "hy2://pass@example.org:443?mport=2000-3000&hop_interval=60s&hop_interval_max=30s",
            "hy2://pass@example.org:443?up=0",
            "hy2://pass@example.org:443?down=10001",
            "hy2://pass@example.org:443?bbr=turbo",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "expected err for {bad}");
        }
    }

    #[test]
    fn vless_packet_encoding_none_and_dpi_warnings() {
        let pbk = URL_SAFE_NO_PAD.encode([3u8; 32]);
        let pe_none = Endpoint::parse(&format!(
            "vless://{ID}@example.org:443?security=tls&packetEncoding=none"
        ))
        .unwrap();
        assert!(pe_none.outbound.get("packet_encoding").is_none());

        let reality_no_flow = Endpoint::parse(&format!(
            "vless://{ID}@example.org:443?security=reality&sni=sub.google.com&pbk={pbk}"
        ))
        .unwrap();
        let w = reality_no_flow.dpi_warnings();
        assert!(w.iter().any(|m| m.contains("xtls-rprx-vision")));
        assert!(w.iter().any(|m| m.contains("short_id")));
        assert!(w.iter().any(|m| m.contains("ASN")));

        let hy2 = Endpoint::parse("hy2://pass@example.org:443").unwrap();
        assert!(hy2.dpi_warnings().iter().any(|m| m.contains("salamander")));

        let ip_sni = Endpoint::parse("trojan://secret@192.0.2.1:443").unwrap();
        assert!(ip_sni.dpi_warnings().iter().any(|m| m.contains("RFC 6066")));
    }
}
