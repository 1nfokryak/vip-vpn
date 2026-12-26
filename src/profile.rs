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
                matches!(scheme.as_str(), "hy2" | "hysteria2" | "trojan" | "tuic").then_some(443)
            })
            .context("Укажите порт.")?;
        ensure!(port > 0, "Порт должен быть от 1 до 65535.");
        let p = Params(
            u.query_pairs()
                .map(|(k, v)| (k.to_lowercase(), v.into_owned()))
                .collect(),
        );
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
                if !p.get("packetencoding").is_empty() {
                    ob["packet_encoding"] = json!(p.get("packetencoding"));
                }
                ("VLESS", ob)
            }
            "vmess" => (
                "VMess",
                json!({"type":"vmess","uuid":uuid(&user)?,"security":p.first(&["scy"],"auto"),"alter_id":p.get("aid").parse::<u32>().unwrap_or(0)}),
            ),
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
                ensure!(p.get("mport").is_empty(), "Укажите один порт Hysteria 2.");
                ("Hysteria 2", ob)
            }
            "tuic" => (
                "TUIC",
                json!({"type":"tuic","uuid":uuid(&user)?,"password":required(pass.as_deref().unwrap_or(""))?,"congestion_control":p.first(&["congestion_control","congestion"],"cubic"),"udp_relay_mode":p.first(&["udp_relay_mode"],"native")}),
            ),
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
                    ob["transport"] = json!({"type":"grpc","service_name":p.first(&["servicename","service_name","path"],"").trim_start_matches('/')});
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
            if sec == "reality" {
                let key = p.get("pbk");
                ensure!(
                    decode(key).is_ok_and(|v| v.len() == 32) && !p.get("sni").is_empty(),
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
            if (sec == "reality" || !fp.is_empty()) && !matches!(protocol, "TUIC" | "Hysteria 2") {
                tls["utls"] = json!({"enabled":true,"fingerprint":p.first(&["fp"],"chrome")});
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
                ensure!(sec != "reality", "Нельзя отключить проверку REALITY.");
                warning=Some("В ключе отключена проверка сертификата TLS. Подлинность сервера не проверяется. Используйте только доверенный профиль.");
                tls["insecure"] = json!(true);
            }
            ob["tls"] = tls;
        } else {
            ensure!(
                !matches!(protocol, "Hysteria 2" | "TUIC" | "HTTPS" | "Trojan"),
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

fn wireguard(text: &str) -> Result<Endpoint> {
    let mut sections = Vec::new();
    let mut items = BTreeMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            sections.push(line.to_lowercase());
            continue;
        }
        let (k, v) = line.split_once('=').context("Неверная строка WireGuard.")?;
        let key = k.trim().to_ascii_lowercase();
        ensure!(
            matches!(
                key.as_str(),
                "privatekey"
                    | "address"
                    | "mtu"
                    | "endpoint"
                    | "publickey"
                    | "presharedkey"
                    | "allowedips"
                    | "persistentkeepalive"
                    | "dns"
            ),
            "В конфигурации WireGuard есть неподдерживаемые параметры."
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
    ensure!(
        ips.contains(&"0.0.0.0/0") || ips.contains(&"::/0"),
        "Требуется полная маршрутизация WireGuard (AllowedIPs)."
    );
    let addr = list("address");
    ensure!(!addr.is_empty(), "Укажите Address WireGuard.");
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
        outbound["mtu"] = json!(val("mtu").parse::<u16>().ok().context("Проверьте MTU.")?);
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
