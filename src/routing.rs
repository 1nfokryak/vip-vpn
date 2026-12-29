//! Правила хранятся вместе с профилями под DPAPI. Ядро получает уже сгруппированные
//! списки, а не отдельный объект на каждый домен или имя процесса.
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use url::{Host, Url};

pub(crate) const SECURE_DNS_HOSTS: &[&str] = &[
    "dns.google",
    "cloudflare-dns.com",
    "dns.quad9.net",
    "mozilla.cloudflare-dns.com",
    "one.one.one.one",
    "security.cloudflare-dns.com",
    "family.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "cloudflare-ech.com",
];
const SECURE_DNS_IPS: &[&str] = &[
    "1.1.1.1/32",
    "1.0.0.1/32",
    "1.1.1.2/32",
    "1.0.0.2/32",
    "1.1.1.3/32",
    "1.0.0.3/32",
    "8.8.8.8/32",
    "8.8.4.4/32",
    "9.9.9.9/32",
    "149.112.112.112/32",
];

const MAX_RULES: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize, Debug)]
pub enum Path {
    #[default]
    Vpn,
    Direct,
}
impl Path {
    pub fn label(self) -> &'static str {
        match self {
            Self::Vpn => "Через VPN",
            Self::Direct => "Напрямую",
        }
    }
    pub fn tag(self) -> &'static str {
        match self {
            Self::Vpn => "vip",
            Self::Direct => "direct",
        }
    }
}

pub fn is_private_cidr(ip: IpAddr, prefix: u8) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let a = u32::from(v);
            (prefix >= 8 && (a & 0xff00_0000) == 0x0a00_0000) // 10.0.0.0/8 (RFC1918)
                || (prefix >= 12 && (a & 0xfff0_0000) == 0xac10_0000) // 172.16.0.0/12 (RFC1918)
                || (prefix >= 16 && (a & 0xffff_0000) == 0xc0a8_0000) // 192.168.0.0/16 (RFC1918)
                || (prefix >= 8 && (a & 0xff00_0000) == 0x7f00_0000) // 127.0.0.0/8 (loopback)
                || (prefix >= 16 && (a & 0xffff_0000) == 0xa9fe_0000) // 169.254.0.0/16 (link-local)
                || (prefix >= 10 && (a & 0xffc0_0000) == 0x6440_0000) // 100.64.0.0/10 (CGNAT)
        }
        IpAddr::V6(v) => {
            let seg0 = v.segments()[0];
            (prefix >= 128 && v.is_loopback()) // ::1/128 (loopback)
                || (prefix >= 10 && (seg0 & 0xffc0) == 0xfe80) // fe80::/10 (link-local)
                || (prefix >= 7 && (seg0 & 0xfe00) == 0xfc00) // fc00::/7 (ULA)
        }
    }
}

pub fn is_valid_android_package(s: &str) -> bool {
    if s.is_empty() || s.len() > 255 || s.chars().any(char::is_control) {
        return false;
    }
    let mut count = 0usize;
    for seg in s.split('.') {
        if !(1..=63).contains(&seg.len()) {
            return false;
        }
        let bytes = seg.as_bytes();
        if !bytes[0].is_ascii_alphabetic()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            return false;
        }
        count += 1;
    }
    count >= 2
}

#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Debug)]
pub enum Target {
    Domain(String),
    Exact(String),
    Network(String, u8),
    Program(String),
    File(String),
    App(String),
}

impl Target {
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim().trim_matches('"').trim();
        ensure!(
            !s.is_empty() && s.len() <= 2048 && !s.chars().any(char::is_control),
            "Введите сайт, IP, сеть или приложение .exe."
        );
        if s.as_bytes()
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"app:"))
        {
            let pkg = s[4..].trim();
            ensure!(
                is_valid_android_package(pkg),
                "Укажите корректный пакет Android, например app:com.example.app."
            );
            return Ok(Self::App(pkg.to_owned()));
        }
        if !s.contains("://") && s.to_ascii_lowercase().ends_with(".exe") {
            let path = s.replace('/', "\\");
            let name = path.rsplit('\\').next().unwrap_or_default();
            ensure!(
                name.len() > 4 && !path.contains(['*', '?', '<', '>', '|', '"']),
                "Проверьте имя приложения .exe."
            );
            if path.contains('\\') {
                ensure!(
                    path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                        && path.get(1..3) == Some(":\\")
                        && !path[2..].contains(':')
                        && !path[3..].split('\\').any(|p| matches!(p, "" | "." | "..")),
                    "Выберите локальный файл .exe или введите имя без пути."
                );
                return Ok(Self::File(path));
            }
            ensure!(!path.contains(':'), "Проверьте имя .exe.");
            return Ok(Self::Program(path));
        }
        let exact = s.starts_with('=');
        let s = s.strip_prefix('=').unwrap_or(s);
        let s = s.strip_prefix("*.").unwrap_or(s);
        ensure!(
            !s.contains(['\\', '*']) && !s.chars().any(char::is_whitespace),
            "Укажите один адрес в строке. Для поддоменов достаточно основного домена."
        );
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Self::network(ip, None);
        }
        if let Some((raw_addr, prefix)) = s.split_once('/') {
            let addr = raw_addr
                .strip_prefix('[')
                .and_then(|a| a.strip_suffix(']'))
                .unwrap_or(raw_addr);
            if let Ok(ip) = addr.parse::<IpAddr>() {
                if !prefix.is_empty() && (addr == raw_addr || ip.is_ipv6()) {
                    return Self::network(
                        ip,
                        Some(prefix.parse().ok().context("Проверьте длину маски CIDR.")?),
                    );
                }
            }
        }
        let has_scheme = s.contains("://");
        let with_scheme = if has_scheme {
            s.to_owned()
        } else {
            format!("https://{s}")
        };
        let url = Url::parse(&with_scheme)
            .ok()
            .context("Проверьте адрес сайта или IP.")?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.username().is_empty()
                && url.password().is_none(),
            "Укажите сайт без логина и пароля."
        );
        match url.host().context("Адрес сайта пуст.")? {
            Host::Ipv4(ip) => {
                ensure!(
                    has_scheme
                        || (!s.contains('/') && url.query().is_none() && url.fragment().is_none()),
                    "Для IP укажите адрес или CIDR без пути."
                );
                Self::network(ip.into(), None)
            }
            Host::Ipv6(ip) => {
                ensure!(
                    has_scheme
                        || (!s.contains('/') && url.query().is_none() && url.fragment().is_none()),
                    "Для IPv6 укажите адрес или CIDR без пути."
                );
                Self::network(ip.into(), None)
            }
            Host::Domain(host) => {
                let name = host.strip_suffix('.').unwrap_or(host);
                ensure!(
                    name.len() <= 253
                        && name.contains('.')
                        && name.split('.').all(|label| (1..=63).contains(&label.len())
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|c| c == b'-' || c.is_ascii_alphanumeric())),
                    "Введите полное имя сайта, например example.org."
                );
                Ok(if exact {
                    Self::Exact(name.to_owned())
                } else {
                    Self::Domain(name.to_owned())
                })
            }
        }
    }

    fn network(ip: IpAddr, prefix: Option<u8>) -> Result<Self> {
        let (bits, trailing) = match ip {
            IpAddr::V4(v) => (32, u32::from(v).trailing_zeros()),
            IpAddr::V6(v) => (128, u128::from(v).trailing_zeros()),
        };
        let n = prefix.unwrap_or(bits);
        ensure!(n > 0 && n <= bits && u32::from(bits - n) <= trailing,
            "Проверьте маску и начальный адрес сети. Для всего трафика выберите маршрут по умолчанию.");
        let forbidden = match ip {
            IpAddr::V4(v) => {
                let addr = u32::from(v);
                let net_end = addr | if n == 32 { 0 } else { u32::MAX >> n };
                let overlaps = |lo: std::net::Ipv4Addr, hi: std::net::Ipv4Addr| {
                    addr <= u32::from(hi) && net_end >= u32::from(lo)
                };
                v.is_loopback()
                    || v.is_unspecified()
                    || v.is_multicast()
                    || overlaps(
                        std::net::Ipv4Addr::new(0, 0, 0, 0),
                        std::net::Ipv4Addr::new(0, 255, 255, 255),
                    )
                    || overlaps(
                        std::net::Ipv4Addr::new(127, 0, 0, 0),
                        std::net::Ipv4Addr::new(127, 255, 255, 255),
                    )
                    || overlaps(
                        std::net::Ipv4Addr::new(224, 0, 0, 0),
                        std::net::Ipv4Addr::new(239, 255, 255, 255),
                    )
            }
            IpAddr::V6(v) => {
                let addr = u128::from(v);
                let net_end = addr | if n == 128 { 0 } else { u128::MAX >> n };
                let overlaps = |lo: std::net::Ipv6Addr, hi: std::net::Ipv6Addr| {
                    addr <= u128::from(hi) && net_end >= u128::from(lo)
                };
                v.is_loopback()
                    || v.is_unspecified()
                    || v.is_multicast()
                    || overlaps(
                        std::net::Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
                        std::net::Ipv6Addr::new(
                            0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                        ),
                    )
            }
        };
        ensure!(
            !forbidden,
            "Локальные, неопределённые и multicast-адреса нельзя добавлять в правила."
        );
        Ok(Self::Network(ip.to_string(), n))
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Domain(_) => "Сайт",
            Self::Exact(_) => "Точно",
            Self::Network(..) => "IP / сеть",
            Self::Program(_) => "Процесс",
            Self::File(_) => "Файл",
            Self::App(_) => "Приложение Android",
        }
    }
    pub fn display(&self) -> String {
        match self {
            Self::Domain(s) | Self::Program(s) | Self::File(s) => s.clone(),
            Self::Exact(s) => format!("={s}"),
            Self::Network(ip, bits) => format!("{ip}/{bits}"),
            Self::App(s) => format!("app:{s}"),
        }
    }

    // Сначала точный хост и самые узкие домены, затем самые узкие сети,
    // затем путь к файлу и только потом общее имя процесса.
    fn group(&self) -> Option<(u8, u8, &'static str)> {
        match self {
            Self::Exact(_) => Some((0, 0, "domain")),
            Self::Domain(s) => Some((1, 255 - s.matches('.').count() as u8, "domain_suffix")),
            Self::Network(_, bits) => Some((2, 128 - bits, "ip_cidr")),
            Self::File(_) => Some((3, 0, "process_path")),
            Self::Program(_) => Some((4, 0, "process_name")),
            Self::App(_) => None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Rule {
    pub target: Target,
    pub path: Path,
}

#[derive(Default, Clone, Serialize, Deserialize, Debug)]
#[serde(default)]
pub struct Policy {
    pub default: Path,
    pub rules: Vec<Rule>,
}

impl Policy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.rules.len() <= MAX_RULES,
            "Не более {MAX_RULES} правил."
        );
        let mut seen = HashSet::new();
        for r in &self.rules {
            let value = r.target.display();
            ensure!(
                Target::parse(&value)? == r.target && seen.insert(value.to_lowercase()),
                "В списке маршрутов есть неверное или повторяющееся правило."
            );
        }
        Ok(())
    }

    pub fn insert(&mut self, input: &str, path: Path) -> Result<usize> {
        let mut next = self.rules.clone();
        let mut known: std::collections::HashMap<_, _> = next
            .iter()
            .enumerate()
            .map(|(i, r)| (r.target.display().to_lowercase(), i))
            .collect();
        let mut last = None;
        for (i, line) in input
            .lines()
            .enumerate()
            .filter(|(_, s)| !s.trim().is_empty())
        {
            let target =
                Target::parse(line).map_err(|e| anyhow::anyhow!("Строка {}. {e}", i + 1))?;
            let key = target.display().to_lowercase();
            let index = *known.entry(key).or_insert(next.len());
            if index < next.len() {
                next[index].path = path;
            } else {
                ensure!(next.len() < MAX_RULES, "Не более {MAX_RULES} правил.");
                next.push(Rule { target, path });
            }
            last = Some(index);
        }
        let Some(last) = last else {
            bail!("Введите адрес или выберите приложение.")
        };
        self.rules = next;
        Ok(last)
    }

    pub fn needs_private_dns(&self) -> bool {
        // Windows может передавать запросы разных программ от имени службы DNS.
        // Пока неизвестен IP или процесс, отправлять их в прямой DNS нельзя.
        self.rules.iter().any(|r| {
            r.path == Path::Vpn
                && matches!(
                    r.target,
                    Target::Program(_) | Target::File(_) | Target::Network(_, _)
                )
        })
    }
    pub fn has_vpn_domains(&self) -> bool {
        self.rules.iter().any(|r| {
            r.path == Path::Vpn && matches!(r.target, Target::Domain(_) | Target::Exact(_))
        })
    }

    pub fn compile_dns(&self) -> Vec<Value> {
        let mut groups: BTreeMap<(u8, u8, &'static str, Path), Vec<String>> = BTreeMap::new();
        for r in &self.rules {
            let Some((priority, depth, field)) = r.target.group() else {
                continue;
            };
            if priority >= 2 {
                continue;
            }
            let value = match &r.target {
                Target::Exact(domain) => domain.clone(),
                _ => r.target.display(),
            };
            groups
                .entry((priority, depth, field, r.path))
                .or_default()
                .push(value);
        }
        groups
            .into_iter()
            .map(|((_, _, field, path), values)| {
                let server = match path {
                    Path::Vpn => "via-vip",
                    Path::Direct => "direct-dns",
                };
                json!({(field):values,"server":server})
            })
            .collect()
    }

    pub fn compile(&self, tun: bool, interactive: Option<&str>, block_quic: bool) -> Vec<Value> {
        let mut domain_groups: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut private_ip_groups: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut public_v6_ip_groups: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut public_v4_ip_groups: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut proc_groups: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut domains = false;
        for r in &self.rules {
            let Some((priority, depth, field)) = r.target.group() else {
                continue;
            };
            let value = match &r.target {
                Target::Exact(domain) => domain.clone(),
                _ => r.target.display(),
            };
            if priority < 2 {
                domains = true;
                domain_groups
                    .entry((priority, depth, field, r.path))
                    .or_default()
                    .push(value);
            } else if priority == 2 {
                let target_map = match &r.target {
                    Target::Network(ip_str, bits) => match ip_str.parse::<IpAddr>() {
                        Ok(ip) if is_private_cidr(ip, *bits) => &mut private_ip_groups,
                        Ok(IpAddr::V6(_)) => &mut public_v6_ip_groups,
                        _ => &mut public_v4_ip_groups,
                    },
                    _ => &mut public_v4_ip_groups,
                };
                target_map
                    .entry((priority, depth, field, r.path))
                    .or_default()
                    .push(value);
            } else {
                proc_groups
                    .entry((priority, depth, field, r.path))
                    .or_default()
                    .push(value);
            }
        }
        let mut rules = Vec::new();
        // 1. Преамбула TUN.
        if tun {
            rules.push(json!({"inbound":"vpn-in","port":53,"action":"hijack-dns"}));
            // Не даём DoT (порт 853) уйти напрямую, даже если маршрут по умолчанию Direct.
            rules.push(json!({"inbound":"vpn-in","port":853,"action":"route","outbound":"vip"}));
            // Никогда не отправляем адреса собственного адаптера в direct.
            rules.push(json!({
                "inbound":"vpn-in",
                "ip_cidr":["172.30.250.0/30","fdfe:dcba:9876::/126"],
                "action":"reject","no_drop":true
            }));
        }
        // Ставим блокировку QUIC и интерактивный UDP только перед соответствующим правилом VPN,
        // сохраняя все более приоритетные решения.
        let udp = |tag: &str| {
            json!({"network":"udp","port_range":["1:442","444:65535"],
                "action":"route","outbound":tag})
        };
        let push_groups =
            |rules: &mut Vec<Value>,
             groups: BTreeMap<(u8, u8, &'static str, Path), Vec<String>>| {
                for ((_, _, field, path), values) in groups {
                    if path == Path::Vpn {
                        if block_quic {
                            rules.push(json!({
                                "network":"udp",
                                "port":443,
                                (field):values,
                                "action":"reject","no_drop":true
                            }));
                        }
                        if let Some(tag) = interactive {
                            let mut rule = udp(tag);
                            rule[field] = json!(values);
                            rules.push(rule);
                        }
                    }
                    rules.push(json!({(field):values,"action":"route","outbound":path.tag()}));
                }
            };
        // 2. Явные пользовательские частные сети важнее автоправила ip_is_private.
        push_groups(&mut rules, private_ip_groups);
        // 3. Частные и локальные адреса идут напрямую ДО sniff, чтобы не ждать 150 мс
        // на LAN-запросах и не дать правилам процессов перехватить локальный трафик.
        rules.push(json!({"ip_is_private":true,"action":"route","outbound":"direct"}));
        // 4. В TUN явные публичные IPv6-правила, затем блокировка остального IPv6.
        let mut public_v6_ip_groups = Some(public_v6_ip_groups);
        if tun {
            if let Some(groups) = public_v6_ip_groups.take() {
                push_groups(&mut rules, groups);
            }
            rules.push(json!({"ip_cidr":["::/0"],"action":"reject","no_drop":true}));
        }
        // 5. Если есть доменные правила — sniff с учётом активных семейств адресов.
        let has_direct_domains = self.rules.iter().any(|r| {
            r.path == Path::Direct && matches!(r.target, Target::Domain(_) | Target::Exact(_))
        });
        if domains {
            let sniff_cidr = if tun {
                json!(["0.0.0.0/0"])
            } else {
                json!(["0.0.0.0/0", "::/0"])
            };
            rules.push(
                json!({"ip_cidr":sniff_cidr,"network":"tcp","port":[80,443,8080,8443],
                "action":"sniff","sniffer":["http","tls"],"timeout":"150ms"}),
            );
            if !(block_quic && self.default == Path::Vpn && !has_direct_domains) {
                rules.push(json!({"ip_cidr":sniff_cidr,"network":"udp","port":443,
                    "action":"sniff","sniffer":["quic"],"timeout":"150ms"}));
            }
        }
        // 6. Домены (Exact, затем Domain от самых глубоких) — строго ДО публичных IPv4-правил.
        push_groups(&mut rules, domain_groups);
        // 7. Публичные IPv4-правила (и публичные IPv6-правила вне TUN).
        push_groups(&mut rules, public_v4_ip_groups);
        if let Some(groups) = public_v6_ip_groups.take() {
            push_groups(&mut rules, groups);
        }
        // 8. Правила процессов (File, затем Program).
        push_groups(&mut rules, proc_groups);
        // Общее имя ECH и известные браузерные резолверы. Явные исключения
        // владельца применены выше. Отдельные правила нужны для запросов без SNI.
        if tun && self.default == Path::Direct {
            for (field, values) in [("domain", SECURE_DNS_HOSTS), ("ip_cidr", SECURE_DNS_IPS)] {
                if block_quic {
                    rules.push(json!({(field):values,"network":"udp","port":443,"action":"reject","no_drop":true}));
                }
                rules.push(json!({(field):values,"port":443,"action":"route","outbound":"vip"}));
            }
        }
        // 10. Хвост по умолчанию для VPN.
        if self.default == Path::Vpn {
            if block_quic {
                rules.push(json!({"network":"udp","port":443,"action":"reject","no_drop":true}));
            }
            if let Some(tag) = interactive {
                rules.push(udp(tag));
            }
        }
        rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_and_serialize() {
        let mut policy = Policy::default();
        policy.insert("https://пример.рф:443/путь?q=private#abc\n*.Example.org.\n=Example.org\n[2001:db8::1]\n[2001:db8::]/32\n192.0.2.0/24\nFirefox.exe\n\"C:\\Games\\First App.exe\"",Path::Direct).unwrap();
        policy
            .insert("EXAMPLE.ORG\nfirefox.EXE", Path::Vpn)
            .unwrap();
        policy.validate().unwrap();
        assert_eq!(policy.rules.len(), 8);
        assert_eq!(policy.rules[0].target.display(), "xn--e1afmkfd.xn--p1ai");
        assert_eq!(policy.rules[1].path, Path::Vpn);
        assert_eq!(policy.rules[2].path, Path::Direct);
        assert_eq!(policy.rules[3].target.display(), "2001:db8::1/128");
        assert_eq!(policy.rules[4].target.display(), "2001:db8::/32");
        assert_eq!(policy.rules[6].path, Path::Vpn);
        assert!(!serde_json::to_string(&policy).unwrap().contains("private"));
    }

    #[test]
    fn invalid_batch_is_atomic() {
        let mut policy = Policy::default();
        for invalid in [
            "*",
            "https://a:b@s.example",
            "127.0.0.1",
            "127.0.0.0/8",
            "127.0.0.1/24",
            "126.0.0.0/7",
            "::1",
            "::",
            "0.0.0.0",
            "224.0.0.0/4",
            "ff02::/16",
            "2001:db8::/129",
            "[192.0.2.0]/24",
            "192.0.2.1/path",
            "192.0.2.1/",
            "[2001:db8::1]/path",
            "0.0.0.0/0",
            "*.org",
            "https://a..org/",
            "a*b.exe",
            "C:\\Games\\..\\Test.exe",
            "..\\x.exe",
            "mailto:user@example.org",
        ] {
            assert!(
                policy
                    .insert(&format!("foo.example\n{invalid}"), Path::Direct)
                    .is_err(),
                "{invalid}"
            );
            assert!(policy.rules.is_empty());
        }
    }
    #[test]
    fn priority_and_batching() {
        let mut policy = Policy::default();
        policy
            .insert(
                "example.org\n10.0.0.0/8\n203.0.113.0/24\nbrowser.exe",
                Path::Direct,
            )
            .unwrap();
        policy
            .insert(
                "sub.example.org\n=example.org\n10.0.1.0/24\n2001:db8::/32\nC:\\Programs\\browser.exe",
                Path::Vpn,
            )
            .unwrap();
        let rules = policy.compile(true, None, false);
        let order: Vec<&str> = rules
            .iter()
            .filter_map(|r| r["outbound"].as_str())
            .collect();
        // Порядок: port 853 -> vip, частные ip_cidr (узкий vip, широкий direct),
        // ip_is_private -> direct, публичный IPv6 (vip), [::/0 reject],
        // sniff (150ms, только 0.0.0.0/0 в TUN), домены (=exact vip, sub vip, example direct),
        // публичный IPv4 (direct), процессы (path vip, name direct).
        assert_eq!(
            order,
            [
                "vip", "vip", "direct", "direct", "vip", "vip", "vip", "direct", "direct", "vip",
                "direct"
            ]
        );
        assert_eq!(rules[0]["action"], "hijack-dns");
        assert_eq!(rules[1]["port"], 853);
        assert_eq!(rules[1]["outbound"], "vip");
        assert_eq!(rules[2]["action"], "reject");
        assert_eq!(
            rules[2]["ip_cidr"],
            json!(["172.30.250.0/30", "fdfe:dcba:9876::/126"])
        );
        let priv_pos = rules
            .iter()
            .position(|r| r["ip_is_private"] == true)
            .unwrap();
        let pub_v6_pos = rules
            .iter()
            .position(|r| r["ip_cidr"] == json!(["2001:db8::/32"]))
            .unwrap();
        let v6_reject_pos = rules
            .iter()
            .position(|r| r["ip_cidr"] == json!(["::/0"]) && r["action"] == "reject")
            .unwrap();
        let sniff_pos = rules.iter().position(|r| r["action"] == "sniff").unwrap();
        let domain_pos = rules
            .iter()
            .position(|r| r["domain"] == json!(["example.org"]))
            .unwrap();
        let pub_v4_pos = rules
            .iter()
            .position(|r| r["ip_cidr"] == json!(["203.0.113.0/24"]))
            .unwrap();
        assert!(priv_pos < pub_v6_pos);
        assert!(pub_v6_pos < v6_reject_pos);
        assert!(v6_reject_pos < sniff_pos);
        assert_eq!(rules[sniff_pos]["timeout"], "150ms");
        assert_eq!(rules[sniff_pos]["ip_cidr"], json!(["0.0.0.0/0"]));
        assert!(domain_pos < pub_v4_pos);
        let split = policy.compile(true, Some("interactive"), false);
        let original: Vec<_> = split
            .iter()
            .filter(|r| r["outbound"] != "interactive")
            .cloned()
            .collect();
        assert_eq!(original, rules);
        for pair in split
            .windows(2)
            .filter(|p| p[0]["outbound"] == "interactive")
        {
            let mut first = pair[0].clone();
            let obj = first.as_object_mut().unwrap();
            assert_eq!(obj.remove("network"), Some(json!("udp")));
            assert_eq!(
                obj.remove("port_range"),
                Some(json!(["1:442", "444:65535"]))
            );
            first["outbound"] = json!("vip");
            assert_eq!(first, pair[1]);
        }
        let non_tun = policy.compile(false, None, false);
        let non_tun_sniff = non_tun.iter().find(|r| r["action"] == "sniff").unwrap();
        assert_eq!(non_tun_sniff["ip_cidr"], json!(["0.0.0.0/0", "::/0"]));
        assert!(format!("{non_tun:?}").contains("process_"));
        let mut many = Policy::default();
        let sites: Vec<_> = (0..4096).map(|i| format!("site{i}.example")).collect();
        many.insert(&sites.join("\n"), Path::Direct).unwrap();
        assert_eq!(
            many.compile(false, None, false)
                .iter()
                .filter(|v| v.get("domain_suffix").is_some())
                .count(),
            1
        );
        assert!(many.insert("overflow.example", Path::Vpn).is_err());
        assert_eq!(many.rules.len(), 4096);
        let default_rules = Policy::default().compile(true, None, false);
        assert_eq!(default_rules.len(), 5);
        assert_eq!(default_rules[0]["action"], "hijack-dns");
        assert_eq!(default_rules[1]["port"], 853);
        assert_eq!(default_rules[1]["outbound"], "vip");
        assert_eq!(default_rules[2]["action"], "reject");
        assert_eq!(default_rules[3]["ip_is_private"], true);
        assert_eq!(default_rules[3]["outbound"], "direct");
        assert_eq!(default_rules[4]["ip_cidr"], json!(["::/0"]));
        assert_eq!(default_rules[4]["action"], "reject");
        let local_rules = Policy::default().compile(false, None, false);
        assert_eq!(local_rules.len(), 1);
        assert_eq!(local_rules[0]["ip_is_private"], true);
    }

    #[test]
    fn domain_before_public_ip_and_private_before_ip_is_private() {
        assert!(is_private_cidr("10.0.1.0".parse().unwrap(), 24));
        assert!(!is_private_cidr("10.0.0.0".parse().unwrap(), 7));
        assert!(is_private_cidr("172.16.0.0".parse().unwrap(), 12));
        assert!(!is_private_cidr("172.16.0.0".parse().unwrap(), 11));
        assert!(is_private_cidr("192.168.1.0".parse().unwrap(), 24));
        assert!(is_private_cidr("100.64.0.0".parse().unwrap(), 10));
        assert!(is_private_cidr("169.254.1.0".parse().unwrap(), 24));
        assert!(is_private_cidr("fe80::".parse().unwrap(), 10));
        assert!(is_private_cidr("fd00::".parse().unwrap(), 8));
        assert!(!is_private_cidr("2001:db8::".parse().unwrap(), 32));
        assert!(!is_private_cidr("198.51.100.0".parse().unwrap(), 24));

        let mut policy = Policy::default();
        policy.insert("198.51.100.0/24", Path::Direct).unwrap();
        policy.insert("10.10.0.0/16", Path::Vpn).unwrap();
        policy.insert("api.example.org", Path::Vpn).unwrap();
        let rules = policy.compile(true, None, false);
        let priv_user = rules
            .iter()
            .position(|r| r["ip_cidr"] == json!(["10.10.0.0/16"]) && r["outbound"] == "vip")
            .unwrap();
        let ip_priv = rules
            .iter()
            .position(|r| r["ip_is_private"] == true && r["outbound"] == "direct")
            .unwrap();
        let dom = rules
            .iter()
            .position(|r| r["domain_suffix"] == json!(["api.example.org"]))
            .unwrap();
        let pub_ip = rules
            .iter()
            .position(|r| r["ip_cidr"] == json!(["198.51.100.0/24"]))
            .unwrap();
        assert!(priv_user < ip_priv);
        assert!(dom < pub_ip);
    }

    #[test]
    fn block_quic_applies_only_to_vpn_rules_and_default() {
        let mut vpn_default = Policy::default();
        vpn_default
            .insert("direct.example.org", Path::Direct)
            .unwrap();
        vpn_default.insert("vpn.example.org", Path::Vpn).unwrap();
        let on = vpn_default.compile(true, Some("vip-interactive"), true);
        let off = vpn_default.compile(true, Some("vip-interactive"), false);
        let is_quic_reject =
            |r: &Value| r["network"] == "udp" && r["port"] == 443 && r["action"] == "reject";
        // Для vpn.example.org QUIC reject стоит строго перед interactive и route.
        let qr_pos = on
            .iter()
            .position(|r| is_quic_reject(r) && r["domain_suffix"] == json!(["vpn.example.org"]))
            .unwrap();
        let inter_pos = on
            .iter()
            .position(|r| {
                r["outbound"] == "vip-interactive"
                    && r["domain_suffix"] == json!(["vpn.example.org"])
            })
            .unwrap();
        let route_pos = on
            .iter()
            .position(|r| {
                r["outbound"] == "vip" && r["domain_suffix"] == json!(["vpn.example.org"])
            })
            .unwrap();
        assert!(qr_pos < inter_pos && inter_pos < route_pos);
        // Для direct.example.org QUIC не блокируется.
        assert!(!on
            .iter()
            .any(|r| is_quic_reject(r) && r["domain_suffix"] == json!(["direct.example.org"])));
        // В хвосте default == Vpn QUIC reject стоит перед default interactive.
        let tail_qr = on
            .iter()
            .position(|r| is_quic_reject(r) && r.get("domain_suffix").is_none())
            .unwrap();
        let tail_inter = on
            .iter()
            .position(|r| r["outbound"] == "vip-interactive" && r.get("domain_suffix").is_none())
            .unwrap();
        assert!(tail_qr < tail_inter);
        assert!(!off.iter().any(is_quic_reject));

        // При default == Direct в хвосте нет QUIC reject, но правило VPN его сохраняет,
        // и в TUN добавляется маршрут браузерного DoH через VPN.
        let mut direct_default = vpn_default.clone();
        direct_default.default = Path::Direct;
        let on_direct = direct_default.compile(true, None, true);
        assert!(on_direct
            .iter()
            .any(|r| r["domain"] == json!(SECURE_DNS_HOSTS)
                && r["outbound"] == "vip"
                && r["port"] == 443));
        assert!(on_direct
            .iter()
            .any(|r| r["ip_cidr"] == json!(SECURE_DNS_IPS)
                && r["outbound"] == "vip"
                && r["port"] == 443));
        for rules in [&on_direct, &on, &off] {
            assert!(rules
                .iter()
                .filter(|r| r["action"] == "reject")
                .all(|r| r["no_drop"] == true));
        }
        let no_block = direct_default.compile(true, None, false);
        assert!(no_block
            .iter()
            .any(|r| r["ip_cidr"] == json!(SECURE_DNS_IPS)
                && r["network"].is_null()
                && r["outbound"] == "vip"));
        assert!(!no_block.iter().any(is_quic_reject));

        // При block_quic && default == Vpn && нет прямых доменов QUIC-sniff пропускается.
        let mut vpn_only = Policy::default();
        vpn_only.insert("vpn.example.org", Path::Vpn).unwrap();
        let no_quic_sniff = vpn_only.compile(true, None, true);
        assert!(!no_quic_sniff
            .iter()
            .any(|r| r["action"] == "sniff" && r["network"] == "udp"));
        assert!(vpn_default
            .compile(true, None, true)
            .iter()
            .any(|r| r["action"] == "sniff" && r["network"] == "udp"));
    }
}
