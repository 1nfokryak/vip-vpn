use crate::profile::{Endpoint, Profile, MAX_PROFILES};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    ptr::null,
    time::Duration,
};
use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
use zeroize::{Zeroize, Zeroizing};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum Mode {
    #[default]
    Tun,
    System,
    Local,
}
impl Mode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tun => "VPN (TUN)",
            Self::System => "Прокси Windows",
            Self::Local => "Локальный прокси",
        }
    }
}
fn is_false(v: &bool) -> bool {
    !*v
}
fn yes() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Settings {
    pub mode: Mode,
    pub port: u16,
    pub mtu: u16,
    pub dns: String,
    pub probe: String,
    pub tray: bool,
    pub retry: bool,
    pub auto: bool,
    pub routes: crate::routing::Policy,
    pub secure_dns: bool,
    #[serde(default = "yes")]
    pub block_quic: bool,
    pub strict: bool,
    pub tls_retry: bool,
    pub network_lock: bool,
    pub reserve: Option<[u8; 32]>,
    #[serde(default)]
    pub bridge: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_pause: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_pause_packages: Vec<String>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::Tun,
            port: 20808,
            mtu: 1400,
            dns: "9.9.9.9".to_owned(),
            probe: "https://www.gstatic.com/generate_204".to_owned(),
            tray: true,
            retry: true,
            auto: false,
            routes: Default::default(),
            secure_dns: true,
            block_quic: true,
            strict: true,
            tls_retry: true,
            network_lock: false,
            reserve: None,
            bridge: None,
            auto_pause: false,
            auto_pause_packages: Vec::new(),
        }
    }
}
impl Settings {
    pub fn validate(&self) -> Result<()> {
        self.routes.validate()?;
        ensure!(self.port >= 1024, "Укажите порт от 1024 до 65535.");
        ensure!(
            (1280..=1500).contains(&self.mtu),
            "Допустимый MTU от 1280 до 1500."
        );
        let ip = self
            .dns
            .parse::<std::net::IpAddr>()
            .ok()
            .context("Укажите IP-адрес DNS-сервера.")?;
        ensure!(ip.is_ipv4(), "Укажите IPv4-адрес DNS-сервера.");
        ensure!(
            !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast(),
            "Укажите внешний DNS-сервер."
        );
        let url = url::Url::parse(&self.probe)
            .ok()
            .context("Введите HTTPS-адрес для проверки.")?;
        ensure!(
            url.scheme() == "https"
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none(),
            "Нужен адрес HTTPS без логина и пароля."
        );
        ensure!(
            is_public_probe_host(&url),
            "Адрес проверки HTTPS не должен вести на локальную или частную сеть."
        );
        Ok(())
    }
}

fn is_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && a != 0
        && a < 224
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 192 && b == 0 && c == 0)
        && !(a == 198 && matches!(b, 18 | 19))
}

fn public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_public_ipv4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ipv4(v4);
            }
            let seg = v6.segments();
            // Глобальные unicast, без переходных туннелей и документации.
            (seg[0] & 0xe000) == 0x2000
                && seg[0] != 0x2002
                && !(seg[0] == 0x2001 && matches!(seg[1], 0 | 0xdb8))
        }
    }
}

fn is_public_probe_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => is_public_ipv4(ip),
        Some(url::Host::Ipv6(ip)) => public_ip(ip.into()),
        Some(url::Host::Domain(host)) => {
            let name = host.trim_end_matches('.');
            name.contains('.')
                && !name.split('.').any(str::is_empty)
                && !["localhost", "local", "internal", "lan", "home.arpa"]
                    .iter()
                    .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
        }
        None => false,
    }
}

fn resolve_public(netloc: &str) -> std::io::Result<Vec<std::net::SocketAddr>> {
    use std::net::ToSocketAddrs;
    // Проверяем те же адреса, к которым подключится ureq, без повторного DNS.
    let addresses: Vec<_> = netloc.to_socket_addrs()?.collect();
    if addresses.is_empty() || addresses.iter().any(|a| !public_ip(a.ip())) {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(addresses)
}

#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct State {
    pub profiles: Vec<Profile>,
    pub selected: usize,
    pub settings: Settings,
}
impl State {
    pub fn reserve_index(&self) -> Option<usize> {
        let id = self.settings.reserve?;
        self.profiles.iter().position(|p| p.identity() == id)
    }
    pub fn bridge_index(&self) -> Option<usize> {
        let id = self.settings.bridge?;
        self.profiles.iter().position(|p| p.identity() == id)
    }
    pub fn current(&self) -> Option<&Profile> {
        self.profiles.get(self.selected)
    }
    pub fn validate(&self) -> Result<()> {
        self.settings.validate()?;
        ensure!(
            self.profiles.len() <= MAX_PROFILES,
            "Допускается до {MAX_PROFILES} профилей."
        );
        for p in &self.profiles {
            Endpoint::parse(&p.key)?;
        }
        Ok(())
    }
    pub fn merge(&mut self, profiles: Vec<Profile>) -> Result<usize> {
        let mut added = 0;
        for (i, p) in profiles.into_iter().enumerate() {
            let index = match self.profiles.iter().position(|v| v.key == p.key) {
                Some(n) => n,
                None => {
                    self.profiles.push(p);
                    added += 1;
                    self.profiles.len() - 1
                }
            };
            if i == 0 {
                self.selected = index;
            }
        }
        self.validate()?;
        Ok(added)
    }
    pub fn load() -> Result<Self> {
        load_state_with_backup(&data_path("profiles")?)
    }
    pub fn save(&self) -> Result<()> {
        self.validate()?;
        save_data("profiles", self)
    }
    pub fn apply_bundle(&mut self, bundle: Bundle) -> Result<usize> {
        bundle.settings.validate()?;
        let mut next = self.clone();
        next.settings = bundle.settings;
        // Выбор доверенного резерва и моста принадлежит владельцу ПК. Файл не может
        // назначить свой ключ или снять ранее включённую защиту.
        next.settings.reserve = self.settings.reserve;
        next.settings.bridge = self.settings.bridge;
        next.settings.network_lock |= self.settings.network_lock;
        if self.settings.network_lock && self.settings.mode == Mode::Tun {
            next.settings.mode = Mode::Tun;
        }
        next.settings.strict |= self.settings.strict;
        next.settings.secure_dns |= self.settings.secure_dns;
        for profile in &bundle.profiles {
            Endpoint::parse(&profile.key)?.check_security(next.settings.strict)?;
        }
        let added = if bundle.profiles.is_empty() {
            0
        } else {
            next.merge(bundle.profiles)?
        };
        if next.reserve_index().is_none() {
            next.settings.reserve = None;
        }
        if next.bridge_index().is_none() {
            next.settings.bridge = None;
        }
        next.validate()?;
        *self = next;
        Ok(added)
    }
}

pub const BUNDLE_FORMAT: &str = "vip-vpn-config";
pub const BUNDLE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone)]
pub struct Bundle {
    pub format: String,
    pub version: u32,
    pub settings: Settings,
    #[serde(default)]
    pub profiles: Vec<Profile>,
}

impl Bundle {
    pub fn is_bundle_text(raw: &str) -> bool {
        let trimmed = raw.trim_start_matches('\u{feff}').trim_start();
        trimmed.starts_with('{') && trimmed.contains(BUNDLE_FORMAT)
    }

    pub fn export_settings(settings: &Settings) -> Result<String> {
        let mut clean = settings.clone();
        clean.reserve = None;
        clean.bridge = None;
        clean.validate()?;
        let bundle = Self {
            format: BUNDLE_FORMAT.to_owned(),
            version: BUNDLE_VERSION,
            settings: clean,
            profiles: Vec::new(),
        };
        serde_json::to_string_pretty(&bundle).context("Не удалось сформировать файл конфигурации.")
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim_start_matches('\u{feff}');
        ensure!(
            raw.len() <= 1024 * 1024,
            "Файл конфигурации слишком большой."
        );
        let mut bundle: Self = serde_json::from_str(raw)
            .ok()
            .context("Неверный формат файла конфигурации VIP VPN.")?;
        ensure!(
            bundle.format == BUNDLE_FORMAT,
            "Этот файл не является конфигурацией VIP VPN."
        );
        ensure!(
            bundle.version == BUNDLE_VERSION,
            "Неподдерживаемая версия файла конфигурации ({}).",
            bundle.version
        );
        bundle.settings.validate()?;
        ensure!(
            bundle.profiles.len() <= MAX_PROFILES,
            "Допускается до {MAX_PROFILES} профилей."
        );
        for p in &mut bundle.profiles {
            *p = Profile::new(&p.key, &p.name)?;
            Endpoint::parse(&p.key)?.check_security(bundle.settings.strict)?;
        }
        bundle.settings.reserve = None;
        bundle.settings.bridge = None;
        Ok(bundle)
    }
}

pub(crate) fn protect(data: &mut [u8], encrypt: bool) -> Result<Vec<u8>> {
    ensure!(
        data.len() < 16 * 1024 * 1024,
        "Слишком большой файл профилей."
    );
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_mut_ptr(),
    };
    unsafe {
        let mut out = CRYPT_INTEGER_BLOB::default();
        let ok = if encrypt {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        ensure!(
            ok != 0,
            "Windows не удалось {} данные для этой учётной записи.",
            if encrypt {
                "защитить"
            } else {
                "расшифровать"
            }
        );
        if out.cbData == 0 || out.pbData.is_null() {
            if !out.pbData.is_null() {
                LocalFree(out.pbData.cast());
            }
            bail!("Windows вернула пустой буфер при обработке данных.");
        }
        let slice = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let bytes = slice.to_vec();
        slice.zeroize();
        LocalFree(out.pbData.cast());
        Ok(bytes)
    }
}
pub fn app_dir() -> Result<PathBuf> {
    let d =
        PathBuf::from(std::env::var_os("LOCALAPPDATA").context("Папка LocalAppData недоступна.")?)
            .join("VIP VPN");
    fs::create_dir_all(&d)?;
    Ok(d)
}
pub fn data_path(name: &str) -> Result<PathBuf> {
    Ok(app_dir()?.join(format!("{name}.dpapi")))
}
fn rename_with_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut last = None;
    for attempt in 0..5 {
        match fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(e) if attempt < 4 && matches!(e.raw_os_error(), Some(5) | Some(32) | Some(33)) => {
                last = Some(e);
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("rename failed")))
}

pub(crate) fn backup_path(file: &Path) -> PathBuf {
    let mut name = file.file_name().unwrap_or_default().to_os_string();
    name.push(".bak");
    file.with_file_name(name)
}

fn write_atomic(dst: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let id = getrandom::u64().map_err(|_| std::io::Error::other("random failed"))?;
    let tmp = dst.with_extension(format!("{id:016x}.tmp"));
    let mut f = fs::File::create_new(&tmp)?;
    let written = f.write_all(bytes).and_then(|_| f.sync_all());
    drop(f);
    if let Err(error) = written.and_then(|_| rename_with_retry(&tmp, dst)) {
        let _ = fs::remove_file(tmp);
        return Err(error);
    }
    Ok(())
}

pub(crate) fn backup_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    if fs::metadata(src)?.len() >= 16 * 1024 * 1024 {
        return Err(std::io::Error::other("backup source too large"));
    }
    let bytes = fs::read(src)?;
    write_atomic(dst, &bytes)
}

pub(crate) fn recover_state(plain: &[u8]) -> Result<State> {
    let mut s: State = serde_json::from_slice(plain)
        .ok()
        .context("Проверьте файл настроек. Содержимое не распознано.")?;
    s.settings.validate()?;
    ensure!(
        s.profiles.len() <= MAX_PROFILES,
        "Допускается до {MAX_PROFILES} профилей."
    );
    let old_selected = s.selected;
    let mut new_selected = None;
    let mut kept = Vec::with_capacity(s.profiles.len());
    for (idx, p) in s.profiles.into_iter().enumerate() {
        if Endpoint::parse(&p.key).is_ok() {
            if idx == old_selected {
                new_selected = Some(kept.len());
            }
            kept.push(p);
        }
    }
    s.profiles = kept;
    s.selected =
        new_selected.unwrap_or_else(|| old_selected.min(s.profiles.len().saturating_sub(1)));
    if s.reserve_index().is_none() {
        s.settings.reserve = None;
    }
    if s.bridge_index().is_none() {
        s.settings.bridge = None;
    }
    s.validate()?;
    Ok(s)
}

fn load_state_from_file(file: &Path) -> Result<State> {
    ensure!(
        fs::metadata(file)?.len() < 16 * 1024 * 1024,
        "Неверный размер файла профилей."
    );
    let mut sealed = fs::read(file)?;
    let plain = Zeroizing::new(protect(&mut sealed, false)?);
    recover_state(&plain)
}

pub(crate) fn load_state_with_backup(primary: &Path) -> Result<State> {
    let backup = backup_path(primary);
    let primary_exists = primary.try_exists()?;
    let backup_exists = backup.try_exists().unwrap_or(false);
    if !primary_exists {
        return if backup_exists {
            load_state_from_file(&backup)
        } else {
            Ok(State::default())
        };
    }
    match load_state_from_file(primary) {
        Ok(s) => Ok(s),
        Err(primary_err) => {
            if backup_exists {
                if let Ok(s) = load_state_from_file(&backup) {
                    return Ok(s);
                }
            }
            Err(primary_err)
        }
    }
}

pub fn save_data<T: Serialize>(name: &str, value: &T) -> Result<()> {
    let file = data_path(name)?;
    let mut plain = Zeroizing::new(serde_json::to_vec(value)?);
    let sealed = protect(&mut plain, true)?;
    ensure!(
        sealed.len() < 16 * 1024 * 1024,
        "Слишком большой файл профилей."
    );
    if name == "profiles" && file.is_file() {
        let _ = backup_file(&file, &backup_path(&file));
    }
    write_atomic(&file, &sealed)?;
    Ok(())
}
pub fn load_data<T: serde::de::DeserializeOwned>(name: &str) -> Result<Option<T>> {
    let file = data_path(name)?;
    if !file.try_exists()? {
        return Ok(None);
    }
    ensure!(
        fs::metadata(&file)?.len() < 16 * 1024 * 1024,
        "Неверный размер файла профилей."
    );
    let mut sealed = fs::read(file)?;
    let plain = Zeroizing::new(protect(&mut sealed, false)?);
    Ok(Some(serde_json::from_slice(&plain).ok().context(
        "Проверьте файл настроек. Содержимое не распознано.",
    )?))
}

pub fn read_file(path: &Path) -> Result<String> {
    ensure!(
        fs::metadata(path)?.len() <= 12 * 1024 * 1024,
        "Размер файла превышает 12 МБ."
    );
    let bytes = fs::read(path)?;
    if image::guess_format(&bytes).is_ok() {
        let mut reader =
            image::ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format()?;
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(4800);
        limits.max_image_height = Some(4800);
        limits.max_alloc = Some(96 * 1024 * 1024);
        reader.limits(limits);
        let luma = reader
            .decode()
            .ok()
            .context("Не удалось открыть изображение.")?
            .into_luma8();
        let mut decoder = quircs::Quirc::default();
        let mut keys = vec![];
        for code in decoder
            .identify(luma.width() as usize, luma.height() as usize, &luma)
            .flatten()
        {
            if let Ok(qr) = code.decode() {
                if let Ok(s) = String::from_utf8(qr.payload) {
                    keys.push(s);
                }
            }
        }
        ensure!(
            !keys.is_empty(),
            "QR-код не прочитан. Выберите более чёткое изображение."
        );
        Ok(keys.join("\r\n"))
    } else {
        ensure!(bytes.len() <= 1048576, "Текстовый файл больше 1 МБ.");
        String::from_utf8(bytes)
            .ok()
            .context("Нужен текст UTF-8 или изображение QR-кода.")
    }
}

pub fn subscription(link: &str, proxy: Option<&str>) -> Result<Vec<Profile>> {
    let url = url::Url::parse(link.trim())
        .ok()
        .context("Неверная ссылка подписки.")?;
    ensure!(
        url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none(),
        "Подписка требует HTTPS."
    );
    ensure!(
        is_public_probe_host(&url),
        "Подписка требует публичного HTTPS-адреса."
    );
    let mut builder = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(14))
        .redirects(0)
        .try_proxy_from_env(false)
        .https_only(true)
        .user_agent(concat!("VIP-VPN/", env!("CARGO_PKG_VERSION")));
    if let Some(p) = proxy.map(str::trim).filter(|s| !s.is_empty()) {
        let proxy_cfg = ureq::Proxy::new(p).context("Некорректный адрес прокси для подписки.")?;
        builder = builder.proxy(proxy_cfg);
    } else {
        builder = builder.resolver(resolve_public);
    }
    let agent = builder.build();
    let response = agent
        .get(url.as_str())
        .call()
        .ok()
        .context("Не удалось скачать подписку. Проверьте адрес и сеть.")?;
    if response.status() != 200 {
        bail!("Нужна прямая HTTPS-ссылка на список ключей.");
    }
    read_subscription(response.into_reader())
}

fn read_subscription(reader: impl Read) -> Result<Vec<Profile>> {
    let mut text = Zeroizing::new(String::new());
    reader
        .take(1048577)
        .read_to_string(&mut text)
        .ok()
        .context("Ошибка чтения подписки.")?;
    ensure!(text.len() <= 1048576, "Размер подписки превышает 1 МБ.");
    Profile::list(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn qr_import() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/qr-test.png");
        let text = read_file(&path).unwrap();
        let profiles = Profile::list(&text).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].name, "QR-test");
    }
    #[test]
    fn dpapi_round_trip() {
        let mut raw = b"unique-private-test-credential".to_vec();
        let mut enc = protect(&mut raw, true).unwrap();
        assert!(!enc.windows(raw.len()).any(|s| s == raw));
        assert_eq!(protect(&mut enc, false).unwrap(), raw);
        let idx = enc.len() / 2;
        enc[idx] ^= 42;
        assert!(protect(&mut enc, false).is_err());
    }
    #[test]
    fn duplicates() {
        let mut s = State::default();
        let p = Profile::new("hy2://pass@example.org", "").unwrap();
        assert_eq!(s.merge(vec![p.clone(), p]).unwrap(), 1);
        assert_eq!(s.profiles.len(), 1);
    }
    #[test]
    fn subscription_rejects_non_public_targets_before_request() {
        for host in [
            "localhost.",
            "local",
            "router.lan",
            "host.internal",
            "127.1",
            "0x7f000001",
            "0.0.0.0",
            "100.64.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "198.18.0.1",
            "[::ffff:127.0.0.1]",
            "[::1]",
            "[fc00::1]",
            "[64:ff9b::a9fe:a9fe]",
        ] {
            let link = format!("https://{host}/subscription");
            assert!(!is_public_probe_host(&url::Url::parse(&link).unwrap()));
            for proxy in [None, Some("http://127.0.0.1:1")] {
                assert!(subscription(&link, proxy)
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("публичного"));
            }
        }
        assert!(resolve_public("127.0.0.1:443").is_err());
        assert_eq!(resolve_public("9.9.9.9:443").unwrap().len(), 1);
    }

    #[test]
    fn verify_settings() {
        let mut s = Settings {
            probe: "http://example.org/".into(),
            ..Settings::default()
        };
        assert!(s.validate().is_err());
        s.probe = "https://example.org/".into();
        s.mtu = 256;
        assert!(s.validate().is_err());
        s.mtu = 1400;
        s.port = 0;
        assert!(s.validate().is_err());
        s.port = 4000;
        s.dns = "127.0.0.1".into();
        assert!(s.validate().is_err());
        s.dns = "2001:4860:4860::8888".into();
        assert!(s.validate().is_err());
        s.dns = "::1".into();
        assert!(s.validate().is_err());
        s.dns = "9.9.9.9".into();
        for bad_probe in [
            "https://127.0.0.1/",
            "https://10.0.0.1/",
            "https://172.16.0.1/",
            "https://192.168.1.1/",
            "https://169.254.1.1/",
            "https://localhost/",
            "https://foo.localhost/",
            "https://router.local/",
            "https://[::1]/",
            "https://[fc00::1]/",
            "https://[fe80::1]/",
            "https://100.64.0.1/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:10.0.0.1]/",
            "https://[::ffff:100.64.0.1]/",
        ] {
            s.probe = bad_probe.into();
            assert!(
                s.validate().is_err(),
                "expected rejected probe: {bad_probe}"
            );
        }
        s.probe = "https://www.gstatic.com/generate_204".into();
        assert!(s.validate().is_ok());
    }

    #[test]
    fn rename_with_retry_replaces_target() {
        let dir = std::env::temp_dir().join(format!(
            "vip-vpn-rename-test-{}-{}",
            getrandom::u64().unwrap(),
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("a.tmp");
        let dst = dir.join("b.dpapi");
        fs::write(&src, b"new").unwrap();
        fs::write(&dst, b"old").unwrap();
        rename_with_retry(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"new");
        assert!(!src.exists());
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn bundle_round_trip_and_export_strips_keys() {
        let mut s = Settings {
            network_lock: true,
            reserve: Some([7; 32]),
            ..Settings::default()
        };
        s.routes
            .insert("example.org", crate::routing::Path::Vpn)
            .unwrap();
        let exported = Bundle::export_settings(&s).unwrap();
        assert!(Bundle::is_bundle_text(&exported));
        let parsed = Bundle::parse(&exported).unwrap();
        assert_eq!(parsed.format, BUNDLE_FORMAT);
        assert_eq!(parsed.version, BUNDLE_VERSION);
        assert!(parsed.profiles.is_empty());
        assert!(parsed.settings.network_lock);
        assert!(parsed.settings.reserve.is_none());
        assert_eq!(parsed.settings.routes.rules.len(), 1);
        let mut state = State::default();
        assert_eq!(state.apply_bundle(parsed).unwrap(), 0);
        assert!(state.settings.network_lock);
        assert_eq!(state.settings.routes.rules.len(), 1);
    }
    #[test]
    fn import_keeps_machine_protection_and_owner_chosen_reserve() {
        let mut state = State::default();
        state.settings.network_lock = true;
        let saved = Profile::new("hy2://pass@backup.example.org", "").unwrap();
        let original = saved.identity();
        state.settings.reserve = Some(original);
        state.merge(vec![saved]).unwrap();
        let imported = Profile::new("hy2://pass@new.example.org", "").unwrap();
        let mut bundle = Bundle {
            format: BUNDLE_FORMAT.into(),
            version: BUNDLE_VERSION,
            settings: Settings {
                mode: Mode::Local,
                network_lock: false,
                strict: false,
                secure_dns: false,
                reserve: Some(imported.identity()),
                ..Settings::default()
            },
            profiles: vec![imported],
        };
        let mut insecure = bundle.clone();
        insecure.profiles = vec![Profile::new("http://example.org:8080", "").unwrap()];
        assert!(state.apply_bundle(insecure).is_err());
        assert_eq!(state.profiles.len(), 1);
        assert_eq!(state.settings.reserve, Some(original));
        bundle.profiles[0].name = "Новый\u{202e}\nсервер".to_owned();
        let parsed = Bundle::parse(&serde_json::to_string(&bundle).unwrap()).unwrap();
        assert!(parsed.settings.reserve.is_none());
        assert_eq!(state.apply_bundle(parsed).unwrap(), 1);
        assert_eq!(state.settings.mode, Mode::Tun);
        assert!(state.settings.network_lock && state.settings.strict && state.settings.secure_dns);
        assert_eq!(state.settings.reserve, Some(original));
        assert_eq!(state.current().unwrap().name, "Новыйсервер");
    }

    #[test]
    fn oversized_subscription_cannot_be_accepted_as_partial_list() {
        let mut list = b"hy2://pass@example.org\n".to_vec();
        list.resize(1_048_576, b' ');
        assert_eq!(read_subscription(&list[..]).unwrap().len(), 1);
        list.extend_from_slice(b"\nhy2://more@example.org\n");
        assert!(read_subscription(&list[..]).is_err());
    }

    #[test]
    fn bundle_rejects_bad_version_and_insecure_key() {
        let bad_ver = r#"{"format":"vip-vpn-config","version":99,"settings":{},"profiles":[]}"#;
        assert!(Bundle::parse(bad_ver).is_err());
        let bad_fmt = r#"{"format":"other","version":1,"settings":{},"profiles":[]}"#;
        assert!(Bundle::parse(bad_fmt).is_err());
        let insecure = r#"{"format":"vip-vpn-config","version":1,"settings":{"strict":true},"profiles":[{"name":"bad","key":"http://user:pass@example.org:8080"}]}"#;
        assert!(Bundle::parse(insecure).is_err());
        let with_ok = r#"{"format":"vip-vpn-config","version":1,"settings":{"strict":true},"profiles":[{"name":"ok","key":"hy2://secret@example.org:443#ok"}]}"#;
        let b = Bundle::parse(with_ok).unwrap();
        let mut state = State::default();
        assert_eq!(state.apply_bundle(b).unwrap(), 1);
        assert_eq!(state.profiles.len(), 1);
        assert_eq!(state.profiles[0].name, "ok");
    }
    #[test]
    fn subscription_rejects_insecure_url_and_bad_proxy() {
        assert!(subscription("http://example.org/sub", None).is_err());
        assert!(subscription("https://user:pass@example.org/sub", None).is_err());
        assert!(subscription("https://example.org/sub", Some("://bad-proxy")).is_err());
    }

    #[test]
    fn block_quic_defaults_true_and_round_trips_through_bundle() {
        assert!(Settings::default().block_quic);
        let legacy: Settings = serde_json::from_str(r#"{"port":20808}"#).unwrap();
        assert!(legacy.block_quic);

        let disabled = Settings {
            block_quic: false,
            ..Settings::default()
        };
        let exported = Bundle::export_settings(&disabled).unwrap();
        let parsed = Bundle::parse(&exported).unwrap();
        assert!(!parsed.settings.block_quic);
        let mut state = State::default();
        assert!(state.settings.block_quic);
        assert_eq!(state.apply_bundle(parsed).unwrap(), 0);
        assert!(!state.settings.block_quic);

        let omitted = r#"{"format":"vip-vpn-config","version":1,"settings":{},"profiles":[]}"#;
        let parsed_default = Bundle::parse(omitted).unwrap();
        assert!(parsed_default.settings.block_quic);
        assert_eq!(state.apply_bundle(parsed_default).unwrap(), 0);
        assert!(state.settings.block_quic);
    }

    #[test]
    fn bridge_defaults_none_preserved_in_bundle_and_cleared_on_recover() {
        let legacy: Settings = serde_json::from_str(r#"{"port":20808}"#).unwrap();
        assert_eq!(legacy.bridge, None);

        let mut state = State::default();
        let saved = Profile::new("hy2://pass@bridge.example.org", "").unwrap();
        let bridge_id = saved.identity();
        state.settings.bridge = Some(bridge_id);
        state.merge(vec![saved]).unwrap();

        let imported = Profile::new("hy2://pass@other.example.org", "").unwrap();
        let bundle = Bundle {
            format: BUNDLE_FORMAT.into(),
            version: BUNDLE_VERSION,
            settings: Settings {
                bridge: Some(imported.identity()),
                ..Settings::default()
            },
            profiles: vec![imported],
        };
        let parsed = Bundle::parse(&serde_json::to_string(&bundle).unwrap()).unwrap();
        assert_eq!(parsed.settings.bridge, None);
        assert_eq!(state.apply_bundle(parsed).unwrap(), 1);
        assert_eq!(state.settings.bridge, Some(bridge_id));

        let missing = State {
            profiles: Vec::new(),
            selected: 0,
            settings: Settings {
                bridge: Some([9u8; 32]),
                ..Settings::default()
            },
        };
        let recovered = recover_state(&serde_json::to_vec(&missing).unwrap()).unwrap();
        assert_eq!(recovered.settings.bridge, None);
    }
}
