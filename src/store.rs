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
    pub strict: bool,
    pub tls_retry: bool,
    pub network_lock: bool,
    pub reserve: Option<[u8; 32]>,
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
            strict: true,
            tls_retry: true,
            network_lock: false,
            reserve: None,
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
        Ok(())
    }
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
        let mut s: Self = load_data("profiles")?.unwrap_or_default();
        s.validate()?;
        s.selected = s.selected.min(s.profiles.len().saturating_sub(1));
        Ok(s)
    }
    pub fn save(&self) -> Result<()> {
        self.validate()?;
        save_data("profiles", self)
    }
    pub fn apply_bundle(&mut self, bundle: Bundle) -> Result<usize> {
        bundle.settings.validate()?;
        let mut next = self.clone();
        next.settings = bundle.settings;
        let added = if bundle.profiles.is_empty() {
            0
        } else {
            next.merge(bundle.profiles)?
        };
        if next.reserve_index().is_none() {
            next.settings.reserve = None;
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
        for p in &bundle.profiles {
            let e = Endpoint::parse(&p.key)?;
            e.check_security(bundle.settings.strict)?;
        }
        if bundle
            .settings
            .reserve
            .is_some_and(|id| !bundle.profiles.iter().any(|p| p.identity() == id))
        {
            bundle.settings.reserve = None;
        }
        Ok(bundle)
    }
}

fn protect(data: &mut [u8], encrypt: bool) -> Result<Vec<u8>> {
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
pub fn save_data<T: Serialize>(name: &str, value: &T) -> Result<()> {
    let file = data_path(name)?;
    let tmp = file.with_extension("tmp");
    let mut plain = Zeroizing::new(serde_json::to_vec(value)?);
    let sealed = protect(&mut plain, true)?;
    ensure!(
        sealed.len() < 16 * 1024 * 1024,
        "Слишком большой файл профилей."
    );
    let mut f = fs::File::create(&tmp)?;
    f.write_all(&sealed)?;
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, file)?;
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

pub fn subscription(link: &str) -> Result<Vec<Profile>> {
    let url = url::Url::parse(link.trim())
        .ok()
        .context("Неверная ссылка подписки.")?;
    ensure!(
        url.scheme() == "https" && url.username().is_empty() && url.password().is_none(),
        "Подписка требует HTTPS."
    );
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(14))
        .redirects(0)
        .user_agent(concat!("VIP-VPN/", env!("CARGO_PKG_VERSION")))
        .build();
    let response = agent
        .get(url.as_str())
        .call()
        .ok()
        .context("Не удалось скачать подписку. Проверьте адрес и сеть.")?;
    if response.status() != 200 {
        bail!("Нужна прямая HTTPS-ссылка на список ключей.");
    }
    let mut text = Zeroizing::new(String::new());
    response
        .into_reader()
        .take(1048577)
        .read_to_string(&mut text)
        .ok()
        .context("Ошибка чтения подписки.")?;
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
}
