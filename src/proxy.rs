use crate::store::{data_path, load_data, save_data};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::ptr::null;
use windows_sys::Win32::Networking::WinInet::*;
use winreg::{enums::*, RegKey};

const SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const BACKUP: &str = "proxy-restore";
const BYPASS: &str = "localhost;127.*;10.*;169.254.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

#[derive(Serialize, Deserialize)]
struct Backup {
    old: Option<String>,
    enabled: Option<u32>,
    #[serde(default)]
    bypass: Option<String>,
    #[serde(default)]
    applied_bypass: Option<String>,
    ours: String,
}

fn ipv4_range(ip: std::net::Ipv4Addr, prefix: u8) -> (u32, u32) {
    let addr = u32::from(ip);
    if prefix == 0 {
        return (0, u32::MAX);
    }
    let mask = if prefix >= 32 {
        u32::MAX
    } else {
        !((1u32 << (32 - prefix)) - 1)
    };
    let start = addr & mask;
    let end = start | !mask;
    (start, end)
}

fn overlaps_range(a: (u32, u32), b: (u32, u32)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

pub fn bypass_for_policy(policy: &crate::routing::Policy) -> String {
    let vpn_ranges: Vec<(u32, u32)> = policy
        .rules
        .iter()
        .filter(|r| r.path == crate::routing::Path::Vpn)
        .filter_map(|r| match &r.target {
            crate::routing::Target::Network(ip_str, prefix) => {
                let ip = ip_str.parse::<std::net::Ipv4Addr>().ok()?;
                Some(ipv4_range(ip, *prefix))
            }
            _ => None,
        })
        .collect();
    if vpn_ranges.is_empty() {
        return BYPASS.to_owned();
    }
    BYPASS
        .split(';')
        .filter(|entry| {
            let entry_range = if *entry == "10.*" {
                Some(ipv4_range(std::net::Ipv4Addr::new(10, 0, 0, 0), 8))
            } else if *entry == "192.168.*" {
                Some(ipv4_range(std::net::Ipv4Addr::new(192, 168, 0, 0), 16))
            } else if let Some(rest) = entry
                .strip_prefix("172.")
                .and_then(|s| s.strip_suffix(".*"))
            {
                rest.parse::<u8>()
                    .ok()
                    .filter(|o| (16..=31).contains(o))
                    .map(|o| ipv4_range(std::net::Ipv4Addr::new(172, o, 0, 0), 16))
            } else {
                None
            };
            entry_range.is_none_or(|er| !vpn_ranges.iter().any(|vr| overlaps_range(*vr, er)))
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn internet() -> Result<RegKey> {
    Ok(RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(SETTINGS, KEY_READ | KEY_SET_VALUE)?)
}
fn get<T: winreg::types::FromRegValue>(key: &RegKey, name: &str) -> Result<Option<T>> {
    match key.get_value(name) {
        Ok(x) => Ok(Some(x)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn set<T: winreg::types::ToRegValue>(key: &RegKey, name: &str, val: &Option<T>) -> Result<()> {
    if let Some(v) = val {
        key.set_value(name, v)?
    } else if let Err(e) = key.delete_value(name) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e.into());
        }
    }
    Ok(())
}
fn notify() {
    unsafe {
        InternetSetOptionW(null(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
        InternetSetOptionW(null(), INTERNET_OPTION_REFRESH, null(), 0);
    }
}
impl Backup {
    #[cfg(test)]
    fn prepare(key: &RegKey, port: u16) -> Result<Self> {
        Self::prepare_with_bypass(key, port, BYPASS.to_owned())
    }
    fn prepare_with_bypass(key: &RegKey, port: u16, applied_bypass: String) -> Result<Self> {
        let enabled = get::<u32>(key, "ProxyEnable")?;
        let pac = get::<String>(key, "AutoConfigURL")?;
        ensure!(enabled.unwrap_or(0)==0 && pac.unwrap_or_default().is_empty(),"В Windows уже задан прокси или сценарий настройки. Отключите его вручную или выберите локальный режим.");
        Ok(Self {
            old: get(key, "ProxyServer")?,
            enabled,
            bypass: get(key, "ProxyOverride")?,
            applied_bypass: Some(applied_bypass),
            ours: format!("127.0.0.1:{port}"),
        })
    }
    fn effective_bypass(&self) -> &str {
        self.applied_bypass.as_deref().unwrap_or(BYPASS)
    }
    fn apply(&self, key: &RegKey) -> Result<()> {
        key.set_value("ProxyServer", &self.ours)?;
        key.set_value("ProxyOverride", &self.effective_bypass())?;
        key.set_value("ProxyEnable", &1u32)?;
        Ok(())
    }
    fn restore(&self, key: &RegKey) -> Result<()> {
        if get::<String>(key, "ProxyServer")?.as_ref() == Some(&self.ours) {
            set(key, "ProxyEnable", &self.enabled)?;
            set(key, "ProxyServer", &self.old)?;
        }
        // Восстанавливаем ProxyOverride независимо от ProxyServer, если он
        // всё ещё совпадает с оставленным нами значением.
        let current_override = get::<String>(key, "ProxyOverride")?;
        if current_override.as_deref() == Some(self.effective_bypass())
            || current_override.as_deref() == Some(BYPASS)
        {
            set(key, "ProxyOverride", &self.bypass)?;
        }
        Ok(())
    }
}
pub fn restore_with_warning() -> Result<Option<String>> {
    let path = data_path(BACKUP)?;
    match path.try_exists() {
        Ok(true) => {}
        Ok(false) => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let backup = match load_data::<Backup>(BACKUP) {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(None),
        Err(err) => {
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                return Ok(None);
            }
            let _ = std::fs::remove_file(&path);
            return Ok(Some(format!(
                "Повреждённый файл восстановления прокси Windows удалён: {err}"
            )));
        }
    };
    backup
        .restore(&internet()?)
        .context("Не удалось восстановить прокси Windows.")?;
    notify();
    if let Err(e) = std::fs::remove_file(&path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e.into());
        }
    }
    Ok(None)
}
pub fn restore() -> Result<()> {
    let _ = restore_with_warning()?;
    Ok(())
}
pub struct SystemProxy {
    active: bool,
}
impl SystemProxy {
    pub fn start(port: u16) -> Result<Self> {
        restore()?;
        let bypass = crate::store::State::load()
            .ok()
            .map(|s| bypass_for_policy(&s.settings.routes))
            .unwrap_or_else(|| BYPASS.to_owned());
        let key = internet()?;
        let backup = Backup::prepare_with_bypass(&key, port, bypass)?;
        save_data(BACKUP, &backup)?;
        let guard = Self { active: true };
        backup.apply(&key)?;
        notify();
        Ok(guard)
    }
    pub fn stop(&mut self) -> Result<()> {
        if self.active {
            restore()?;
            self.active = false;
        }
        Ok(())
    }
}
impl Drop for SystemProxy {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proxy_in_isolated_key() {
        let hk = RegKey::predef(HKEY_CURRENT_USER);
        let path = format!(r"Software\VipVpnProxyTest-{}", std::process::id());
        let (key, _) = hk.create_subkey(&path).unwrap();
        key.set_value("ProxyServer", &"example.org:8080").unwrap();
        let initial = Backup::prepare(&key, 23456).unwrap();
        initial.apply(&key).unwrap();
        assert_eq!(
            get::<String>(&key, "ProxyOverride").unwrap().as_deref(),
            Some(BYPASS)
        );
        assert!(Backup::prepare(&key, 11111).is_err());
        initial.restore(&key).unwrap();
        assert_eq!(get::<u32>(&key, "ProxyEnable").unwrap(), None);
        assert_eq!(get::<String>(&key, "ProxyOverride").unwrap(), None);
        assert_eq!(
            get::<String>(&key, "ProxyServer").unwrap().unwrap(),
            "example.org:8080"
        );
        key.set_value("ProxyOverride", &"custom.local").unwrap();
        let with_bypass = Backup::prepare(&key, 23457).unwrap();
        with_bypass.apply(&key).unwrap();
        assert_eq!(
            get::<String>(&key, "ProxyOverride").unwrap().as_deref(),
            Some(BYPASS)
        );
        with_bypass.restore(&key).unwrap();
        assert_eq!(
            get::<String>(&key, "ProxyOverride").unwrap().as_deref(),
            Some("custom.local")
        );
        with_bypass.apply(&key).unwrap();
        key.set_value("ProxyOverride", &"owner.local").unwrap();
        with_bypass.restore(&key).unwrap();
        assert_eq!(
            get::<String>(&key, "ProxyOverride").unwrap().as_deref(),
            Some("owner.local")
        );
        initial.apply(&key).unwrap();
        key.set_value("ProxyServer", &"127.0.0.1:7777").unwrap();
        initial.restore(&key).unwrap();
        assert_eq!(
            get::<String>(&key, "ProxyServer").unwrap().unwrap(),
            "127.0.0.1:7777"
        );
        // ProxyOverride restored independently even if ProxyServer changed.
        assert_eq!(get::<String>(&key, "ProxyOverride").unwrap(), None);
        drop(key);
        hk.delete_subkey(&path).unwrap();
    }

    #[test]
    fn bypass_omits_rfc1918_when_vpn_rule_matches() {
        let mut policy = crate::routing::Policy::default();
        assert_eq!(bypass_for_policy(&policy), BYPASS);

        policy
            .insert(
                "10.10.0.0/16\n172.20.5.0/24\n192.168.1.1",
                crate::routing::Path::Vpn,
            )
            .unwrap();
        let b = bypass_for_policy(&policy);
        let items: Vec<&str> = b.split(';').collect();
        assert!(!items.contains(&"10.*"));
        assert!(!items.contains(&"172.20.*"));
        assert!(items.contains(&"172.16.*"));
        assert!(items.contains(&"172.21.*"));
        assert!(!items.contains(&"192.168.*"));
        assert!(items.contains(&"localhost"));
        assert!(items.contains(&"127.*"));
        assert!(items.contains(&"<local>"));

        let mut direct_only = crate::routing::Policy::default();
        direct_only
            .insert("10.0.0.0/8", crate::routing::Path::Direct)
            .unwrap();
        assert_eq!(bypass_for_policy(&direct_only), BYPASS);
    }
}
