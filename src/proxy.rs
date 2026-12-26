use crate::store::{data_path, load_data, save_data};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::ptr::null;
use windows_sys::Win32::Networking::WinInet::*;
use winreg::{enums::*, RegKey};

const SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const BACKUP: &str = "proxy-restore";
const BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

#[derive(Serialize, Deserialize)]
struct Backup {
    old: Option<String>,
    enabled: Option<u32>,
    #[serde(default)]
    bypass: Option<String>,
    ours: String,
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
    fn prepare(key: &RegKey, port: u16) -> Result<Self> {
        let enabled = get::<u32>(key, "ProxyEnable")?;
        let pac = get::<String>(key, "AutoConfigURL")?;
        ensure!(enabled.unwrap_or(0)==0 && pac.unwrap_or_default().is_empty(),"В Windows уже задан прокси или сценарий настройки. Отключите его вручную или выберите локальный режим.");
        Ok(Self {
            old: get(key, "ProxyServer")?,
            enabled,
            bypass: get(key, "ProxyOverride")?,
            ours: format!("127.0.0.1:{port}"),
        })
    }
    fn apply(&self, key: &RegKey) -> Result<()> {
        key.set_value("ProxyServer", &self.ours)?;
        key.set_value("ProxyOverride", &BYPASS)?;
        key.set_value("ProxyEnable", &1u32)?;
        Ok(())
    }
    fn restore(&self, key: &RegKey) -> Result<()> {
        if get::<String>(key, "ProxyServer")?.as_ref() == Some(&self.ours) {
            set(key, "ProxyEnable", &self.enabled)?;
            set(key, "ProxyOverride", &self.bypass)?;
            set(key, "ProxyServer", &self.old)?;
        }
        Ok(())
    }
}
pub fn restore() -> Result<()> {
    if let Some(backup) = load_data::<Backup>(BACKUP)? {
        backup
            .restore(&internet()?)
            .context("Не удалось восстановить прокси Windows.")?;
        notify();
        std::fs::remove_file(data_path(BACKUP)?)?;
    }
    Ok(())
}
pub struct SystemProxy {
    active: bool,
}
impl SystemProxy {
    pub fn start(port: u16) -> Result<Self> {
        restore()?;
        let key = internet()?;
        let backup = Backup::prepare(&key, port)?;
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
        initial.apply(&key).unwrap();
        key.set_value("ProxyServer", &"127.0.0.1:7777").unwrap();
        initial.restore(&key).unwrap();
        assert_eq!(
            get::<String>(&key, "ProxyServer").unwrap().unwrap(),
            "127.0.0.1:7777"
        );
        drop(key);
        hk.delete_subkey(&path).unwrap();
    }
}
