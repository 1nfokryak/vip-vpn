use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

pub const REPO: &str = "1nfokryak/vip-vpn";
pub const ASSET_EXE: &str = "VIP.VPN.by.mistmanager.exe";
pub const ASSET_SHA: &str = "VIP.VPN.by.mistmanager.exe.sha256";
const ASSET_EXE_SPACED: &str = "VIP VPN by mistmanager.exe";
const ASSET_SHA_SPACED: &str = "VIP VPN by mistmanager.exe.sha256";

const TRUSTED_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

const USER_AGENT: &str = concat!("VIP-VPN/", env!("CARGO_PKG_VERSION"));
const TEMP_FILE_NAME: &str = ".vip-vpn-update.tmp";
const COPY_BUF_SIZE: usize = 32 * 1024;
const MAX_REDIRECTS: usize = 5;

const MAX_API_BYTES: u64 = 512 * 1024;
const MAX_SHA_BYTES: u64 = 4096;
const MAX_EXE_BYTES: u64 = 128 * 1024 * 1024;
const MIN_EXE_BYTES: u64 = 1024 * 1024;

const API_TIMEOUT_SECS: u64 = 20;
const SHA_TIMEOUT_SECS: u64 = 20;
const EXE_TIMEOUT_SECS: u64 = 90;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub exe_url: String,
    pub sha_url: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CheckResult {
    UpToDate(String),
    Available(Release),
}

#[derive(Deserialize)]
struct ReleasePayload {
    tag_name: String,
    #[serde(default)]
    assets: Vec<AssetPayload>,
}

#[derive(Deserialize)]
struct AssetPayload {
    name: String,
    browser_download_url: String,
}

struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finish(self) -> (W, String) {
        let digest = self.hasher.finalize();
        let mut hex = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        (self.inner, hex)
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn backup_path(current: &Path) -> PathBuf {
    let mut os: OsString = current.as_os_str().to_owned();
    os.push(".old");
    PathBuf::from(os)
}

fn strip_leading_v(tag: &str) -> &str {
    tag.strip_prefix('v')
        .or_else(|| tag.strip_prefix('V'))
        .unwrap_or(tag)
}

pub fn has_pending_old() -> bool {
    std::env::current_exe()
        .ok()
        .is_some_and(|current| backup_path(&current).exists())
}

pub fn cleanup_old() {
    let Ok(current) = std::env::current_exe() else {
        return;
    };
    let backup = backup_path(&current);
    if !backup.exists() {
        return;
    }
    if fs::remove_file(&backup).is_ok() {
        return;
    }
    std::thread::spawn(move || {
        for _ in 0..10 {
            std::thread::sleep(Duration::from_millis(150));
            if !backup.exists() || fs::remove_file(&backup).is_ok() {
                break;
            }
        }
    });
}

pub fn parse_version(tag: &str) -> Option<(u32, u32, u32)> {
    let core = strip_leading_v(tag);
    let mut parts = core.split('.');
    let major = parse_u32_digits(parts.next()?)?;
    let minor = parse_u32_digits(parts.next()?)?;
    let patch = parse_u32_digits(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn parse_u32_digits(seg: &str) -> Option<u32> {
    if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    seg.parse::<u32>().ok()
}

pub fn is_newer(remote: &str, current: &str) -> bool {
    matches!(
        (parse_version(remote), parse_version(current)),
        (Some(r), Some(c)) if r > c
    )
}

pub fn is_trusted_url(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
    {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let host_lc = host.to_ascii_lowercase();
    TRUSTED_HOSTS.contains(&host_lc.as_str())
}

fn get_checked_to_writer<W: Write>(
    url: &str,
    proxy: Option<&str>,
    max_bytes: u64,
    timeout_secs: u64,
    out: &mut W,
) -> Result<u64> {
    if !is_trusted_url(url) {
        bail!("Недоверенный адрес сервера обновлений");
    }

    let mut builder = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(timeout_secs));

    if let Some(p) = proxy.map(str::trim).filter(|s| !s.is_empty()) {
        let proxy_cfg = ureq::Proxy::new(p).context("Некорректный адрес прокси для обновлений")?;
        builder = builder.proxy(proxy_cfg);
    }

    let agent = builder.build();
    let mut current_url = url.to_owned();

    for hop in 0..=MAX_REDIRECTS {
        let parsed = Url::parse(&current_url).context("Некорректный URL обновления")?;
        let accept = if parsed
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("api.github.com"))
        {
            "application/vnd.github+json"
        } else {
            "*/*"
        };

        let resp = match agent
            .get(&current_url)
            .set("User-Agent", USER_AGENT)
            .set("Accept", accept)
            .call()
        {
            Ok(resp) => resp,
            Err(ureq::Error::Status(status, _)) => {
                bail!("Сервер обновлений вернул HTTP {status}");
            }
            Err(ureq::Error::Transport(err)) => {
                bail!("Ошибка сети при обращении к серверу обновлений: {err}");
            }
        };

        let status = resp.status();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECTS {
                bail!("Слишком много перенаправлений при загрузке обновления");
            }
            let location = resp
                .header("Location")
                .ok_or_else(|| anyhow!("Сервер обновлений вернул перенаправление без Location"))?;
            let next = parsed
                .join(location)
                .context("Некорректный адрес перенаправления обновления")?;
            if !is_trusted_url(next.as_str()) {
                bail!("Перенаправление обновления на недоверенный адрес отклонено");
            }
            current_url = next.into();
            continue;
        }

        if status != 200 {
            bail!("Сервер обновлений вернул HTTP {status}");
        }

        let mut reader = resp.into_reader().take(max_bytes.saturating_add(1));
        let mut buf = [0u8; COPY_BUF_SIZE];
        let mut total: u64 = 0;
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e).context("Ошибка чтения ответа сервера обновлений"),
            };
            total = total.saturating_add(n as u64);
            if total > max_bytes {
                bail!("Ответ сервера обновлений превышает допустимый размер ({max_bytes} байт)");
            }
            out.write_all(&buf[..n])
                .context("Ошибка записи данных обновления")?;
        }
        out.flush().context("Ошибка сброса буфера обновления")?;
        return Ok(total);
    }

    bail!("Слишком много перенаправлений при загрузке обновления")
}

pub fn parse_sha256(text: &str) -> Result<String> {
    let line = text
        .lines()
        .map(|l| l.trim_matches(|c: char| c == '\u{feff}' || c.is_whitespace()))
        .find(|l| !l.is_empty())
        .ok_or_else(|| anyhow!("Файл контрольной суммы пуст"))?;
    let token = line
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow!("В файле контрольной суммы не найден хеш"))?;
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("Некорректный формат SHA-256 в файле контрольной суммы");
    }
    Ok(token.to_ascii_lowercase())
}

pub fn check(proxy: Option<&str>) -> Result<CheckResult> {
    let api_url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let mut body = Vec::new();
    get_checked_to_writer(&api_url, proxy, MAX_API_BYTES, API_TIMEOUT_SECS, &mut body)?;

    let payload: ReleasePayload =
        serde_json::from_slice(&body).context("Не удалось разобрать ответ GitHub API о релизе")?;

    if parse_version(&payload.tag_name).is_none() {
        bail!("Некорректный формат версии релиза: {}", payload.tag_name);
    }

    let version = strip_leading_v(&payload.tag_name).to_owned();
    if !is_newer(&payload.tag_name, env!("CARGO_PKG_VERSION")) {
        return Ok(CheckResult::UpToDate(version));
    }

    let exe_url = payload
        .assets
        .iter()
        .find(|a| a.name == ASSET_EXE || a.name == ASSET_EXE_SPACED)
        .map(|a| a.browser_download_url.clone())
        .ok_or_else(|| anyhow!("В релизе {version} отсутствует файл {ASSET_EXE}"))?;

    let sha_url = payload
        .assets
        .iter()
        .find(|a| a.name == ASSET_SHA || a.name == ASSET_SHA_SPACED)
        .map(|a| a.browser_download_url.clone())
        .ok_or_else(|| anyhow!("В релизе {version} отсутствует файл {ASSET_SHA}"))?;

    if !is_trusted_url(&exe_url) {
        bail!("Ссылка на исполняемый файл релиза ведёт на недоверенный адрес");
    }
    if !is_trusted_url(&sha_url) {
        bail!("Ссылка на файл SHA-256 релиза ведёт на недоверенный адрес");
    }

    Ok(CheckResult::Available(Release {
        version,
        exe_url,
        sha_url,
    }))
}

pub fn download_verified(release: &Release, proxy: Option<&str>) -> Result<PathBuf> {
    if !is_trusted_url(&release.exe_url) {
        bail!("Ссылка на исполняемый файл релиза ведёт на недоверенный адрес");
    }
    if !is_trusted_url(&release.sha_url) {
        bail!("Ссылка на файл SHA-256 релиза ведёт на недоверенный адрес");
    }

    let mut sha_bytes = Vec::new();
    get_checked_to_writer(
        &release.sha_url,
        proxy,
        MAX_SHA_BYTES,
        SHA_TIMEOUT_SECS,
        &mut sha_bytes,
    )?;
    let sha_text =
        String::from_utf8(sha_bytes).context("Файл контрольной суммы не является текстом UTF-8")?;
    let expected_sha = parse_sha256(&sha_text)?;

    let current =
        std::env::current_exe().context("Не удалось определить путь к текущему файлу VIP VPN")?;
    let dir = current
        .parent()
        .ok_or_else(|| anyhow!("Не удалось определить папку с текущим файлом VIP VPN"))?;
    let tmp_path = dir.join(TEMP_FILE_NAME);
    if tmp_path.exists() {
        let _ = fs::remove_file(&tmp_path);
    }

    let result: Result<()> = (|| {
        let file =
            File::create(&tmp_path).context("Не удалось создать временный файл обновления")?;
        let mut writer = HashingWriter::new(file);
        let written = get_checked_to_writer(
            &release.exe_url,
            proxy,
            MAX_EXE_BYTES,
            EXE_TIMEOUT_SECS,
            &mut writer,
        )?;
        let (file, actual_sha) = writer.finish();
        file.sync_all()
            .context("Не удалось сохранить временный файл обновления на диск")?;
        drop(file);

        if written < MIN_EXE_BYTES {
            bail!("Загруженный файл обновления слишком мал ({written} байт)");
        }
        if actual_sha != expected_sha {
            bail!("Контрольная сумма SHA-256 загруженного обновления не совпадает");
        }
        Ok(())
    })();

    if let Err(err) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(tmp_path)
}

fn swap_files(current: &Path, staged: &Path) -> Result<PathBuf> {
    let backup = backup_path(current);
    if backup.exists() {
        fs::remove_file(&backup)
            .context("Не удалось удалить старую резервную копию exe перед обновлением")?;
    }

    fs::rename(current, &backup).context("Не удалось переместить текущий exe в резервную копию")?;

    if let Err(err) = fs::rename(staged, current) {
        let _ = fs::rename(&backup, current);
        let _ = fs::remove_file(staged);
        return Err(err).context("Не удалось установить новый exe (выполнен откат)");
    }

    Ok(backup)
}

fn is_retryable_spawn_error(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(32) | Some(5) | Some(33))
        || err.kind() == io::ErrorKind::PermissionDenied
}

fn spawn_with_retry(current: &Path) -> io::Result<std::process::Child> {
    let mut last_err = None;
    for attempt in 0..16 {
        match Command::new(current).arg("--relaunch").spawn() {
            Ok(child) => return Ok(child),
            Err(err) if attempt < 15 && is_retryable_spawn_error(&err) => {
                last_err = Some(err);
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("spawn failed")))
}

pub fn swap_and_relaunch(staged: &Path) -> Result<()> {
    let current =
        std::env::current_exe().context("Не удалось определить путь к текущему файлу VIP VPN")?;
    let backup = swap_files(&current, staged)?;

    if let Err(err) = spawn_with_retry(&current) {
        if fs::rename(&current, staged).is_err() {
            let _ = fs::remove_file(&current);
        }
        let _ = fs::rename(&backup, &current);
        return Err(err).context("Не удалось перезапустить обновлённый VIP VPN (выполнен откат)");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn version_compare() {
        assert_eq!(parse_version("1.2.1"), Some((1, 2, 1)));
        assert_eq!(parse_version("v1.3.0"), Some((1, 3, 0)));
        assert_eq!(parse_version("V2.0.10"), Some((2, 0, 10)));

        assert!(is_newer("v1.3.0", "1.2.1"));
        assert!(is_newer("1.2.2", "v1.2.1"));
        assert!(!is_newer("1.2.1", "1.2.1"));
        assert!(!is_newer("v1.2.1", "1.2.1"));
        assert!(!is_newer("1.2.0", "1.2.1"));
        assert!(!is_newer("1.2.3-rc1", "1.2.1"));
        assert!(!is_newer("invalid", "1.2.1"));
        assert!(!is_newer("1.3.0", "bad"));

        for invalid in [
            "",
            "1.2",
            "1.2.3.4",
            "1.2.3-rc1",
            "vv1.2.3",
            "v1..2",
            "1. 2.3",
            "1.2.+3",
            "v",
        ] {
            assert_eq!(
                parse_version(invalid),
                None,
                "expected None for {invalid:?}"
            );
        }
    }

    #[test]
    fn trusted_urls() {
        for ok in [
            "https://api.github.com/repos/1nfokryak/vip-vpn/releases/latest",
            "https://github.com/1nfokryak/vip-vpn/releases/download/v1.3.0/app.exe",
            "https://OBJECTS.GITHUBUSERCONTENT.COM/path/to/asset",
            "https://release-assets.githubusercontent.com/file.exe",
        ] {
            assert!(is_trusted_url(ok), "expected trusted: {ok}");
        }

        for bad in [
            "http://github.com/1nfokryak/vip-vpn",
            "https://user@github.com/1nfokryak/vip-vpn",
            "https://user:pass@api.github.com/repos/1nfokryak/vip-vpn",
            "https://github.com.evil.org/file.exe",
            "https://evil-github.com/file.exe",
            "https://raw.githubusercontent.com/1nfokryak/vip-vpn/main/a",
            "https://127.0.0.1/file.exe",
            "https://140.82.121.4/file.exe",
            "https://github.com:8443/file.exe",
            "file:///C:/VIP%20VPN.exe",
            "not a url",
        ] {
            assert!(!is_trusted_url(bad), "expected rejected: {bad}");
        }
    }

    #[test]
    fn sha256_parsing() {
        let lower = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let upper = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

        assert_eq!(parse_sha256(lower).unwrap(), lower);
        assert_eq!(
            parse_sha256(&format!(
                "\u{feff}  {upper}  VIP VPN by mistmanager.exe\r\n"
            ))
            .unwrap(),
            lower
        );
        assert_eq!(
            parse_sha256(&format!("\n  \n\u{feff}{upper} *app.exe\n")).unwrap(),
            lower
        );

        assert!(parse_sha256("").is_err());
        assert!(parse_sha256("   \u{feff}\n").is_err());
        assert!(parse_sha256("0123456789abcdef").is_err());
        assert!(parse_sha256(&format!("{}0", lower)).is_err());
        assert!(parse_sha256(&format!("z{}", &lower[1..])).is_err());
    }

    #[test]
    fn swap_and_rollback_on_temp_files() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "vip-vpn-update-test-{unique}-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();

        let current = dir.join("VIP VPN by mistmanager.exe");
        let staged = dir.join(".vip-vpn-update.tmp");
        let missing = dir.join("does-not-exist.tmp");

        fs::write(&current, b"old-binary").unwrap();
        fs::write(&staged, b"new-binary").unwrap();

        // Normal swap creates .exe.old backup and puts new content at current.
        let backup = swap_files(&current, &staged).unwrap();
        assert_eq!(backup, dir.join("VIP VPN by mistmanager.exe.old"));
        assert_eq!(fs::read(&current).unwrap(), b"new-binary");
        assert_eq!(fs::read(&backup).unwrap(), b"old-binary");
        assert!(!staged.exists());

        // Failed swap (missing staged file) rolls back current and clears backup.
        assert!(swap_files(&current, &missing).is_err());
        assert_eq!(fs::read(&current).unwrap(), b"new-binary");
        assert!(!backup.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn retryable_spawn_error_classification() {
        assert!(is_retryable_spawn_error(&io::Error::from_raw_os_error(32)));
        assert!(is_retryable_spawn_error(&io::Error::from_raw_os_error(5)));
        assert!(is_retryable_spawn_error(&io::Error::from_raw_os_error(33)));
        assert!(is_retryable_spawn_error(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "busy"
        )));
        assert!(!is_retryable_spawn_error(&io::Error::from_raw_os_error(2)));
        assert!(!is_retryable_spawn_error(&io::Error::new(
            io::ErrorKind::NotFound,
            "missing"
        )));
    }
}
