use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::time::{Duration, Instant};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

pub const REPO: &str = "1nfokryak/vip-vpn";
pub const ASSET_EXE: &str = "VIP.VPN.by.mistmanager.exe";
pub const ASSET_SHA: &str = "VIP.VPN.by.mistmanager.exe.sha256";
pub const ASSET_SIG: &str = "VIP.VPN.by.mistmanager.exe.sig";
const ASSET_EXE_SPACED: &str = "VIP VPN by mistmanager.exe";
const ASSET_SHA_SPACED: &str = "VIP VPN by mistmanager.exe.sha256";

// Публичный ключ подписи обновлений Windows (Ed25519).
// Закрытый ключ хранится локально в keys/windows-update-ed25519.pk8 (не в git).
pub const UPDATE_SIGNING_PUBKEY: [u8; 32] = [
    0xad, 0xda, 0xad, 0x52, 0x7e, 0xc2, 0xef, 0xed, 0xf1, 0x5e, 0x1b, 0x95, 0xee, 0x9f, 0xb0, 0x2e,
    0x66, 0x8c, 0x05, 0x8b, 0x1d, 0xcb, 0xf9, 0xfb, 0x01, 0x16, 0xbe, 0xcf, 0x98, 0xb5, 0xce, 0x17,
];

const SIG_PREFIX: &str = "vip-vpn-sig-v1";
const SIG_CANONICAL_HEADER: &str = "vip-vpn-windows-update-v1";

const TRUSTED_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

const USER_AGENT: &str = concat!("VIP-VPN/", env!("CARGO_PKG_VERSION"));
const COPY_BUF_SIZE: usize = 32 * 1024;
const MAX_REDIRECTS: usize = 5;

const MAX_API_BYTES: u64 = 512 * 1024;
const MAX_SHA_BYTES: u64 = 4096;
const MAX_SIG_BYTES: u64 = 1024;
const MAX_EXE_BYTES: u64 = 128 * 1024 * 1024;
const MIN_EXE_BYTES: u64 = 1024 * 1024;

const API_TIMEOUT_SECS: u64 = 20;
const SHA_TIMEOUT_SECS: u64 = 20;
const SIG_TIMEOUT_SECS: u64 = 20;
const CONNECT_TIMEOUT_SECS: u64 = 25;
const EXE_READ_TIMEOUT_SECS: u64 = 45;
const EXE_WRITE_TIMEOUT_SECS: u64 = 30;
const LAUNCH_HEALTH_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug)]
enum TimeoutMode {
    Total(Duration),
    Idle {
        connect: Duration,
        read: Duration,
        write: Duration,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub tag: String,
    exe_url: String,
    sha_url: String,
    sig_url: String,
    size: u64,
    digest: String,
}

impl Release {
    pub fn size(&self) -> u64 {
        self.size
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadStage {
    CheckingSha = 0,
    Downloading = 1,
    Verifying = 2,
}

pub struct DownloadControl {
    stage: AtomicU8,
    downloaded: AtomicU64,
    total: AtomicU64,
    cancelled: AtomicBool,
}

impl DownloadControl {
    pub fn new(total: u64) -> Self {
        Self {
            stage: AtomicU8::new(DownloadStage::CheckingSha as u8),
            downloaded: AtomicU64::new(0),
            total: AtomicU64::new(total),
            cancelled: AtomicBool::new(false),
        }
    }

    pub fn stage(&self) -> DownloadStage {
        match self.stage.load(Ordering::Relaxed) {
            1 => DownloadStage::Downloading,
            2 => DownloadStage::Verifying,
            _ => DownloadStage::CheckingSha,
        }
    }

    pub fn set_stage(&self, stage: DownloadStage) {
        self.stage.store(stage as u8, Ordering::Relaxed);
    }

    pub fn downloaded(&self) -> u64 {
        self.downloaded.load(Ordering::Relaxed)
    }

    pub fn set_downloaded(&self, value: u64) {
        self.downloaded.store(value, Ordering::Relaxed);
    }

    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    pub fn set_total(&self, value: u64) {
        self.total.store(value, Ordering::Relaxed);
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

pub struct StagedUpdate {
    path: PathBuf,
    pub tag: String,
    digest: String,
    size: u64,
    pub signature: [u8; 64],
}

impl StagedUpdate {
    pub fn exists(&self) -> bool {
        self.path.exists()
    }
}

impl Drop for StagedUpdate {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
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
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    size: u64,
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

fn ensure_regular_file(path: &Path, label: &str) -> Result<()> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("Не удалось проверить {label}"))?;
    ensure!(
        !meta.file_type().is_symlink()
            && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
            && meta.is_file(),
        "Отклонён недопустимый файл ({label}): ссылка или не обычный файл."
    );
    Ok(())
}

fn cleanup_stale_tmp(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        let is_update_tmp = (s.starts_with(".vip-vpn-update-")
            || s.starts_with(".vip-vpn-ready-")
            || s.starts_with(".vip-vpn-failed-"))
            && s.ends_with(".tmp");
        if !is_update_tmp {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.file_type().is_symlink()
                && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
                && meta.is_file()
            {
                let _ = fs::remove_file(path);
            }
        }
    }
}

pub fn signal_update_ready(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || !meta.is_file()
        {
            return;
        }
    }
    if let Ok(mut file) = File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
    {
        let _ = file.write_all(b"ok");
        let _ = file.sync_all();
    }
}

pub fn cleanup_old() {
    let Ok(current) = std::env::current_exe() else {
        return;
    };
    if let Some(dir) = current.parent() {
        cleanup_stale_tmp(dir);
    }
    let backup = backup_path(&current);
    let Ok(meta) = fs::symlink_metadata(&backup) else {
        return;
    };
    if meta.file_type().is_symlink()
        || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || !meta.is_file()
    {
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

fn copy_limited_with_progress<R: Read, W: Write>(
    reader: R,
    out: &mut W,
    max_bytes: u64,
    progress: Option<&DownloadControl>,
    track_bytes: bool,
) -> Result<u64> {
    let mut reader = reader.take(max_bytes.saturating_add(1));
    let mut buf = [0u8; COPY_BUF_SIZE];
    let mut total: u64 = 0;
    loop {
        if progress.is_some_and(|p| p.is_cancelled()) {
            bail!("Загрузка обновления отменена.");
        }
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
        if track_bytes {
            if let Some(p) = progress {
                p.set_downloaded(total);
            }
        }
    }
    out.flush().context("Ошибка сброса буфера обновления")?;
    Ok(total)
}

fn get_checked_to_writer<W: Write>(
    url: &str,
    proxy: Option<&str>,
    max_bytes: u64,
    timeout: TimeoutMode,
    out: &mut W,
) -> Result<u64> {
    get_checked_to_writer_with_progress(url, proxy, max_bytes, timeout, out, None, false)
}

fn get_checked_to_writer_with_progress<W: Write>(
    url: &str,
    proxy: Option<&str>,
    max_bytes: u64,
    timeout: TimeoutMode,
    out: &mut W,
    progress: Option<&DownloadControl>,
    track_bytes: bool,
) -> Result<u64> {
    if progress.is_some_and(|p| p.is_cancelled()) {
        bail!("Загрузка обновления отменена.");
    }
    if !is_trusted_url(url) {
        bail!("Недоверенный адрес сервера обновлений");
    }

    let mut builder = ureq::AgentBuilder::new()
        .redirects(0)
        .try_proxy_from_env(false)
        .https_only(true);
    builder = match timeout {
        TimeoutMode::Total(total) => builder.timeout(total),
        TimeoutMode::Idle {
            connect,
            read,
            write,
        } => builder
            .timeout_connect(connect)
            .timeout_read(read)
            .timeout_write(write),
    };

    if let Some(p) = proxy.map(str::trim).filter(|s| !s.is_empty()) {
        let proxy_cfg = ureq::Proxy::new(p).context("Некорректный адрес прокси для обновлений")?;
        builder = builder.proxy(proxy_cfg);
    }

    let agent = builder.build();
    let mut current_url = url.to_owned();

    for hop in 0..=MAX_REDIRECTS {
        if progress.is_some_and(|p| p.is_cancelled()) {
            bail!("Загрузка обновления отменена.");
        }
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
            Err(ureq::Error::Transport(_)) => {
                // В URL перенаправления GitHub может быть временный подписанный токен.
                bail!("Ошибка сети при обращении к серверу обновлений.");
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

        return copy_limited_with_progress(
            resp.into_reader(),
            out,
            max_bytes,
            progress,
            track_bytes,
        );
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

pub fn canonical_signature_payload(tag: &str, size: u64, sha256: &str) -> Vec<u8> {
    format!(
        "{SIG_CANONICAL_HEADER}\ntag={tag}\nasset={ASSET_EXE}\nsize={size}\nsha256={}\n",
        sha256.to_ascii_lowercase()
    )
    .into_bytes()
}

pub fn parse_signature(text: &str) -> Result<[u8; 64]> {
    let mut non_empty = text
        .lines()
        .map(|l| l.trim_matches(|c: char| c == '\u{feff}' || c.is_whitespace()))
        .filter(|l| !l.is_empty());
    let line = non_empty
        .next()
        .ok_or_else(|| anyhow!("Файл подписи обновления пуст."))?;
    ensure!(
        non_empty.next().is_none(),
        "Файл подписи обновления содержит лишние строки."
    );
    let mut parts = line.split_whitespace();
    let prefix = parts.next().unwrap_or_default();
    let encoded = parts
        .next()
        .ok_or_else(|| anyhow!("В файле подписи отсутствует значение подписи."))?;
    if prefix != SIG_PREFIX || parts.next().is_some() {
        bail!("Некорректный формат файла подписи обновления.");
    }
    let decoded = BASE64_STANDARD
        .decode(encoded)
        .context("Подпись обновления не является корректной строкой Base64.")?;
    let sig: [u8; 64] = decoded
        .try_into()
        .map_err(|_| anyhow!("Некорректная длина подписи Ed25519 (ожидалось 64 байта)."))?;
    Ok(sig)
}

pub fn verify_signature(
    pubkey: &[u8; 32],
    tag: &str,
    size: u64,
    sha256: &str,
    sig: &[u8; 64],
) -> Result<()> {
    ensure!(
        pubkey.iter().any(|&b| b != 0),
        "Публичный ключ проверки обновлений не настроен (нулевая заглушка)."
    );
    let payload = canonical_signature_payload(tag, size, sha256);
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(&payload, sig)
        .map_err(|_| anyhow!("Цифровая подпись обновления недействительна."))?;
    Ok(())
}

pub fn check(proxy: Option<&str>) -> Result<CheckResult> {
    let api_url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let mut body = Vec::new();
    get_checked_to_writer(
        &api_url,
        proxy,
        MAX_API_BYTES,
        TimeoutMode::Total(Duration::from_secs(API_TIMEOUT_SECS)),
        &mut body,
    )?;

    let payload: ReleasePayload =
        serde_json::from_slice(&body).context("Не удалось разобрать ответ GitHub API о релизе")?;
    check_payload(payload, env!("CARGO_PKG_VERSION"))
}

fn check_payload(payload: ReleasePayload, current: &str) -> Result<CheckResult> {
    if parse_version(&payload.tag_name).is_none() {
        bail!("Некорректный формат версии релиза");
    }

    let version = strip_leading_v(&payload.tag_name).to_owned();
    if !is_newer(&payload.tag_name, current) {
        return Ok(CheckResult::UpToDate(version));
    }

    let asset = |name: &str, alias: &str| -> Result<&AssetPayload> {
        let mut matches = payload
            .assets
            .iter()
            .filter(|a| a.name == name || a.name == alias);
        let file = matches
            .next()
            .with_context(|| format!("В релизе {version} отсутствует файл {name}"))?;
        ensure!(
            matches.next().is_none(),
            "Неоднозначный список файлов обновления."
        );
        let expected = format!(
            "https://github.com/{REPO}/releases/download/{}/{}",
            payload.tag_name,
            file.name.replace(' ', "%20")
        );
        ensure!(
            file.browser_download_url == expected,
            "Ссылка не соответствует файлу и версии VIP VPN."
        );
        Ok(file)
    };
    let exe = asset(ASSET_EXE, ASSET_EXE_SPACED)?;
    let sha = asset(ASSET_SHA, ASSET_SHA_SPACED)?;
    let sig = asset(ASSET_SIG, ASSET_SIG)?;
    ensure!(
        sig.size <= MAX_SIG_BYTES,
        "Размер файла подписи превышает допустимый предел."
    );
    ensure!(
        (MIN_EXE_BYTES..=MAX_EXE_BYTES).contains(&exe.size),
        "Размер обновления вне допустимого диапазона."
    );
    let digest = exe
        .digest
        .as_deref()
        .and_then(|d| d.strip_prefix("sha256:"))
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .context("GitHub не подтвердил SHA-256 обновления.")?
        .to_ascii_lowercase();

    Ok(CheckResult::Available(Release {
        version,
        tag: payload.tag_name,
        exe_url: exe.browser_download_url.clone(),
        sha_url: sha.browser_download_url.clone(),
        sig_url: sig.browser_download_url.clone(),
        size: exe.size,
        digest,
    }))
}

#[allow(dead_code)]
pub fn download_verified(release: &Release, proxy: Option<&str>) -> Result<StagedUpdate> {
    download_verified_with_progress(release, proxy, None)
}

pub fn download_verified_with_progress(
    release: &Release,
    proxy: Option<&str>,
    progress: Option<&DownloadControl>,
) -> Result<StagedUpdate> {
    if !is_trusted_url(&release.exe_url) {
        bail!("Ссылка на исполняемый файл релиза ведёт на недоверенный адрес");
    }
    if !is_trusted_url(&release.sha_url) {
        bail!("Ссылка на файл SHA-256 релиза ведёт на недоверенный адрес");
    }
    if !is_trusted_url(&release.sig_url) {
        bail!("Ссылка на файл подписи релиза ведёт на недоверенный адрес");
    }

    if let Some(p) = progress {
        p.set_stage(DownloadStage::CheckingSha);
        p.set_downloaded(0);
        p.set_total(release.size);
    }

    let mut sha_bytes = Vec::new();
    get_checked_to_writer_with_progress(
        &release.sha_url,
        proxy,
        MAX_SHA_BYTES,
        TimeoutMode::Total(Duration::from_secs(SHA_TIMEOUT_SECS)),
        &mut sha_bytes,
        progress,
        false,
    )?;
    let sha_text =
        String::from_utf8(sha_bytes).context("Файл контрольной суммы не является текстом UTF-8")?;
    let expected_sha = parse_sha256(&sha_text)?;
    ensure!(
        release.digest == expected_sha,
        "Файл контрольной суммы отличается от SHA-256 в GitHub API."
    );

    if progress.is_some_and(|p| p.is_cancelled()) {
        bail!("Загрузка обновления отменена.");
    }

    let mut sig_bytes = Vec::new();
    get_checked_to_writer_with_progress(
        &release.sig_url,
        proxy,
        MAX_SIG_BYTES,
        TimeoutMode::Total(Duration::from_secs(SIG_TIMEOUT_SECS)),
        &mut sig_bytes,
        progress,
        false,
    )?;
    let sig_text = String::from_utf8(sig_bytes)
        .context("Файл подписи обновления не является текстом UTF-8")?;
    let signature = parse_signature(&sig_text)?;
    verify_signature(
        &UPDATE_SIGNING_PUBKEY,
        &release.tag,
        release.size,
        &expected_sha,
        &signature,
    )?;

    if progress.is_some_and(|p| p.is_cancelled()) {
        bail!("Загрузка обновления отменена.");
    }

    let current =
        std::env::current_exe().context("Не удалось определить путь к текущему файлу VIP VPN")?;
    let dir = current
        .parent()
        .ok_or_else(|| anyhow!("Не удалось определить папку с текущим файлом VIP VPN"))?;
    let id = getrandom::u64().map_err(|_| anyhow!("Не удалось создать имя временного файла"))?;
    let path = dir.join(format!(".vip-vpn-update-{id:016x}.tmp"));
    let file = File::create_new(&path).context("Не удалось создать временный файл обновления")?;
    let staged = StagedUpdate {
        path,
        tag: release.tag.clone(),
        digest: expected_sha,
        size: release.size,
        signature,
    };
    {
        if let Some(p) = progress {
            p.set_stage(DownloadStage::Downloading);
            p.set_downloaded(0);
            p.set_total(release.size);
        }
        let mut writer = HashingWriter::new(file);
        let written = get_checked_to_writer_with_progress(
            &release.exe_url,
            proxy,
            release.size,
            TimeoutMode::Idle {
                connect: Duration::from_secs(CONNECT_TIMEOUT_SECS),
                read: Duration::from_secs(EXE_READ_TIMEOUT_SECS),
                write: Duration::from_secs(EXE_WRITE_TIMEOUT_SECS),
            },
            &mut writer,
            progress,
            true,
        )?;
        if let Some(p) = progress {
            p.set_stage(DownloadStage::Verifying);
            p.set_downloaded(release.size);
        }
        let (file, actual_sha) = writer.finish();
        file.sync_all()
            .context("Не удалось сохранить временный файл обновления на диск")?;
        drop(file);

        ensure!(
            written == release.size,
            "Размер загруженного обновления не совпадает."
        );
        if actual_sha != staged.digest {
            bail!("Контрольная сумма SHA-256 загруженного обновления не совпадает");
        }
        verify_signature(
            &UPDATE_SIGNING_PUBKEY,
            &staged.tag,
            staged.size,
            &actual_sha,
            &staged.signature,
        )?;
    }
    Ok(staged)
}

fn swap_files(current: &Path, staged: &Path) -> Result<PathBuf> {
    let backup = backup_path(current);
    if backup.symlink_metadata().is_ok() {
        ensure_regular_file(&backup, "резервной копии exe")?;
        fs::remove_file(&backup)
            .context("Не удалось удалить старую резервную копию exe перед обновлением")?;
    }

    fs::rename(current, &backup).context("Не удалось переместить текущий exe в резервную копию")?;

    if let Err(err) = fs::rename(staged, current) {
        if let Err(rb_err) = fs::rename(&backup, current) {
            bail!(
                "Не удалось установить новый exe: {err:#}. Ошибка отката (предыдущий EXE сохранён в .old): {rb_err:#}"
            );
        }
        return Err(err).context("Не удалось установить новый exe (выполнен откат)");
    }

    Ok(backup)
}

fn is_retryable_spawn_error(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(32) | Some(5) | Some(33))
        || err.kind() == io::ErrorKind::PermissionDenied
}

const ROLLBACK_ERROR_MSG: &str =
    "Новая версия не запустилась и была автоматически возвращена прежняя.";

fn spawn_with_retry(current: &Path, ready_path: &Path) -> io::Result<Child> {
    let mut last_err = None;
    for attempt in 0..16 {
        match Command::new(current)
            .arg("--relaunch")
            .arg("--update-ready")
            .arg(ready_path)
            .spawn()
        {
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

fn is_ready_marker(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    !meta.file_type().is_symlink()
        && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
        && meta.is_file()
        && meta.len() > 0
}

fn wait_for_ready(child: &mut Child, ready_path: &Path, health_timeout: Duration) -> bool {
    let deadline = Instant::now() + health_timeout;
    loop {
        if is_ready_marker(ready_path) {
            return true;
        }
        match child.try_wait() {
            Ok(Some(_)) => {
                return is_ready_marker(ready_path);
            }
            Ok(None) => {}
            Err(_) => return false,
        }
        let now = Instant::now();
        if now >= deadline {
            return is_ready_marker(ready_path);
        }
        let sleep_for = (deadline - now).min(Duration::from_millis(50));
        std::thread::sleep(sleep_for);
    }
}

fn rollback_broken_binary(current: &Path, backup: &Path) -> Result<()> {
    let dir = current
        .parent()
        .ok_or_else(|| anyhow!("Не удалось определить папку программы для отката."))?;
    let id = getrandom::u64().unwrap_or(0);
    let failed_tmp = dir.join(format!(".vip-vpn-failed-{id:016x}.tmp"));

    let mut moved_broken = false;
    if current.symlink_metadata().is_ok() {
        for attempt in 0..20 {
            match fs::rename(current, &failed_tmp) {
                Ok(()) => {
                    moved_broken = true;
                    break;
                }
                Err(err) if attempt < 19 && is_retryable_spawn_error(&err) => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(_) => break,
            }
        }
        if !moved_broken {
            let _ = fs::remove_file(current);
        }
    }

    let mut last_err = None;
    let mut restored = false;
    for attempt in 0..20 {
        match fs::rename(backup, current) {
            Ok(()) => {
                restored = true;
                break;
            }
            Err(err) if attempt < 19 && is_retryable_spawn_error(&err) => {
                last_err = Some(err);
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(err) => {
                last_err = Some(err);
                break;
            }
        }
    }

    if moved_broken {
        let _ = fs::remove_file(&failed_tmp);
    }

    if restored {
        Ok(())
    } else {
        Err(last_err
            .map(anyhow::Error::from)
            .unwrap_or_else(|| anyhow!("Не удалось восстановить резервную копию exe")))
    }
}

fn verify_file_locked(path: &Path, size: u64, digest: &str, label: &str) -> Result<File> {
    ensure_regular_file(path, label)?;
    // FILE_SHARE_READ запрещает перезапись и подмену файла во время проверки и запуска.
    let mut file = File::options().read(true).share_mode(1).open(path)?;
    let meta = file.metadata()?;
    ensure!(
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0 && meta.is_file(),
        "Отклонён недопустимый файл ({label}): не обычный файл."
    );
    ensure!(meta.len() == size, "Размер файла обновления изменился.");
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    ensure!(
        format!("{:x}", hash.finalize()) == digest,
        "Файл обновления изменён после загрузки."
    );
    Ok(file)
}

fn check_installed_binary(current: &Path, staged: &StagedUpdate) -> Result<File> {
    verify_file_locked(
        current,
        staged.size,
        &staged.digest,
        "установленного файла обновления",
    )
}

fn swap_and_relaunch_inner<F>(
    current: &Path,
    staged: &StagedUpdate,
    pubkey: &[u8; 32],
    health_timeout: Duration,
    on_before_spawn: F,
) -> Result<()>
where
    F: FnOnce(),
{
    ensure_regular_file(&staged.path, "временного файла обновления")?;
    ensure_regular_file(current, "текущего файла VIP VPN")?;

    // Проверяем подпись и файл до подмены текущего EXE, удерживая FILE_SHARE_READ.
    verify_signature(
        pubkey,
        &staged.tag,
        staged.size,
        &staged.digest,
        &staged.signature,
    )?;
    {
        let _verified = verify_file_locked(
            &staged.path,
            staged.size,
            &staged.digest,
            "временного файла обновления",
        )?;
    }

    let dir = current
        .parent()
        .ok_or_else(|| anyhow!("Не удалось определить папку с текущим файлом VIP VPN"))?;
    let ready_id =
        getrandom::u64().map_err(|_| anyhow!("Не удалось создать имя файла готовности"))?;
    let ready_path = dir.join(format!(".vip-vpn-ready-{ready_id:016x}.tmp"));
    let _ = fs::remove_file(&ready_path);

    let backup = swap_files(current, &staged.path)?;

    let guard = match check_installed_binary(current, staged) {
        Ok(g) => g,
        Err(err) => {
            if let Err(rb_err) = rollback_broken_binary(current, &backup) {
                bail!(
                    "Проверка установленного обновления не пройдена: {err:#}. Ошибка отката (предыдущий EXE сохранён в .old): {rb_err:#}"
                );
            }
            return Err(err)
                .context("Проверка установленного обновления не пройдена (выполнен откат)");
        }
    };

    // Вызываем колбэк строго после обеих проверок verify_file_locked и прямо перед запуском нового процесса.
    on_before_spawn();

    let mut child = match spawn_with_retry(current, &ready_path) {
        Ok(child) => child,
        Err(err) => {
            drop(guard);
            let _ = fs::remove_file(&ready_path);
            if let Err(rb_err) = rollback_broken_binary(current, &backup) {
                bail!(
                    "Не удалось перезапустить обновлённый VIP VPN: {err:#}. Ошибка отката (предыдущий EXE сохранён в .old): {rb_err:#}"
                );
            }
            bail!("{ROLLBACK_ERROR_MSG}");
        }
    };

    let healthy = wait_for_ready(&mut child, &ready_path, health_timeout);
    if healthy {
        let _ = fs::remove_file(&ready_path);
        drop(guard);
        return Ok(());
    }

    // Новая версия завершилась слишком рано или зависла — останавливаем и откатываем.
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_file(&ready_path);
    drop(guard);

    if let Err(rb_err) = rollback_broken_binary(current, &backup) {
        bail!("{ROLLBACK_ERROR_MSG} Ошибка отката (предыдущий EXE сохранён в .old): {rb_err:#}");
    }
    bail!("{ROLLBACK_ERROR_MSG}");
}

pub fn swap_and_relaunch_with<F>(staged: &StagedUpdate, on_before_spawn: F) -> Result<()>
where
    F: FnOnce(),
{
    let current =
        std::env::current_exe().context("Не удалось определить путь к текущему файлу VIP VPN")?;
    swap_and_relaunch_inner(
        &current,
        staged,
        &UPDATE_SIGNING_PUBKEY,
        LAUNCH_HEALTH_TIMEOUT,
        on_before_spawn,
    )
}

#[allow(dead_code)]
pub fn swap_and_relaunch(staged: &StagedUpdate) -> Result<()> {
    swap_and_relaunch_with(staged, || {})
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
    fn asset_must_belong_to_same_repo_release_and_include_digest() {
        let release = |tag: &str, repo: &str, digest: Option<&str>| {
            let url =
                |file: &str| format!("https://github.com/{repo}/releases/download/{tag}/{file}");
            let payload = serde_json::from_value(serde_json::json!({
                "tag_name":"v3.0.1", "assets":[
                    {"name":ASSET_EXE, "browser_download_url":url(ASSET_EXE),"size":MIN_EXE_BYTES,"digest":digest},
                    {"name":ASSET_SHA, "browser_download_url":url(ASSET_SHA)},
                    {"name":ASSET_SIG, "browser_download_url":url(ASSET_SIG),"size":104}
                ]
            })).unwrap();
            check_payload(payload, "3.0.0")
        };
        let digest = format!("sha256:{}", "ab".repeat(32));
        assert!(matches!(
            release("v3.0.1", REPO, Some(&digest)),
            Ok(CheckResult::Available(_))
        ));
        assert!(release("v3.0.0", REPO, Some(&digest)).is_err());
        assert!(release("v3.0.1", "other/project", Some(&digest)).is_err());
        assert!(release("v3.0.1", REPO, Some("sha256:bad")).is_err());
        assert!(release("v3.0.1", REPO, None).is_err());

        // Отсутствующий файл подписи или недоверенная ссылка на подпись должны отклоняться.
        let url = |file: &str| format!("https://github.com/{REPO}/releases/download/v3.0.1/{file}");
        let missing_sig = serde_json::from_value(serde_json::json!({
            "tag_name":"v3.0.1", "assets":[
                {"name":ASSET_EXE, "browser_download_url":url(ASSET_EXE),"size":MIN_EXE_BYTES,"digest":&digest},
                {"name":ASSET_SHA, "browser_download_url":url(ASSET_SHA)}
            ]
        })).unwrap();
        assert!(check_payload(missing_sig, "3.0.0").is_err());

        let untrusted_sig = serde_json::from_value(serde_json::json!({
            "tag_name":"v3.0.1", "assets":[
                {"name":ASSET_EXE, "browser_download_url":url(ASSET_EXE),"size":MIN_EXE_BYTES,"digest":&digest},
                {"name":ASSET_SHA, "browser_download_url":url(ASSET_SHA)},
                {"name":ASSET_SIG, "browser_download_url":"https://evil.example/app.exe.sig","size":104}
            ]
        })).unwrap();
        assert!(check_payload(untrusted_sig, "3.0.0").is_err());
    }

    #[test]
    fn deferred_update_rechecks_file_and_prevents_rewrite_until_launch() {
        let path =
            std::env::temp_dir().join(format!("vip-test-{:016x}.tmp", getrandom::u64().unwrap()));
        File::create_new(&path)
            .unwrap()
            .write_all(b"first")
            .unwrap();
        let staged = StagedUpdate {
            path: path.clone(),
            tag: "v1.3.6".to_owned(),
            size: 5,
            digest: format!("{:x}", Sha256::digest(b"first")),
            signature: [0u8; 64],
        };
        let guard = check_installed_binary(&path, &staged).unwrap();
        assert!(fs::write(&path, b"other").is_err());
        drop(guard);
        fs::write(&path, b"other").unwrap();
        assert!(check_installed_binary(&path, &staged).is_err());
        drop(staged);
        assert!(!path.exists());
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
    fn cleanup_stale_tmp_removes_only_update_temps() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "vip-vpn-cleanup-test-{unique}-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let stale = dir.join(".vip-vpn-update-0123456789abcdef.tmp");
        let stale_ready = dir.join(".vip-vpn-ready-0123456789abcdef.tmp");
        let stale_failed = dir.join(".vip-vpn-failed-0123456789abcdef.tmp");
        let keep_exe = dir.join("VIP VPN by mistmanager.exe");
        let keep_other = dir.join("other.tmp");
        fs::write(&stale, b"temp").unwrap();
        fs::write(&stale_ready, b"ok").unwrap();
        fs::write(&stale_failed, b"bad").unwrap();
        fs::write(&keep_exe, b"exe").unwrap();
        fs::write(&keep_other, b"other").unwrap();

        cleanup_stale_tmp(&dir);
        assert!(!stale.exists());
        assert!(!stale_ready.exists());
        assert!(!stale_failed.exists());
        assert!(keep_exe.exists());
        assert!(keep_other.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_regular_file_rejects_directory_and_verify_locks() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "vip-vpn-verify-test-{unique}-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        assert!(ensure_regular_file(&dir, "dir").is_err());

        let file_path = dir.join("update.tmp");
        fs::write(&file_path, b"payload").unwrap();
        let digest = format!("{:x}", Sha256::digest(b"payload"));
        let guard = verify_file_locked(&file_path, 7, &digest, "tmp").unwrap();
        assert!(fs::write(&file_path, b"tampered").is_err());
        drop(guard);
        assert!(verify_file_locked(&file_path, 8, &digest, "tmp").is_err());
        assert!(verify_file_locked(&file_path, 7, &"00".repeat(32), "tmp").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn swap_files_preserves_staged_on_failure() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("vip-vpn-swap-keep-{unique}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let current = dir.join("app.exe");
        let staged = dir.join(".vip-vpn-update-test.tmp");
        fs::write(&current, b"old").unwrap();
        fs::write(&staged, b"new").unwrap();
        // Hold staged exclusively? Test backup rollback on directory as staged.
        let bad_staged = dir.join("not-a-file");
        let err = swap_files(&current, &bad_staged).unwrap_err();
        assert!(err.to_string().contains("Не удалось установить новый exe"));
        assert_eq!(fs::read(&current).unwrap(), b"old");
        assert!(staged.exists());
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

    #[test]
    fn download_control_tracks_stage_bytes_and_cancel() {
        let ctrl = DownloadControl::new(1024);
        assert_eq!(ctrl.stage(), DownloadStage::CheckingSha);
        assert_eq!(ctrl.downloaded(), 0);
        assert_eq!(ctrl.total(), 1024);
        assert!(!ctrl.is_cancelled());

        ctrl.set_stage(DownloadStage::Downloading);
        ctrl.set_downloaded(512);
        assert_eq!(ctrl.stage(), DownloadStage::Downloading);
        assert_eq!(ctrl.downloaded(), 512);

        ctrl.set_stage(DownloadStage::Verifying);
        ctrl.set_total(2048);
        assert_eq!(ctrl.stage(), DownloadStage::Verifying);
        assert_eq!(ctrl.total(), 2048);

        ctrl.cancel();
        assert!(ctrl.is_cancelled());
    }

    #[test]
    fn copy_with_progress_updates_bytes_limits_and_cancels() {
        let data = vec![7u8; COPY_BUF_SIZE * 2 + 123];
        let ctrl = DownloadControl::new(data.len() as u64);
        ctrl.set_stage(DownloadStage::Downloading);
        let mut out = Vec::new();
        let written = copy_limited_with_progress(
            io::Cursor::new(&data),
            &mut out,
            data.len() as u64,
            Some(&ctrl),
            true,
        )
        .unwrap();
        assert_eq!(written, data.len() as u64);
        assert_eq!(ctrl.downloaded(), data.len() as u64);
        assert_eq!(out, data);

        let mut too_big = Vec::new();
        let err = copy_limited_with_progress(
            io::Cursor::new(&data),
            &mut too_big,
            100,
            Some(&ctrl),
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("превышает допустимый размер"));

        let cancelled_ctrl = DownloadControl::new(data.len() as u64);
        cancelled_ctrl.cancel();
        let mut aborted = Vec::new();
        let err = copy_limited_with_progress(
            io::Cursor::new(&data),
            &mut aborted,
            data.len() as u64,
            Some(&cancelled_ctrl),
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("отменена"));
        assert!(aborted.is_empty());
    }

    fn test_ed25519_keypair() -> (ring::signature::Ed25519KeyPair, [u8; 32]) {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pubkey: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        (kp, pubkey)
    }

    fn sign_bytes(
        kp: &ring::signature::Ed25519KeyPair,
        tag: &str,
        bytes: &[u8],
    ) -> (String, [u8; 64]) {
        let sha = format!("{:x}", Sha256::digest(bytes));
        let payload = canonical_signature_payload(tag, bytes.len() as u64, &sha);
        let sig: [u8; 64] = kp.sign(&payload).as_ref().try_into().unwrap();
        (sha, sig)
    }

    #[test]
    fn ed25519_sign_verify_and_tamper_checks() {
        let (kp, pubkey) = test_ed25519_keypair();
        let (_other_kp, other_pubkey) = test_ed25519_keypair();
        let data = b"vip-vpn-release-binary";
        let tag = "v1.3.6";
        let (sha, sig) = sign_bytes(&kp, tag, data);

        // Корректная подпись проходит проверку.
        assert!(verify_signature(&pubkey, tag, data.len() as u64, &sha, &sig).is_ok());

        // Формат файла подписи.
        let sig_file = format!("{SIG_PREFIX} {}\n", BASE64_STANDARD.encode(sig));
        assert_eq!(parse_signature(&sig_file).unwrap(), sig);
        assert!(parse_signature(&format!("\u{feff} {sig_file}\r\n")).is_ok());

        // Неверные форматы .sig отклоняются.
        for bad in [
            "",
            "   \n",
            "wrong-prefix AAAA",
            &format!("{SIG_PREFIX} not-valid-base64!!!"),
            &format!("{SIG_PREFIX} {}", BASE64_STANDARD.encode([1u8; 32])),
            &format!("{SIG_PREFIX} {} extra", BASE64_STANDARD.encode(sig)),
            &format!("{SIG_PREFIX} {}\nextra-line", BASE64_STANDARD.encode(sig)),
        ] {
            assert!(parse_signature(bad).is_err(), "expected error for {bad:?}");
        }

        // Подмена sha, размера, тега, ключа и нулевой ключ отклоняются.
        let tampered_sha = format!("{:x}", Sha256::digest(b"tampered"));
        assert!(verify_signature(&pubkey, tag, data.len() as u64, &tampered_sha, &sig).is_err());
        assert!(verify_signature(&pubkey, tag, data.len() as u64 + 1, &sha, &sig).is_err());
        assert!(verify_signature(&pubkey, "v1.3.7", data.len() as u64, &sha, &sig).is_err());
        assert!(verify_signature(&other_pubkey, tag, data.len() as u64, &sha, &sig).is_err());
        assert!(verify_signature(&[0u8; 32], tag, data.len() as u64, &sha, &sig).is_err());
    }

    fn make_watchdog_temp_dir(label: &str) -> PathBuf {
        let id = getrandom::u64().unwrap();
        let dir = std::env::temp_dir().join(format!("vip-vpn-watchdog-{label}-{id:016x}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn watchdog_rolls_back_on_immediate_crash() {
        let dir = make_watchdog_temp_dir("crash");
        let current = dir.join("app.cmd");
        let staged_path = dir.join(".vip-vpn-update-crash.tmp");
        let old_body = b"@echo off\r\nrem old-version\r\n";
        let new_body = b"@echo off\r\nexit /b 1\r\n";
        fs::write(&current, old_body).unwrap();
        fs::write(&staged_path, new_body).unwrap();

        let (kp, pubkey) = test_ed25519_keypair();
        let (digest, signature) = sign_bytes(&kp, "v1.3.6", new_body);
        let staged = StagedUpdate {
            path: staged_path,
            tag: "v1.3.6".to_owned(),
            digest,
            size: new_body.len() as u64,
            signature,
        };

        let err =
            swap_and_relaunch_inner(&current, &staged, &pubkey, Duration::from_secs(3), || {})
                .unwrap_err();
        assert_eq!(err.to_string(), ROLLBACK_ERROR_MSG);
        assert_eq!(fs::read(&current).unwrap(), old_body);
        assert!(!backup_path(&current).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn watchdog_kills_hanging_process_and_rolls_back() {
        let dir = make_watchdog_temp_dir("hang");
        let current = dir.join("app.cmd");
        let staged_path = dir.join(".vip-vpn-update-hang.tmp");
        let old_body = b"@echo off\r\nrem old-version\r\n";
        let new_body = b"@echo off\r\nping -n 6 127.0.0.1 >nul\r\n";
        fs::write(&current, old_body).unwrap();
        fs::write(&staged_path, new_body).unwrap();

        let (kp, pubkey) = test_ed25519_keypair();
        let (digest, signature) = sign_bytes(&kp, "v1.3.6", new_body);
        let staged = StagedUpdate {
            path: staged_path,
            tag: "v1.3.6".to_owned(),
            digest,
            size: new_body.len() as u64,
            signature,
        };

        let started = Instant::now();
        let err = swap_and_relaunch_inner(
            &current,
            &staged,
            &pubkey,
            Duration::from_millis(500),
            || {},
        )
        .unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(450),
            "too fast: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "did not kill hang: {elapsed:?}"
        );
        assert_eq!(err.to_string(), ROLLBACK_ERROR_MSG);
        assert_eq!(fs::read(&current).unwrap(), old_body);
        assert!(!backup_path(&current).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn watchdog_succeeds_when_new_process_signals_ready() {
        let dir = make_watchdog_temp_dir("ok");
        let current = dir.join("app.cmd");
        let staged_path = dir.join(".vip-vpn-update-ok.tmp");
        let old_body = b"@echo off\r\nrem old-version\r\n";
        let new_body = b"@echo off\r\n:loop\r\nif \"%~1\"==\"\" exit /b 1\r\nif /i \"%~1\"==\"--update-ready\" (\r\n  echo ok>\"%~2\"\r\n  exit /b 0\r\n)\r\nshift\r\ngoto loop\r\n";
        fs::write(&current, old_body).unwrap();
        fs::write(&staged_path, new_body).unwrap();

        let (kp, pubkey) = test_ed25519_keypair();
        let (digest, signature) = sign_bytes(&kp, "v1.3.6", new_body);
        let staged = StagedUpdate {
            path: staged_path,
            tag: "v1.3.6".to_owned(),
            digest,
            size: new_body.len() as u64,
            signature,
        };

        swap_and_relaunch_inner(&current, &staged, &pubkey, Duration::from_secs(5), || {}).unwrap();
        assert_eq!(fs::read(&current).unwrap(), new_body);
        assert!(backup_path(&current).exists());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".vip-vpn-ready-")
            })
            .collect();
        assert!(leftovers.is_empty(), "ready marker should be removed");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn swap_calls_on_before_spawn_only_after_verification() {
        let dir = make_watchdog_temp_dir("before-spawn");
        let current = dir.join("app.cmd");
        let staged_path = dir.join(".vip-vpn-update-cb.tmp");
        let marker = dir.join("before-spawn.flag");
        let observed = dir.join("observed.flag");
        let old_body = b"@echo off\r\nrem old-version\r\n";
        let new_body = format!(
            "@echo off\r\nif exist \"{}\" echo yes>\"{}\"\r\n:loop\r\nif \"%~1\"==\"\" exit /b 1\r\nif /i \"%~1\"==\"--update-ready\" (\r\n  echo ok>\"%~2\"\r\n  exit /b 0\r\n)\r\nshift\r\ngoto loop\r\n",
            marker.display(),
            observed.display()
        )
        .into_bytes();
        fs::write(&current, old_body).unwrap();
        fs::write(&staged_path, &new_body).unwrap();

        let (kp, pubkey) = test_ed25519_keypair();
        let (digest, signature) = sign_bytes(&kp, "v1.3.7", &new_body);
        let bad_staged = StagedUpdate {
            path: staged_path.clone(),
            tag: "v1.3.7".to_owned(),
            digest: "00".repeat(32),
            size: new_body.len() as u64,
            signature,
        };

        let called = AtomicBool::new(false);
        assert!(swap_and_relaunch_inner(
            &current,
            &bad_staged,
            &pubkey,
            Duration::from_secs(3),
            || called.store(true, Ordering::SeqCst),
        )
        .is_err());
        assert!(
            !called.load(Ordering::SeqCst),
            "callback must not run when verification fails"
        );
        // Не удаляем staged_path через Drop от bad_staged перед второй проверкой.
        std::mem::forget(bad_staged);

        let good_staged = StagedUpdate {
            path: staged_path,
            tag: "v1.3.7".to_owned(),
            digest,
            size: new_body.len() as u64,
            signature,
        };
        let marker_for_cb = marker.clone();
        swap_and_relaunch_inner(
            &current,
            &good_staged,
            &pubkey,
            Duration::from_secs(5),
            || {
                fs::write(&marker_for_cb, b"released").unwrap();
            },
        )
        .unwrap();
        assert!(marker.exists(), "callback must run before spawn");
        assert!(
            observed.exists(),
            "child must see effects of on_before_spawn"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
