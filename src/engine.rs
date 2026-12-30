use crate::{
    profile::{Endpoint, Profile},
    proxy::SystemProxy,
    store::{Mode, Settings},
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::process::{Command, Stdio};
use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{Read, Write},
    net::TcpListener,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc, Mutex,
    },
    thread,
    time::{Duration as D, Instant},
};
mod health;
mod lock;
mod plan;
mod rtt;
mod traffic;
use plan::Plan;
#[cfg(test)]
mod measurement;
#[cfg(test)]
mod tests;
#[cfg(not(test))]
use windows_sys::Win32::System::Console::*;
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        STILL_ACTIVE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::SECURITY_ATTRIBUTES,
    System::{
        JobObjects::*,
        Threading::{
            CreateProcessW, GetExitCodeProcess, ResumeThread, TerminateProcess,
            WaitForSingleObject, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED,
            PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
        },
    },
};
use zeroize::Zeroizing;

const FILE_SHARE_READ: u32 = 0x1;
const FILE_NAME_NORMALIZED_DOS: u32 = 0x0;
const STDERR_CAP: usize = 4096;
const RETRY_BACKOFF: [D; 3] = [D::from_secs(2), D::from_secs(5), D::from_secs(10)];

#[link(name = "kernel32")]
extern "system" {
    fn CreatePipe(
        hReadPipe: *mut HANDLE,
        hWritePipe: *mut HANDLE,
        lpPipeAttributes: *const SECURITY_ATTRIBUTES,
        nSize: u32,
    ) -> i32;
    fn GetFinalPathNameByHandleW(
        hFile: HANDLE,
        lpszFilePath: *mut u16,
        cchFilePath: u32,
        dwFlags: u32,
    ) -> u32;
}

#[cfg(not(test))]
static CONSOLE_LOCK: Mutex<()> = Mutex::new(());

// Тесты запускают несколько экземпляров ядра параллельно. Наследуемые
// дескрипторы каналов одного запуска не должны попадать в другой: иначе
// читатель stderr не получит EOF после остановки процесса.
#[cfg(test)]
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

fn retry_delay(attempt: usize) -> D {
    RETRY_BACKOFF[attempt.saturating_sub(1).min(RETRY_BACKOFF.len() - 1)]
}

fn wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

fn strip_extended_prefix(path: String) -> PathBuf {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        PathBuf::from(path)
    }
}

fn final_path_for_handle(file: &File) -> Result<PathBuf> {
    let mut buf = vec![0u16; 512];
    loop {
        let len = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED_DOS,
            )
        };
        ensure!(len != 0, "Не удалось подтвердить путь к sing-box.exe.");
        if (len as usize) < buf.len() {
            let text = OsString::from_wide(&buf[..len as usize])
                .to_string_lossy()
                .into_owned();
            return Ok(strip_extended_prefix(text));
        }
        ensure!(len <= 32768, "Слишком длинный путь к sing-box.exe.");
        buf.resize(len as usize + 1, 0);
    }
}

struct VerifiedCore {
    path: PathBuf,
    handle: File,
}

fn hash_file(file: &mut File) -> Result<String> {
    let mut hash = Sha256::new();
    std::io::copy(file, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

fn open_verified(path: &Path) -> Result<Option<VerifiedCore>> {
    let Ok(mut file) = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
    else {
        return Ok(None);
    };
    let digest = hash_file(&mut file)?;
    if digest != HASH {
        return Ok(None);
    }
    let canonical = final_path_for_handle(&file)?;
    Ok(Some(VerifiedCore {
        path: canonical,
        handle: file,
    }))
}

const HASH: &str = "221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6";
#[cfg(any(not(feature = "standalone"), test))]
fn core_path() -> Result<PathBuf> {
    const CORE: &str = "core/sing-box.exe";
    let dir = std::env::current_exe()?
        .parent()
        .context("Не удалось открыть папку клиента.")?
        .to_owned();
    let mut file = dir.join(CORE);
    if !file.is_file() && (cfg!(debug_assertions) || cfg!(test)) {
        file = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CORE);
    }
    ensure!(
        file.is_file(),
        "Нет core\\sing-box.exe. Распакуйте клиент целиком."
    );
    Ok(file)
}
#[cfg(test)]
fn valid_core(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    Ok(hash_file(&mut file)? == HASH)
}

#[cfg(feature = "standalone")]
fn unpack_core(directory: &Path) -> Result<VerifiedCore> {
    use flate2::read::DeflateDecoder;
    use std::fs;
    const PACKED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sing-box.deflate"));
    let dest = directory.join("sing-box.exe");
    if let Some(verified) = open_verified(&dest)? {
        return Ok(verified);
    }
    fs::create_dir_all(directory)?;
    let id = getrandom::u64().map_err(|_| anyhow!("Не удалось создать временное имя ядра."))?;
    let tmp = directory.join(format!(".core-{id:016x}.tmp"));
    let mut out = File::create_new(&tmp)?;
    // Временный файл находится в той же папке. Незавершённая распаковка
    // не заменит рабочую версию, проверка выполняется до переименования.
    let mut hasher = Sha256::new();
    let mut decoder = DeflateDecoder::new(PACKED);
    let mut buf = [0u8; 64 * 1024];
    let write = (|| -> std::io::Result<()> {
        loop {
            let n = decoder.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
        out.sync_all()
    })();
    drop(out);
    let install = (|| -> Result<()> {
        write?;
        ensure!(
            format!("{:x}", hasher.finalize()) == HASH,
            "Встроенное ядро повреждено."
        );
        fs::rename(&tmp, &dest)?;
        Ok(())
    })();
    if install.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    install?;
    open_verified(&dest)?.context("Контрольная сумма sing-box не совпала. Восстановите клиент.")
}

#[cfg(all(feature = "standalone", not(test)))]
fn verify() -> Result<VerifiedCore> {
    let dir = crate::store::app_dir()?.join("core").join(&HASH[..16]);
    unpack_core(&dir).context("Не удалось подготовить встроенное ядро sing-box.")
}

#[cfg(any(not(feature = "standalone"), test))]
fn verify() -> Result<VerifiedCore> {
    let path = core_path()?;
    open_verified(&path)?.context("Контрольная сумма sing-box не совпала. Восстановите клиент.")
}

struct RawHandle(HANDLE);
impl RawHandle {
    fn new(handle: HANDLE) -> Self {
        Self(handle)
    }
    fn get(&self) -> HANDLE {
        self.0
    }
    fn valid(&self) -> bool {
        !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE
    }
    fn into_file(self) -> File {
        let h = self.0;
        std::mem::forget(self);
        unsafe { File::from_raw_handle(h) }
    }
}
impl Drop for RawHandle {
    fn drop(&mut self) {
        if self.valid() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn create_pipe_pair() -> Result<(RawHandle, RawHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let mut read = null_mut();
    let mut write = null_mut();
    ensure!(
        unsafe { CreatePipe(&mut read, &mut write, &sa, 0) } != 0,
        "Не удалось создать канал обмена с sing-box."
    );
    Ok((RawHandle::new(read), RawHandle::new(write)))
}

fn disable_inherit(handle: &RawHandle) -> Result<()> {
    ensure!(
        unsafe { SetHandleInformation(handle.get(), HANDLE_FLAG_INHERIT, 0) } != 0,
        "Не удалось настроить дескриптор процесса sing-box."
    );
    Ok(())
}

fn open_inheritable_nul() -> Result<RawHandle> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("NUL")
        .context("Не удалось открыть NUL для stdout sing-box.")?;
    let raw = file.as_raw_handle();
    std::mem::forget(file);
    let handle = RawHandle::new(raw);
    ensure!(
        unsafe { SetHandleInformation(handle.get(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
            != 0,
        "Не удалось настроить stdout sing-box."
    );
    Ok(handle)
}

fn is_uuid_like(token: &str) -> bool {
    let b = token.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn is_secret_token(token: &str) -> bool {
    let candidate = token
        .rsplit_once(':')
        .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(token, |(ip, _)| ip);
    if is_uuid_like(token)
        || is_uuid_like(candidate)
        || candidate.parse::<std::net::Ipv4Addr>().is_ok()
    {
        return true;
    }
    if token.len() >= 16 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    if token.len() >= 24
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
        && token.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

fn redact_stderr(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let hide_value = [
            "password",
            "secret",
            "private_key",
            "public_key",
            "pre_shared_key",
            "short_id",
            "bearer ",
            "authorization",
            "token",
        ]
        .iter()
        .any(|k| lower.contains(k));
        if !out.is_empty() {
            out.push('\n');
        }
        if hide_value {
            if let Some((head, _)) = trimmed.split_once(':') {
                out.push_str(head.trim());
                out.push_str(": [скрыто]");
            } else {
                out.push_str("[скрыто]");
            }
            continue;
        }
        let mut first = true;
        for word in trimmed.split_whitespace() {
            if !first {
                out.push(' ');
            }
            first = false;
            let stripped = word.trim_matches(|c: char| {
                matches!(
                    c,
                    '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
                )
            });
            if is_secret_token(stripped) || stripped.contains("://") && stripped.contains('@') {
                out.push_str("[скрыто]");
            } else {
                out.push_str(word);
            }
        }
    }
    let truncated: String = out.chars().take(480).collect();
    truncated
}

struct Job(RawHandle);
impl Job {
    fn new() -> Result<Self> {
        unsafe {
            let job = Self(RawHandle::new(CreateJobObjectW(null(), null())));
            ensure!(job.0.valid(), "Не удалось создать группу процессов.");
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            ensure!(
                SetInformationJobObject(
                    job.0.get(),
                    JobObjectExtendedLimitInformation,
                    (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of_val(&limits) as u32
                ) != 0,
                "Windows не приняла параметры управления процессом."
            );
            Ok(job)
        }
    }
}

struct Process {
    process: RawHandle,
    pid: u32,
    exit_code: Option<u32>,
    stderr: Arc<Mutex<Vec<u8>>>,
    stderr_thread: Option<thread::JoinHandle<()>>,
    _job: Job,
}
impl Process {
    fn spawn(exe: &Path, action: &str, config: &Value) -> Result<Self> {
        let exe_str = exe
            .to_str()
            .context("Путь к sing-box.exe содержит недопустимые символы.")?;
        ensure!(!exe_str.contains('"'), "Недопустимый путь к sing-box.exe.");
        let parent = exe.parent().context("Нет папки sing-box.exe.")?;
        let job = Job::new()?;
        #[cfg(test)]
        let spawn_guard = SPAWN_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (stdin_r, stdin_w) = create_pipe_pair()?;
        let (stderr_r, stderr_w) = create_pipe_pair()?;
        let stdout_w = open_inheritable_nul()?;
        disable_inherit(&stdin_w)?;
        disable_inherit(&stderr_r)?;

        let app_w = wide_null(exe.as_os_str());
        let mut cmd_w = wide_null(std::ffi::OsStr::new(&format!(
            "\"{exe_str}\" {action} -c stdin"
        )));
        let dir_w = wide_null(parent.as_os_str());
        let si = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: stdin_r.get(),
            hStdOutput: stdout_w.get(),
            hStdError: stderr_w.get(),
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        let created = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_SUSPENDED,
                null(),
                dir_w.as_ptr(),
                &si,
                &mut pi,
            )
        };
        drop(stdin_r);
        drop(stderr_w);
        drop(stdout_w);
        #[cfg(test)]
        drop(spawn_guard);
        ensure!(created != 0, "Не удалось запустить sing-box.");
        let process = RawHandle::new(pi.hProcess);
        let thread = RawHandle::new(pi.hThread);
        let pid = pi.dwProcessId;
        if unsafe { AssignProcessToJobObject(job.0.get(), process.get()) } == 0 {
            unsafe {
                TerminateProcess(process.get(), 1);
                WaitForSingleObject(process.get(), 5000);
            }
            bail!("Windows не разрешила контролировать процесс sing-box.");
        }
        if unsafe { ResumeThread(thread.get()) } == u32::MAX {
            unsafe {
                TerminateProcess(process.get(), 1);
                WaitForSingleObject(process.get(), 5000);
            }
            bail!("Windows не смогла возобновить процесс sing-box.");
        }
        drop(thread);

        let stderr = Arc::new(Mutex::new(Vec::new()));
        let stderr_buf = Arc::clone(&stderr);
        let mut stderr_file = stderr_r.into_file();
        let stderr_thread = thread::Builder::new()
            .name("vip-stderr".into())
            .spawn(move || {
                let mut chunk = [0u8; 1024];
                loop {
                    match stderr_file.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut locked = stderr_buf.lock().unwrap_or_else(|e| e.into_inner());
                            let remaining = STDERR_CAP.saturating_sub(locked.len());
                            if remaining > 0 {
                                locked.extend_from_slice(&chunk[..n.min(remaining)]);
                            }
                        }
                    }
                }
            })
            .ok();

        let mut p = Self {
            process,
            pid,
            exit_code: None,
            stderr,
            stderr_thread,
            _job: job,
        };
        let raw = Zeroizing::new(serde_json::to_vec(config)?);
        let mut stdin_file = stdin_w.into_file();
        if let Err(err) = stdin_file.write_all(&raw) {
            drop(stdin_file);
            p.stop();
            let detail = p.take_stderr();
            if detail.is_empty() {
                return Err(err).context("Не удалось передать конфигурацию в sing-box.");
            }
            bail!("Не удалось передать конфигурацию в sing-box: {detail}");
        }
        drop(stdin_file);
        Ok(p)
    }
    fn id(&self) -> u32 {
        self.pid
    }
    fn poll_exit(&mut self) -> Option<u32> {
        if let Some(code) = self.exit_code {
            return Some(code);
        }
        let wait = unsafe { WaitForSingleObject(self.process.get(), 0) };
        if wait != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(self.process.get(), &mut code) } != 0
            && code != STILL_ACTIVE as u32
        {
            self.exit_code = Some(code);
            return Some(code);
        }
        self.exit_code = Some(1);
        Some(1)
    }
    fn running(&mut self) -> bool {
        self.poll_exit().is_none()
    }
    fn wait(&mut self) -> Result<bool> {
        if let Some(code) = self.exit_code {
            return Ok(code == 0);
        }
        let status = unsafe { WaitForSingleObject(self.process.get(), u32::MAX) };
        ensure!(status == WAIT_OBJECT_0, "Сбой ожидания процесса sing-box.");
        let mut code = 1u32;
        let _ = unsafe { GetExitCodeProcess(self.process.get(), &mut code) };
        self.exit_code = Some(code);
        Ok(code == 0)
    }
    fn take_stderr(&mut self) -> String {
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
        let locked = self.stderr.lock().unwrap_or_else(|e| e.into_inner());
        redact_stderr(&locked)
    }
    fn stop(&mut self) {
        if !self.running() {
            if let Some(handle) = self.stderr_thread.take() {
                let _ = handle.join();
            }
            return;
        }
        #[cfg(not(test))]
        let sent_break = {
            let _guard = CONSOLE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            unsafe {
                // Отдельная консоль и отдельная группа принадлежат только этому дочернему процессу.
                if AttachConsole(self.id()) != 0 {
                    let sent = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, self.id()) != 0;
                    let _ = FreeConsole();
                    sent
                } else {
                    false
                }
            }
        };
        #[cfg(not(test))]
        if sent_break {
            for _ in 0..25 {
                if !self.running() {
                    if let Some(handle) = self.stderr_thread.take() {
                        let _ = handle.join();
                    }
                    return;
                }
                thread::sleep(D::from_millis(32));
            }
        }
        if self.running() {
            unsafe {
                TerminateProcess(self.process.get(), 1);
            }
        }
        if unsafe { WaitForSingleObject(self.process.get(), 5000) } != WAIT_TIMEOUT {
            let _ = self.poll_exit();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        self.stop();
    }
}

fn port_available(port: u16) -> Result<u16> {
    let l = TcpListener::bind(("127.0.0.1", port))
        .map_err(|_| anyhow!("Порт {port} занят. Укажите свободный порт в настройках."))?;
    Ok(l.local_addr()?.port())
}

fn hex_secret(bytes: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

struct Control {
    secret: Zeroizing<String>,
    probe_token: Zeroizing<String>,
    health: u16,
    api: u16,
    port: u16,
    agent: ureq::Agent,
}

const API_TIMEOUT: D = D::from_millis(2000);

fn local_api(connect_timeout: D) -> ureq::Agent {
    // В ureq 2.12 у connect свой таймаут, имеющий приоритет над общим.
    ureq::AgentBuilder::new()
        .timeout_connect(connect_timeout)
        .timeout(API_TIMEOUT)
        .try_proxy_from_env(false)
        .redirects(0)
        .build()
}

impl Control {
    fn new(port: u16) -> Result<Self> {
        let mut secret_bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *secret_bytes)
            .ok()
            .context("Сбой генератора случайных чисел.")?;
        let mut probe_bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *probe_bytes)
            .ok()
            .context("Сбой генератора случайных чисел.")?;
        let secret = hex_secret(&*secret_bytes);
        let probe_token = hex_secret(&*probe_bytes);
        let port = port_available(port)?;
        let mut api = port_available(0)?;
        while api == port {
            api = port_available(0)?;
        }
        let mut health = port_available(0)?;
        while health == port || health == api {
            health = port_available(0)?;
        }
        Ok(Self {
            secret,
            probe_token,
            health,
            api,
            port,
            agent: local_api(API_TIMEOUT),
        })
    }
    fn after_preflight(self, probe: &mut Process) -> Result<Self> {
        probe.stop();
        // HTTP-пул проверки может содержать открытый PUT к уже остановленному
        // процессу. Новому ядру нужны собственные сокеты и одноразовые пароли.
        Self::new(self.port)
    }

    fn ready(&self) -> bool {
        self.ready_with(&self.agent)
    }

    fn ready_with(&self, agent: &ureq::Agent) -> bool {
        let response = agent
            .get(&format!("http://127.0.0.1:{}/version", self.api))
            .set("Authorization", &format!("Bearer {}", self.secret.as_str()))
            .call();
        let Ok(response) = response else { return false };
        serde_json::from_reader::<_, Value>(response.into_reader().take(4096)).is_ok_and(|v| {
            v["version"]
                .as_str()
                .is_some_and(|s| s.starts_with("sing-box "))
        })
    }
    #[allow(clippy::too_many_arguments)]
    fn start(
        &self,
        path: &Path,
        plan: &Plan,
        settings: &Settings,
        tun: bool,
        run_check: bool,
        initial: usize,
        probe_only: bool,
        cancel: &AtomicBool,
    ) -> Result<Process> {
        ensure!(!cancel.load(Ordering::Acquire), "Запуск отменён.");
        let mut cfg = self.config(plan, settings, tun, initial);
        if probe_only {
            // Проверку не должен нагружать трафик PAC/Telegram с обычного порта.
            // Оставляем только защищённый одноразовым паролем вход проверки.
            restrict_to_health(&mut cfg)?;
        }
        if run_check {
            let mut check = Process::spawn(path, "check", &cfg)?;
            let deadline = Instant::now() + D::from_secs(8);
            while check.running() {
                ensure!(!cancel.load(Ordering::Acquire), "Проверка отменена.");
                ensure!(
                    Instant::now() < deadline,
                    "Ядро не завершило проверку за 8 секунд."
                );
                thread::sleep(D::from_millis(25));
            }
            if !check.wait()? {
                let detail = check.take_stderr();
                if detail.is_empty() {
                    bail!("Ядро отклонило конфигурацию. Проверьте параметры ключа и протокол.");
                }
                bail!("Ядро отклонило конфигурацию: {detail}");
            }
        }
        ensure!(!cancel.load(Ordering::Acquire), "Запуск отменён.");
        let mut p = Process::spawn(path, "run", &cfg)?;
        let deadline = Instant::now() + D::from_secs(10);
        // Если порт ещё не слушает, Windows может ждать отказа дольше,
        // чем запускается ядро. Короткий connect только при старте.
        let startup = local_api(D::from_millis(35));
        loop {
            if cancel.load(Ordering::Acquire) {
                bail!("Запуск отменён.");
            }
            if !p.running() {
                let detail = p.take_stderr();
                let base = if tun {
                    "Не удалось поднять TUN. Проверьте права администратора и другие VPN."
                } else {
                    "Ядро остановилось при запуске. Проверьте настройки сервера и порт."
                };
                if detail.is_empty() {
                    bail!("{base}");
                }
                bail!("{base}\n{detail}");
            }
            if self.ready_with(&startup) {
                return Ok(p);
            }
            ensure!(Instant::now() < deadline, "Ядро не ответило за 10 секунд.");
            thread::sleep(D::from_millis(45));
        }
    }
}

fn restrict_to_health(cfg: &mut Value) -> Result<()> {
    let inbounds = cfg["inbounds"]
        .as_array_mut()
        .context("Нет входа проверки.")?;
    inbounds.retain(|i| i["tag"] == "health");
    ensure!(
        inbounds.len() == 1
            && inbounds[0]["listen"] == "127.0.0.1"
            && inbounds[0]["users"]
                .as_array()
                .is_some_and(|u| !u.is_empty()),
        "Недоступен защищённый вход проверки."
    );
    Ok(())
}

struct PendingProbe {
    recv: Receiver<(bool, u64)>,
    started: Instant,
    timeout: D,
}

impl PendingProbe {
    fn start(proxy_url: &str, address: &str, timeout: D) -> Self {
        let url = address.to_owned();
        let proxy_url = Zeroizing::new(proxy_url.to_owned());
        let (send, recv) = mpsc::channel();
        let started = Instant::now();
        thread::spawn(move || {
            let start = Instant::now();
            let ok = ureq::Proxy::new(&proxy_url).ok().is_some_and(|proxy| {
                let agent = ureq::AgentBuilder::new()
                    .proxy(proxy)
                    .https_only(true)
                    .timeout_connect(API_TIMEOUT)
                    .timeout(timeout)
                    .redirects(0)
                    .build();
                agent
                    .get(&url)
                    .set("User-Agent", "Mozilla/5.0")
                    .call()
                    .is_ok_and(|r| (200..300).contains(&r.status()))
            });
            let _ = send.send((ok, start.elapsed().as_millis() as u64));
        });
        Self {
            recv,
            started,
            timeout,
        }
    }

    fn wait(&self, cancel: &AtomicBool) -> Result<u64> {
        let deadline = self.started + self.timeout + D::from_millis(250);
        while !cancel.load(Ordering::Acquire) && Instant::now() < deadline {
            let timeout =
                D::from_millis(80).min(deadline.saturating_duration_since(Instant::now()));
            match self.recv.recv_timeout(timeout) {
                Ok((true, n)) => return Ok(n),
                Ok((false, _)) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
        bail!("Через сервер не прошёл запрос HTTPS. Проверьте ключ, доступность сервера и адрес проверки.")
    }
}

#[cfg(test)]
fn probe(proxy_url: &str, address: &str, cancel: &AtomicBool, timeout: D) -> Result<u64> {
    PendingProbe::start(proxy_url, address, timeout).wait(cancel)
}

#[derive(Debug)]
pub enum Event {
    Stage(&'static str),
    Verified(u64),
    Latency(u64),
    AppProxy(Option<Zeroizing<String>>),
    Online {
        ms: u64,
        reserve: bool,
        retry: Option<&'static str>,
    },
    Traffic(u64, u64, [u64; 2]),
    Rtt(Option<u32>),
    Notice(String),
    Alert(String),
    Locked(String),
    End(Option<String>),
}

pub struct Worker {
    pub recv: Receiver<Event>,
    cancel: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}
impl Worker {
    pub fn spawn(
        profile: Profile,
        reserve: Option<Profile>,
        settings: Settings,
        test: bool,
    ) -> Self {
        let (send, recv) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        let join = thread::spawn(move || {
            let mut lock = None;
            let result = run(profile, reserve, settings, test, &send, &flag, &mut lock);
            // Если WFP уже включён, ошибка первого подключения без сети столь
            // же важна, как потеря связи. Явная отмена всегда снимает защиту.
            if !flag.load(Ordering::Acquire) {
                if let (Some(guard), Err(error)) = (&mut lock, &result) {
                    let _ = send.send(Event::AppProxy(None));
                    let mut message = error.to_string();
                    if let Err(lock_err) = guard.lock_down() {
                        message =
                            format!("{message}\nНе удалось снять разрешения ядра: {lock_err}");
                    }
                    let _ = send.send(Event::Locked(message));
                    while !flag.load(Ordering::Acquire) {
                        thread::sleep(D::from_millis(100));
                    }
                }
            }
            drop(lock);
            let _ = send.send(Event::AppProxy(None));
            let error = result
                .err()
                .map(|e| e.to_string())
                .filter(|e| !flag.load(Ordering::Acquire) || e.contains("прокси Windows"));
            let _ = send.send(Event::End(error));
        });
        Self {
            recv,
            cancel,
            join: Some(join),
        }
    }
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Release);
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stop();
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

// None означает штатное завершение, Some — время до остановки ядра.
// Ограничение относится к серии сбоев, а не ко всему времени работы ПК.
fn with_recovery(
    enabled: bool,
    mut session: impl FnMut() -> Result<Option<D>>,
    mut pause: impl FnMut(D) -> bool,
) -> Result<()> {
    let mut attempts = 0;
    loop {
        let reason = match session() {
            Ok(None) => return Ok(()),
            Ok(Some(uptime)) => {
                if uptime >= D::from_secs(300) {
                    attempts = 0;
                }
                anyhow!("Ядро неожиданно остановилось. Подключитесь снова.")
            }
            // Ошибка первого подключения сразу возвращается владельцу.
            // После аварии кратковременный отказ при запуске не отменяет
            // оставшиеся попытки восстановления.
            Err(error) if attempts == 0 => return Err(error),
            Err(error) => error,
        };
        if !enabled || attempts >= 3 {
            return Err(reason);
        }
        attempts += 1;
        if !pause(retry_delay(attempts)) {
            return Ok(());
        }
    }
}

fn wait_unless_cancelled(delay: D, cancel: &AtomicBool) -> bool {
    let deadline = Instant::now() + delay;
    while !cancel.load(Ordering::Acquire) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        thread::sleep(D::from_millis(100).min(left));
    }
    false
}

// При входе Windows физическая сеть нередко появляется позже приложения.
// Повторяем только HTTPS на уже проверенном локальном ядре. Ошибки
// конфигурации, занятый порт и остановка процесса не попадают в этот цикл.
fn choose_at_start(
    retry: bool,
    mut choose: impl FnMut() -> Result<(usize, u64)>,
    mut pause: impl FnMut(D, bool) -> bool,
) -> Result<(usize, u64)> {
    let mut attempt = 0;
    loop {
        match choose() {
            Err(error) if retry => {
                let delay = RETRY_BACKOFF
                    .get(attempt)
                    .copied()
                    .unwrap_or(D::from_secs(30));
                if !pause(delay, attempt == 0) {
                    return Err(error);
                }
                attempt = attempt.saturating_add(1);
            }
            result => return result,
        }
    }
}

fn flush_dns_cache() -> bool {
    use windows_sys::Win32::{
        Foundation::FreeLibrary,
        System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
    };
    // У некоторых версий Windows нет публичной декларации функции в SDK.
    // Загружаем только системную DLL и сохраняем работу клиента без экспорта.
    unsafe {
        let module = LoadLibraryExW(
            windows_sys::w!("dnsapi.dll"),
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            return false;
        }
        let ok =
            GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()).is_some_and(|proc| {
                let flush: unsafe extern "system" fn() -> i32 = std::mem::transmute(proc);
                flush() != 0
            });
        FreeLibrary(module);
        ok
    }
}

fn run(
    profile: Profile,
    reserve: Option<Profile>,
    settings: Settings,
    test: bool,
    tx: &Sender<Event>,
    cancel: &AtomicBool,
    guard: &mut Option<lock::NetworkLock>,
) -> Result<()> {
    settings.validate()?;
    let e = Endpoint::parse(&profile.key)?;
    e.check_security(settings.strict)?;
    if !test {
        for warn in e.dpi_warnings() {
            let _ = tx.send(Event::Notice(format!("Рекомендация защиты: {warn}")));
        }
    }
    let backup = reserve
        .filter(|p| !test && p.key != profile.key && settings.reserve == Some(p.identity()))
        .map(|p| Endpoint::parse(&p.key))
        .transpose()?;
    if let Some(b) = &backup {
        b.check_security(true)?;
    }
    let plan = Plan::new(&e, backup.as_ref(), &settings);
    let online = |control: &Control, index: usize, ms| {
        let link = &plan.0[index];
        let _ = tx.send(Event::AppProxy(Some(Zeroizing::new(format!(
            "http://app:{}@127.0.0.1:{}",
            control.probe_token.as_str(),
            control.health
        )))));
        let _ = tx.send(Event::Online {
            ms,
            reserve: link.reserve,
            retry: link.retry,
        });
    };
    let stage = |s| {
        let _ = tx.send(Event::Stage(s));
    };
    let stopped = || cancel.load(Ordering::Acquire);
    let tun = !test && settings.mode == Mode::Tun;
    if tun {
        ensure!(
            unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0,
            "Для TUN нужны права администратора."
        );
    }
    if stopped() {
        return Ok(());
    }
    stage("Проверка ядра…");
    // Держим FILE_SHARE_READ дескриптор открытым на протяжении всех попыток session и NetworkLock.
    let verified = verify()?;
    if stopped() {
        return Ok(());
    }
    if tun && settings.network_lock {
        *guard = Some(lock::NetworkLock::install_pre_tun(&verified)?);
        stage("Фильтр включён (до TUN)…");
    }
    let mut checked_once = false;
    let mut established = false;
    // Системный прокси сохраняется между попытками. Прежние настройки
    // Windows возвращаем один раз при окончательном выходе из сеанса.
    let mut proxy = None;
    let session = || -> Result<Option<D>> {
        if stopped() {
            return Ok(None);
        }
        if let Some(g) = guard.as_mut() {
            // Прежний интерфейс может получить тот же LUID при восстановлении.
            g.detach_tun()?;
        }
        stage("Проверка сервера…");
        let mut control = Control::new(if test { 0 } else { settings.port })?;
        let mut proc = control.start(
            &verified.path,
            &plan,
            &settings,
            false,
            !checked_once,
            0,
            test || tun,
            cancel,
        )?;
        checked_once = true;
        let (mut current, mut delay) = choose_at_start(
            !established && settings.auto && settings.retry && guard.is_some(),
            || control.choose(&plan, &settings.probe, 0, false, cancel),
            |delay, first| {
                if stopped() || !proc.running() {
                    return false;
                }
                if first {
                    stage("Ожидание сети…");
                    let _ = tx.send(Event::Notice(
                        "Сервер пока не отвечает. Сеть закрыта до подключения. Чтобы снять защиту, нажмите «Отключить».".into()
                    ));
                }
                wait_unless_cancelled(delay, cancel) && proc.running()
            },
        )?;
        if stopped() {
            return Ok(None);
        }
        if test {
            let _ = tx.send(Event::Verified(delay));
            return Ok(None);
        }
        if tun {
            control = control.after_preflight(&mut proc)?;
            stage("Запуск TUN…");
            // Повторный sing-box check при запуске TUN пропускаем: ядро само
            // проверит конфиг при старте и вернёт очищенный stderr при ошибке.
            proc = control.start(
                &verified.path,
                &plan,
                &settings,
                true,
                false,
                current,
                false,
                cancel,
            )?;
            if stopped() {
                return Ok(None);
            }
            // Сначала синхронизируем оба селектора и проверяем фактически
            // запущенное ядро. При отказе сервисов TUN остаётся закрытым.
            control.select_link(&plan, current, None)?;
            if plan.separate_dns(&settings) {
                control.set_dns_path(None)?;
            }
            (current, delay) = control.choose(&plan, &settings.probe, current, false, cancel)?;
            if stopped() {
                return Ok(None);
            }
            if !flush_dns_cache() {
                let _ = tx.send(Event::Notice(
                    "Windows не очистила кэш DNS. Приложения могут временно использовать прежние адреса.".into()
                ));
            }
            if stopped() {
                return Ok(None);
            }
            if let Some(g) = guard.as_mut() {
                g.attach_tun("VIP-VPN")?;
                stage("Фильтр включён");
            }
        } else if settings.mode == Mode::System && proxy.is_none() {
            stage("Настройка прокси…");
            proxy = Some(SystemProxy::start(control.port)?);
        }
        if !stopped() {
            online(&control, current, delay);
            established = true;
        }
        let started = Instant::now();
        let mut monitor = health::Monitor::new(&control, &plan, &settings, tun, tx, cancel);
        monitor.dns(current);
        thread::scope(|scope| {
            let (done, stop) = mpsc::channel();
            let ctl = &control;
            let meter = thread::Builder::new()
                .name("vip-traffic".into())
                .spawn_scoped(scope, move || ctl.watch_traffic(tx, stop));
            let mut next_rtt = Instant::now();
            while !stopped() && proc.running() {
                if Instant::now() >= next_rtt {
                    let endpoint = if plan.0[current].reserve {
                        backup.as_ref()
                    } else {
                        Some(&e)
                    };
                    let rtt = endpoint.and_then(|e| rtt::tcp_rtt(proc.id(), e));
                    let _ = tx.send(Event::Rtt(rtt));
                    next_rtt = Instant::now() + D::from_secs(8);
                }
                if let Some((index, ms)) = monitor.poll(current) {
                    current = index;
                    next_rtt = Instant::now();
                    online(&control, current, ms);
                    monitor.dns(current);
                }
                if monitor.unresponsive() {
                    break;
                }
                thread::sleep(D::from_millis(100));
            }
            drop(done);
            proc.stop();
            // Сбой необязательного счётчика не останавливает VPN. Перед
            // повторным запуском прежний поток уже не шлёт события в окно.
            if let Ok(worker) = meter {
                let _ = worker.join();
            }
        });
        Ok((!stopped()).then(|| started.elapsed()))
    };
    let result = with_recovery(settings.retry, session, |delay| {
        let _ = tx.send(Event::AppProxy(None));
        stage("Переподключение…");
        wait_unless_cancelled(delay, cancel)
    });
    if let Some(mut guard) = proxy {
        guard
            .stop()
            .context("Не удалось восстановить прокси Windows. Перезапустите клиент.")?;
    }
    result
}
