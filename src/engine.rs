use crate::{
    profile::{Endpoint, Profile},
    proxy::SystemProxy,
    store::{Mode, Settings},
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::TcpListener,
    os::windows::{io::AsRawHandle, process::CommandExt},
    path::PathBuf,
    process::{Child, Command, Stdio},
    ptr::null,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc,
    },
    thread,
    time::{Duration as D, Instant},
};
mod health;
mod lock;
mod plan;
use plan::Plan;
#[cfg(test)]
mod tests;
#[cfg(not(test))]
use windows_sys::Win32::System::Console::*;
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    System::{
        JobObjects::*,
        Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW},
    },
};
use zeroize::Zeroizing;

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
fn valid_core(path: &std::path::Path) -> Result<bool> {
    let mut file = std::fs::File::open(path)?;
    let mut hash = Sha256::new();
    std::io::copy(&mut file, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()) == HASH)
}

#[cfg(feature = "standalone")]
fn unpack_core(directory: &std::path::Path) -> Result<PathBuf> {
    use flate2::read::DeflateDecoder;
    use std::fs::{self, File};
    const PACKED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sing-box.deflate"));
    let dest = directory.join("sing-box.exe");
    if dest.is_file() && valid_core(&dest)? {
        return Ok(dest);
    }
    fs::create_dir_all(directory)?;
    let id = getrandom::u64().map_err(|_| anyhow!("Не удалось создать временное имя ядра."))?;
    let tmp = directory.join(format!(".core-{id:016x}.tmp"));
    let mut out = File::create_new(&tmp)?;
    // Временный файл находится в той же папке. Незавершённая распаковка
    // не заменит рабочую версию, проверка выполняется до переименования.
    let write =
        std::io::copy(&mut DeflateDecoder::new(PACKED), &mut out).and_then(|_| out.sync_all());
    drop(out);
    let install = (|| -> Result<()> {
        write?;
        ensure!(valid_core(&tmp)?, "Встроенное ядро повреждено.");
        fs::rename(&tmp, &dest)?;
        Ok(())
    })();
    if install.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    install?;
    Ok(dest)
}

#[cfg(all(feature = "standalone", not(test)))]
fn verify() -> Result<PathBuf> {
    let dir = crate::store::app_dir()?.join("core").join(&HASH[..16]);
    unpack_core(&dir).context("Не удалось подготовить встроенное ядро sing-box.")
}

#[cfg(any(not(feature = "standalone"), test))]
fn verify() -> Result<PathBuf> {
    let path = core_path()?;
    ensure!(
        valid_core(&path)?,
        "Контрольная сумма sing-box не совпала. Восстановите клиент."
    );
    Ok(path)
}

struct Job(HANDLE);
impl Job {
    fn new() -> Result<Self> {
        unsafe {
            let job = Self(CreateJobObjectW(null(), null()));
            ensure!(!job.0.is_null(), "Не удалось создать группу процессов.");
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            ensure!(
                SetInformationJobObject(
                    job.0,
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
impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                CloseHandle(self.0);
            }
        }
    }
}

struct Process {
    child: Child,
    _job: Job,
}
impl Process {
    fn spawn(exe: &std::path::Path, action: &str, config: &Value) -> Result<Self> {
        let job = Job::new()?;
        let mut child = Command::new(exe)
            .args([action, "-c", "stdin"])
            .current_dir(exe.parent().unwrap())
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .stdout(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
            .spawn()
            .context("Не удалось запустить sing-box.")?;
        if unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle()) } == 0 {
            let _ = child.kill();
            let _ = child.wait();
            bail!("Windows не разрешила контролировать процесс sing-box.");
        }
        let mut p = Self { child, _job: job };
        let raw = Zeroizing::new(serde_json::to_vec(config)?);
        p.child
            .stdin
            .take()
            .context("Нет входного канала.")?
            .write_all(&raw)?;
        Ok(p)
    }
    fn running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
    fn stop(&mut self) {
        if !self.running() {
            return;
        }
        #[cfg(not(test))]
        unsafe {
            // Отдельная консоль и отдельная группа принадлежат только этому дочернему процессу.
            if AttachConsole(self.child.id()) != 0 {
                GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, self.child.id());
                FreeConsole();
                for _ in 0..25 {
                    if !self.running() {
                        return;
                    }
                    thread::sleep(D::from_millis(32));
                }
            }
        }
        if self.running() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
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

struct Control {
    secret: String,
    probe_token: String,
    health: u16,
    api: u16,
    port: u16,
    agent: ureq::Agent,
}
impl Control {
    fn new(port: u16) -> Result<Self> {
        let mut random = [0u8; 32];
        getrandom::fill(&mut random)
            .ok()
            .context("Сбой генератора случайных чисел.")?;
        let secret = random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let port = port_available(port)?;
        let mut api = port_available(0)?;
        while api == port {
            api = port_available(0)?;
        }
        let mut health = port_available(0)?;
        while health == port || health == api {
            health = port_available(0)?;
        }
        let probe_token = format!("{:x}", Sha256::digest(random));
        let agent = ureq::AgentBuilder::new()
            .timeout(D::from_millis(800))
            .redirects(0)
            .build();
        Ok(Self {
            secret,
            probe_token,
            health,
            api,
            port,
            agent,
        })
    }
    fn stats(&self) -> Option<(u64, u64)> {
        let r = self
            .agent
            .get(&format!("http://127.0.0.1:{}/connections", self.api))
            .set("Authorization", &format!("Bearer {}", self.secret))
            .call()
            .ok()?;
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Totals {
            download_total: u64,
            upload_total: u64,
        }
        let reader = std::io::BufReader::new(r.into_reader().take(8 * 1024 * 1024));
        let v: Totals = serde_json::from_reader(reader).ok()?;
        Some((v.download_total, v.upload_total))
    }
    fn start(
        &self,
        path: &std::path::Path,
        plan: &Plan,
        settings: &Settings,
        tun: bool,
        cancel: &AtomicBool,
    ) -> Result<Process> {
        let cfg = self.config(plan, settings, tun);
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
        ensure!(
            check.child.wait()?.success(),
            "Ядро отклонило конфигурацию. Проверьте параметры ключа и протокол."
        );
        ensure!(!cancel.load(Ordering::Acquire), "Проверка отменена.");
        let mut p = Process::spawn(path, "run", &cfg)?;
        let deadline = Instant::now() + D::from_secs(10);
        loop {
            if cancel.load(Ordering::Acquire) {
                bail!("Запуск отменён.");
            }
            ensure!(
                p.running(),
                "{}",
                if tun {
                    "Не удалось поднять TUN. Проверьте права администратора и другие VPN."
                } else {
                    "Ядро остановилось при запуске. Проверьте настройки сервера и порт."
                }
            );
            if self.stats().is_some() {
                return Ok(p);
            }
            ensure!(Instant::now() < deadline, "Ядро не ответило за 10 секунд.");
            thread::sleep(D::from_millis(45));
        }
    }
}

fn probe(proxy_url: &str, address: &str, cancel: &AtomicBool, timeout: D) -> Result<u64> {
    let url = address.to_owned();
    let proxy_url = proxy_url.to_owned();
    let (send, recv) = mpsc::channel();
    thread::spawn(move || {
        let start = Instant::now();
        let ok = ureq::Proxy::new(&proxy_url).ok().is_some_and(|proxy| {
            let agent = ureq::AgentBuilder::new()
                .proxy(proxy)
                .timeout(timeout)
                .redirects(0)
                .build();
            agent
                .get(&url)
                .call()
                .is_ok_and(|r| (200..300).contains(&r.status()))
        });
        let _ = send.send((ok, start.elapsed().as_millis() as u64));
    });
    let deadline = Instant::now() + timeout + D::from_millis(250);
    while !cancel.load(Ordering::Acquire) && Instant::now() < deadline {
        match recv.recv_timeout(D::from_millis(80)) {
            Ok((true, n)) => return Ok(n),
            Ok((false, _)) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
    }
    bail!("Через сервер не прошёл запрос HTTPS. Проверьте ключ, доступность сервера и адрес проверки.")
}

#[derive(Debug)]
pub enum Event {
    Stage(&'static str),
    Verified(u64),
    Latency(u64),
    Online {
        ms: u64,
        reserve: bool,
        retry: Option<&'static str>,
    },
    Traffic(u64, u64),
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
            if let (Some(_), Err(error)) = (&lock, &result) {
                let _ = send.send(Event::Locked(error.to_string()));
                while !flag.load(Ordering::Acquire) {
                    thread::sleep(D::from_millis(100));
                }
            }
            drop(lock);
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
    let backup = reserve
        .filter(|p| !test && p.key != profile.key && settings.reserve == Some(p.identity()))
        .map(|p| Endpoint::parse(&p.key))
        .transpose()?;
    if let Some(b) = &backup {
        b.check_security(true)?;
    }
    let plan = Plan::new(&e, backup.as_ref(), &settings);
    let online = |index: usize, ms| {
        let link = &plan.0[index];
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
    stage("Проверка ядра…");
    let path = verify()?;
    let tun = !test && settings.mode == Mode::Tun;
    if tun {
        ensure!(
            unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } != 0,
            "Для TUN нужны права администратора."
        );
    }
    let mut attempts = 0;
    loop {
        if stopped() {
            return Ok(());
        }
        stage("Проверка сервера…");
        let control = Control::new(if test { 0 } else { settings.port })?;
        let mut proc = control.start(&path, &plan, &settings, false, cancel)?;
        let (mut current, mut delay) = control.choose(&plan, &settings.probe, 0, false, cancel)?;
        if stopped() {
            return Ok(());
        }
        if test {
            let _ = tx.send(Event::Verified(delay));
            return Ok(());
        }
        let mut proxy = None;
        if tun {
            proc.stop();
            stage("Запуск TUN…");
            proc = control.start(&path, &plan, &settings, true, cancel)?;
            if settings.network_lock {
                // Сначала установить новый фильтр, затем снять прежний.
                *guard = Some(lock::NetworkLock::install(&path)?);
                stage("Фильтр включён");
            }
            (current, delay) = control.choose(&plan, &settings.probe, current, false, cancel)?;
        } else if settings.mode == Mode::System {
            stage("Настройка прокси…");
            proxy = Some(SystemProxy::start(control.port)?);
        }
        if !stopped() {
            online(current, delay);
        }
        let mut monitor = health::Monitor::new(&control, &plan, &settings, tun, tx, cancel);
        monitor.dns(current);
        let mut next = Instant::now();
        let mut api_failures = 0;
        while !stopped() && proc.running() {
            if Instant::now() >= next {
                if let Some((down, up)) = control.stats() {
                    let _ = tx.send(Event::Traffic(down, up));
                    api_failures = 0;
                } else {
                    api_failures += 1;
                    if api_failures >= 5 {
                        break;
                    }
                }
                next = Instant::now() + D::from_secs(1);
            }
            if let Some((index, ms)) = monitor.poll(current) {
                current = index;
                online(current, ms);
                monitor.dns(current);
            }
            thread::sleep(D::from_millis(100));
        }
        if let Some(mut guard) = proxy {
            guard
                .stop()
                .context("Не удалось восстановить прокси Windows. Перезапустите клиент.")?;
        }
        proc.stop();
        if stopped() {
            return Ok(());
        }
        attempts += 1;
        ensure!(
            settings.retry && attempts <= 3,
            "Ядро неожиданно остановилось. Подключитесь снова."
        );
        stage("Переподключение…");
        for _ in 0..20 {
            if stopped() {
                return Ok(());
            }
            thread::sleep(D::from_millis(100));
        }
    }
}
