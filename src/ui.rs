#![allow(clippy::too_many_arguments)]
use crate::{
    art,
    engine::{Event, Worker},
    profile::{Endpoint, Form, Profile, TYPES},
    store::{self, Mode, Settings, State},
};
use anyhow::{anyhow, ensure, Context, Result};
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, OnceLock,
    },
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    System::{
        LibraryLoader::GetModuleHandleW,
        SystemInformation::GetLocalTime,
        Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject},
    },
    UI::{
        Controls::{self, Dialogs::*},
        HiDpi::*,
        Input::KeyboardAndMouse::*,
        Shell::*,
        WindowsAndMessaging::*,
    },
};
use zeroize::Zeroizing;
mod draw;
use draw::*;
mod actions;
mod dialog;
mod forum;
mod layout;
mod routes;
mod settings;
mod views;

pub const TITLE: &str = "VIP VPN by mistmanager";
const CLASS: &str = "MistManager.VipVPN.1";
const DIALOG_CLASS: &str = "MistManager.VipVPN.Dialog";
fn instance_suffix() -> String {
    match std::env::var("VIP_VPN_INSTANCE_SUFFIX") {
        Ok(s)
            if !s.is_empty()
                && s.len() <= 24
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
        {
            format!(".{s}")
        }
        _ => String::new(),
    }
}
fn mutex_name() -> String {
    format!("Local\\Mistmanager.VIP.VPN.v1{}", instance_suffix())
}
fn window_class() -> String {
    format!("{CLASS}{}", instance_suffix())
}
pub(super) fn dialog_class() -> String {
    format!("{DIALOG_CLASS}{}", instance_suffix())
}
pub(super) fn no_auto_update() -> bool {
    std::env::var("VIP_VPN_NO_AUTO_UPDATE").is_ok_and(|v| v == "1")
}
fn taskbar_created_msg() -> u32 {
    static MSG: OnceLock<u32> = OnceLock::new();
    *MSG.get_or_init(|| unsafe { RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()) })
}
type PathCallback = Box<dyn FnOnce(&mut App, PathBuf)>;
type AnswerCallback = Box<dyn FnOnce(&mut App, bool)>;
enum Modal {
    Message {
        hwnd: HWND,
        text: String,
        flags: u32,
    },
    Prompt {
        hwnd: HWND,
        text: String,
        on_answer: AnswerCallback,
    },
    File {
        owner: HWND,
        exe: bool,
        on_pick: PathCallback,
    },
    Save {
        owner: HWND,
        on_save: PathCallback,
    },
    TrayMenu {
        hwnd: HWND,
        busy: bool,
    },
}
const W: i32 = 222;
const H: i32 = 531;
const PANEL: i32 = 130;
const PANEL_W: i32 = W - 20;
const BANNER: i32 = 31;
const BANNER_H: i32 = 60;
const TRAY_MSG: u32 = WM_APP + 10;
const START: u32 = WM_APP + 11;
const SHOW: u32 = WM_APP + 12;
const ACTION: u32 = WM_APP + 13;
const ABOUT: usize = 101;
const IMPORT: usize = 102;
const MANUAL: usize = 103;
const PICK: usize = 104;
const SUBSCRIBE: usize = 105;
const TRAY: usize = 106;
const MINIMIZE: usize = 107;
const EXIT: usize = 108;
const DIALOG_CLOSE: usize = 109;
const LOG: usize = 111;
const PREFS: usize = 112;
const LIST: usize = 120;
const ADD: usize = 121;
const EDIT: usize = 122;
const DELETE: usize = 123;
const TUN: usize = 130;
const SYSTEM: usize = 131;
const LOCAL: usize = 132;
const CONNECT: usize = 133;
const TEST: usize = 134;
const COPY: usize = 135;
const CLEAR: usize = 136;
const APPLY: usize = 137;
const DEFAULTS: usize = 138;
const OK: usize = 140;
const CANCEL: usize = 141;
const PASTE: usize = 142;
const REVEAL: usize = 143;
const BROWSE: usize = 144;
const NAME: usize = 150;
const RAW: usize = 151;
const PROTOCOL: usize = 152;
const HOST: usize = 153;
const PORT: usize = 154;
const USER: usize = 155;
const PASS: usize = 156;
const SNI: usize = 157;
const SEC: usize = 158;
const PBK: usize = 159;
const SID: usize = 160;
const FLOW: usize = 161;
const TRANSPORT: usize = 162;
const PATH: usize = 163;
const HEADER: usize = 164;
const MTU: usize = 170;
const DNS: usize = 171;
const URL: usize = 172;
const RETRY: usize = 173;
const HIDE: usize = 174;
const AUTO: usize = 175;
const HISTORY: usize = 176;
const GO_BACK: usize = 177;
const ROUTES: usize = 180;
const STRICT: usize = 181;
const SECURE_DNS: usize = 182;
const TLS_RETRY: usize = 183;
const NETWORK_LOCK: usize = 184;
const RESERVE: usize = 185;
const ROUTE_DEFAULT: usize = 186;
const RULE_INPUT: usize = 187;
const RULE_EXE: usize = 188;
const RULE_PROCESS: usize = 189;
const RULE_VPN: usize = 190;
const RULE_DIRECT: usize = 191;
const RULE_SEARCH: usize = 192;
const RULE_LIST: usize = 193;
const RULE_SWITCH: usize = 194;
const RULE_DELETE: usize = 195;
const RULE_CLEAR: usize = 196;
const UPDATE: usize = 197;
const EXPORT_CFG: usize = 198;
const BLOCK_QUIC: usize = 199;
static DPI: OnceLock<i32> = OnceLock::new();
fn px(n: i32) -> i32 {
    (n * DPI.get().copied().unwrap_or(96) + 48) / 96
}
fn units(n: i32) -> i32 {
    let d = DPI.get().copied().unwrap_or(96);
    (n * 96 + d / 2) / d
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn message(hwnd: HWND, msg: &str, flags: u32) -> i32 {
    unsafe { MessageBoxW(hwnd, wide(msg).as_ptr(), wide(TITLE).as_ptr(), flags) }
}
fn icon() -> HICON {
    unsafe { LoadIconW(GetModuleHandleW(null()), 1usize as _) }
}
fn clock() -> String {
    unsafe {
        let mut t = SYSTEMTIME::default();
        GetLocalTime(&mut t);
        format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond)
    }
}
fn admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}
fn format_bytes(n: u64) -> String {
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < 4 {
        v /= 1024.0;
        i += 1;
    }
    let unit = ["Б", "КБ", "МБ", "ГБ", "ТБ"][i];
    if i == 0 {
        format!("{n} {unit}")
    } else {
        format!("{v:.1} {unit}")
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Page {
    Home,
    Log,
    Settings,
    Routes,
    Key,
    Edit,
    Manual,
    Subscription,
    About,
    Update,
}
#[derive(Copy, Clone, PartialEq)]
enum Kind {
    Toolbar,
    Button,
    Default,
    Caption,
}
struct Button {
    label: String,
    icon: &'static str,
    kind: Kind,
}
#[derive(Default)]
struct Traffic {
    start: Option<Instant>,
    last: Option<Instant>,
    totals: [u64; 2],
    sample: [Vec<u64>; 2],
}
impl Traffic {
    fn update(&mut self, down: u64, up: u64) {
        let now = Instant::now();
        for (i, total) in [down, up].into_iter().enumerate() {
            let speed = self.last.map_or(0, |t| {
                ((total.saturating_sub(self.totals[i]) as f64)
                    / now.duration_since(t).as_secs_f64().max(0.1)) as u64
            });
            self.totals[i] = total;
            let v = &mut self.sample[i];
            if v.len() >= 61 {
                v.remove(0);
            }
            v.push(speed);
        }
        self.last = Some(now);
    }
    fn elapsed(&self) -> String {
        let n = self.start.map_or(0, |t| t.elapsed().as_secs());
        format!("{:02}:{:02}:{:02}", n / 3600, (n / 60) % 60, n % 60)
    }
}
struct ProgressTracker {
    samples: VecDeque<(Instant, u64)>,
    downloaded: u64,
    total: u64,
    speed_bps: f64,
}
impl ProgressTracker {
    fn new(total: u64) -> Self {
        Self {
            samples: VecDeque::new(),
            downloaded: 0,
            total,
            speed_bps: 0.0,
        }
    }
    fn update(&mut self, now: Instant, downloaded: u64, total: u64) {
        self.downloaded = downloaded;
        self.total = total;
        if downloaded == 0 {
            self.samples.clear();
            self.speed_bps = 0.0;
            return;
        }
        let should_push = self
            .samples
            .back()
            .is_none_or(|(t, _)| now.duration_since(*t).as_millis() >= 200);
        if should_push {
            self.samples.push_back((now, downloaded));
            while self
                .samples
                .front()
                .is_some_and(|(t, _)| now.duration_since(*t).as_secs_f64() > 3.0)
                && self.samples.len() > 2
            {
                self.samples.pop_front();
            }
            if let (Some(&(t0, b0)), Some(&(t1, b1))) = (self.samples.front(), self.samples.back())
            {
                let dt = t1.duration_since(t0).as_secs_f64();
                if dt >= 0.25 && b1 >= b0 {
                    let instant_bps = (b1 - b0) as f64 / dt;
                    self.speed_bps = if self.speed_bps < 1.0 {
                        instant_bps
                    } else {
                        self.speed_bps * 0.7 + instant_bps * 0.3
                    };
                }
            }
        }
    }
}
fn update_percent(downloaded: u64, total: u64) -> u32 {
    if total == 0 {
        return 0;
    }
    ((downloaded.min(total) as u128 * 100) / total as u128) as u32
}
fn format_eta(remaining: u64, speed_bps: f64) -> String {
    if speed_bps < 1.0 {
        return "Вычисление…".to_owned();
    }
    let secs = (remaining as f64 / speed_bps).ceil() as u64;
    if secs < 60 {
        format!("{secs} сек")
    } else if secs < 3600 {
        format!("{} мин {} сек", secs / 60, secs % 60)
    } else {
        format!("{} ч {} мин", secs / 3600, (secs % 3600) / 60)
    }
}
fn format_transfer(downloaded: u64, total: u64) -> String {
    if total >= 1024 * 1024 {
        format!(
            "{:.2} МБ из {:.2} МБ загружено",
            downloaded as f64 / (1024.0 * 1024.0),
            total as f64 / (1024.0 * 1024.0)
        )
    } else if total > 0 {
        format!(
            "{:.1} КБ из {:.1} КБ загружено",
            downloaded as f64 / 1024.0,
            total as f64 / 1024.0
        )
    } else {
        format!("{} загружено", format_bytes(downloaded))
    }
}
fn format_rate(speed_bps: f64) -> String {
    if speed_bps < 1.0 {
        "—".to_owned()
    } else if speed_bps < 1024.0 {
        format!("{:.0} Б/с", speed_bps)
    } else if speed_bps < 10.0 * 1024.0 * 1024.0 {
        format!("{:.0} КБ/с", speed_bps / 1024.0)
    } else {
        format!("{:.2} МБ/с", speed_bps / (1024.0 * 1024.0))
    }
}

struct UpdateCheck {
    manual: bool,
    proxy: Option<Zeroizing<String>>,
    via_vpn: bool,
    cancelled: Arc<AtomicBool>,
    result: mpsc::Receiver<Result<crate::update::CheckResult>>,
}

struct UpdateDownload {
    version: String,
    defer_install: bool,
    via_vpn: bool,
    control: Arc<crate::update::DownloadControl>,
    tracker: ProgressTracker,
    result: mpsc::Receiver<Result<crate::update::StagedUpdate>>,
}

struct UpdateInstall {
    version: String,
    result: mpsc::Receiver<Result<(), (String, Option<crate::update::StagedUpdate>)>>,
}

struct App {
    static_paint: Surface,
    animation_paint: Surface,
    row_paint: Surface,
    dialog_paint: Option<Surface>,
    last_gif_frames: std::cell::Cell<[usize; 6]>,
    timer_ms: u32,
    protocols: Vec<Option<&'static str>>,
    dirty: std::cell::Cell<bool>,
    forum: forum::Forum,
    hwnd: HWND,
    dialog: HWND,
    previous_focus: HWND,
    tips: HWND,
    tip_text: Vec<Vec<u16>>,
    theme: Theme,
    state: State,
    draft: Option<Settings>,
    editor: routes::Editor,
    page: Page,
    buttons: HashMap<usize, Button>,
    children: Vec<HWND>,
    logs: Vec<String>,
    status: String,
    delays: HashMap<usize, u64>,
    worker: Option<Worker>,
    app_proxy: Option<Zeroizing<String>>,
    testing: bool,
    online: bool,
    active_server: Option<usize>,
    active_direct: bool,
    active_reserve: bool,
    degraded: bool,
    stopping: bool,
    traffic: Traffic,
    hover: usize,
    tray: bool,
    loading: Option<mpsc::Receiver<Result<Vec<Profile>>>>,
    check_after_connect: bool,
    update_check: Option<UpdateCheck>,
    update_dl: Option<UpdateDownload>,
    update_install: Option<UpdateInstall>,
    staged_update: Option<(String, crate::update::StagedUpdate)>,
    pending_update: Option<(crate::update::Release, Option<Zeroizing<String>>)>,
    update_offer: Option<(String, u64)>,
    pending_bundle: Option<PathBuf>,
    modal_open: bool,
    modals: VecDeque<Modal>,
    last_poll: Instant,
    delayed_cleanup: Option<Instant>,
}
thread_local! {static APP:RefCell<Option<App>>=const{RefCell::new(None)};}
impl App {
    fn new(hwnd: HWND, state: State) -> Self {
        Self {
            static_paint: Surface::new(hwnd, W, H),
            animation_paint: Surface::new(hwnd, W, H),
            row_paint: Surface::new(hwnd, PANEL_W, 40),
            dialog_paint: None,
            last_gif_frames: std::cell::Cell::new([usize::MAX; 6]),
            timer_ms: 0,
            protocols: vec![],
            dirty: std::cell::Cell::new(true),
            hwnd,
            dialog: null_mut(),
            previous_focus: null_mut(),
            tips: null_mut(),
            tip_text: vec![],
            state,
            draft: None,
            editor: Default::default(),
            theme: Theme::new(),
            forum: forum::Forum::new(),
            page: Page::Home,
            buttons: HashMap::new(),
            children: vec![],
            logs: vec![],
            status: "Отключено".to_owned(),
            delays: HashMap::new(),
            worker: None,
            app_proxy: None,
            testing: false,
            online: false,
            active_server: None,
            active_direct: false,
            active_reserve: false,
            degraded: false,
            stopping: false,
            traffic: Traffic::default(),
            hover: 0,
            tray: false,
            loading: None,
            check_after_connect: !no_auto_update(),
            update_check: None,
            update_dl: None,
            update_install: None,
            staged_update: None,
            pending_update: None,
            update_offer: None,
            pending_bundle: None,
            modal_open: false,
            modals: VecDeque::new(),
            last_poll: Instant::now(),
            delayed_cleanup: None,
        }
    }
    fn current(&self) -> Option<Endpoint> {
        self.state
            .profiles
            .get(self.active_server.unwrap_or(self.state.selected))
            .and_then(|p| Endpoint::parse(&p.key).ok())
    }
    fn busy(&self) -> bool {
        self.worker.is_some()
    }
    fn burning(&self) -> bool {
        self.online && !self.degraded && !self.stopping
    }
    fn child(&self, id: usize) -> HWND {
        // Все идентификаторы уникальны для пары окон в одном потоке.
        unsafe { GetDlgItem(self.parent_for(id), id as i32) }
    }
    fn send(&self, id: usize, msg: u32, w: usize, l: isize) -> isize {
        unsafe { SendMessageW(self.child(id), msg, w, l) }
    }
    fn value(&self, id: usize) -> String {
        unsafe {
            let win = self.child(id);
            let size = GetWindowTextLengthW(win) + 1;
            let mut buf = vec![0u16; size as usize];
            let n = GetWindowTextW(win, buf.as_mut_ptr(), size);
            String::from_utf16_lossy(&buf[..n as usize])
        }
    }
    fn set(&self, id: usize, text: &str) {
        unsafe {
            SetWindowTextW(self.child(id), wide(text).as_ptr());
        }
    }
    fn checked(&self, id: usize) -> bool {
        self.send(id, BM_GETCHECK, 0, 0) == 1
    }
    fn check(&self, id: usize, state: bool) {
        self.send(id, BM_SETCHECK, state as usize, 0);
    }
    fn index(&self, id: usize) -> usize {
        self.send(id, CB_GETCURSEL, 0, 0).max(0) as usize
    }
    fn enable(&self, id: usize, on: bool) {
        unsafe {
            let h = self.child(id);
            if !h.is_null() {
                EnableWindow(h, on as i32);
            }
        }
    }
    fn focus(&self, id: usize) {
        unsafe {
            let h = self.child(id);
            if !h.is_null() {
                SetFocus(h);
            }
        }
    }
    fn invalidate(&self) {
        self.dirty.set(true);
        self.last_gif_frames.set([usize::MAX; 6]);
        unsafe {
            InvalidateRect(self.hwnd, null(), 0);
            if !self.dialog.is_null() {
                InvalidateRect(self.dialog, null(), 0);
            }
        }
    }
    fn invalidate_dialog(&self) {
        if !self.dialog.is_null() {
            unsafe {
                InvalidateRect(self.dialog, null(), 0);
            }
        }
    }
    fn refresh(&self, id: usize) {
        unsafe {
            let h = self.child(id);
            if !h.is_null() {
                InvalidateRect(h, null(), 0);
            }
        }
    }
    fn refresh_active_row(&self) {
        let list = self.child(LIST);
        if list.is_null() {
            return;
        }
        let idx = self.active_server.unwrap_or(self.state.selected);
        let mut r = RECT::default();
        if unsafe { SendMessageW(list, LB_GETITEMRECT, idx, (&mut r as *mut RECT) as isize) }
            != LB_ERR as isize
        {
            unsafe {
                InvalidateRect(list, &r, 0);
            }
        }
    }
    fn has_modals(&self) -> bool {
        self.modal_open || !self.modals.is_empty()
    }
    fn queue_message(&mut self, hwnd: HWND, text: &str, flags: u32) {
        self.modals.push_back(Modal::Message {
            hwnd,
            text: text.to_owned(),
            flags,
        });
    }
    fn queue_prompt(&mut self, text: &str, on_yes: impl FnOnce(&mut App) + 'static) {
        self.queue_prompt_or(text, on_yes, |_| {});
    }
    fn queue_prompt_or(
        &mut self,
        text: &str,
        on_yes: impl FnOnce(&mut App) + 'static,
        on_no: impl FnOnce(&mut App) + 'static,
    ) {
        self.modals.push_back(Modal::Prompt {
            hwnd: self.active_window(),
            text: text.to_owned(),
            on_answer: Box::new(move |a, yes| {
                if yes {
                    on_yes(a);
                } else {
                    on_no(a);
                }
            }),
        });
    }
    fn queue_file(
        &mut self,
        owner: HWND,
        exe: bool,
        on_pick: impl FnOnce(&mut App, PathBuf) + 'static,
    ) {
        self.modals.push_back(Modal::File {
            owner,
            exe,
            on_pick: Box::new(on_pick),
        });
    }
    fn queue_save(&mut self, owner: HWND, on_save: impl FnOnce(&mut App, PathBuf) + 'static) {
        self.modals.push_back(Modal::Save {
            owner,
            on_save: Box::new(on_save),
        });
    }
    fn log(&mut self, msg: &str) {
        if self.logs.len() >= 250 {
            self.logs.remove(0);
        }
        self.logs.push(format!("[{}]  {msg}", clock()));
        if self.page == Page::Log {
            self.show_logs();
        }
    }
    fn show_logs(&self) {
        self.set(HISTORY, &self.logs.join("\r\n"));
        self.send(HISTORY, Controls::EM_SETSEL, usize::MAX, -1);
        self.send(HISTORY, WM_VSCROLL, SB_BOTTOM as usize, 0);
    }
    fn tray_data(&self) -> NOTIFYICONDATAW {
        let mut n = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: 1,
            uFlags: NIF_ICON | NIF_TIP | NIF_MESSAGE,
            uCallbackMessage: TRAY_MSG,
            hIcon: icon(),
            ..Default::default()
        };
        let title = wide(&format!("VIP VPN — {}", self.status));
        let len = title.len().min(127);
        n.szTip[..len].copy_from_slice(&title[..len]);
        n
    }
    fn update_tray(&self) {
        if self.tray {
            unsafe {
                Shell_NotifyIconW(NIM_MODIFY, &self.tray_data());
            }
        }
    }
    fn sync_timer(&mut self) {
        let target = if !self.tray && unsafe { IsIconic(self.hwnd) == 0 } {
            50
        } else {
            500
        };
        if self.timer_ms != target {
            self.timer_ms = target;
            unsafe {
                SetTimer(self.hwnd, 1, target, None);
            }
        }
    }
    fn hide(&mut self) {
        unsafe {
            if self.tray || Shell_NotifyIconW(NIM_ADD, &self.tray_data()) != 0 {
                self.tray = true;
                ShowWindow(self.hwnd, SW_HIDE);
            } else {
                ShowWindow(self.hwnd, SW_MINIMIZE);
            }
        }
        self.sync_timer();
    }
    fn show(&mut self) {
        unsafe {
            if self.tray {
                Shell_NotifyIconW(NIM_DELETE, &self.tray_data());
                self.tray = false;
            }
            ShowWindow(self.hwnd, SW_RESTORE);
            SetForegroundWindow(self.active_window());
            self.invalidate();
        }
        self.sync_timer();
    }
    fn tray_click(&mut self, msg: u32) {
        if msg == WM_LBUTTONUP || msg == WM_LBUTTONDBLCLK {
            self.show();
        }
        if msg == WM_RBUTTONUP {
            self.modals.push_back(Modal::TrayMenu {
                hwnd: self.hwnd,
                busy: self.busy(),
            });
        }
    }
    fn paint(&self, hwnd: HWND) {
        // Поверхности главного окна и кэшированная поверхность диалога
        // живут до завершения копирования в DC, выданный BeginPaint.
        unsafe {
            let mut ps = PAINTSTRUCT::default();
            let dc = BeginPaint(hwnd, &mut ps);
            if hwnd != self.hwnd {
                if hwnd == self.dialog {
                    let (w, h) = self.page.size();
                    if let Some(canvas) = &self.dialog_paint {
                        self.draw_dialog(&Draw::new(canvas.dc, &self.theme));
                        BitBlt(dc, 0, 0, px(w), px(h), canvas.dc, 0, 0, SRCCOPY);
                    } else {
                        let canvas = Surface::new(hwnd, w, h);
                        self.draw_dialog(&Draw::new(canvas.dc, &self.theme));
                        BitBlt(dc, 0, 0, px(w), px(h), canvas.dc, 0, 0, SRCCOPY);
                    }
                }
                EndPaint(hwnd, &ps);
                return;
            }
            let back = self.animation_paint.dc;
            if self.dirty.replace(false) {
                self.draw(&Draw::new(self.static_paint.dc, &self.theme));
            }
            let r = ps.rcPaint;
            let (w, h) = (r.right - r.left, r.bottom - r.top);
            BitBlt(
                back,
                r.left,
                r.top,
                w,
                h,
                self.static_paint.dc,
                r.left,
                r.top,
                SRCCOPY,
            );
            let d = Draw::new(back, &self.theme);
            let t = self.forum.time();
            if forum::intersects(&r, forum::banner_rect()) {
                self.banner(&d, t);
            }
            self.left_gifs(&d, t, &r);
            BitBlt(dc, r.left, r.top, w, h, back, r.left, r.top, SRCCOPY);
            EndPaint(self.hwnd, &ps);
        }
    }
    fn hover(&mut self) {
        unsafe {
            let mut pt = POINT::default();
            GetCursorPos(&mut pt);
            let child = WindowFromPoint(pt);
            let id = if !child.is_null() && GetParent(child) == self.active_window() {
                GetDlgCtrlID(child) as usize
            } else {
                0
            };
            if self.hover != id {
                let last = self.hover;
                self.hover = id;
                for k in [last, id] {
                    if self.buttons.contains_key(&k) {
                        self.refresh(k);
                    }
                }
            }
        }
    }
}

fn finish_modal(f: impl FnOnce(&mut App)) {
    APP.with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            if let Some(a) = guard.as_mut() {
                a.modal_open = false;
                a.drain_worker_events();
                f(a);
            }
        }
    });
}
fn drain_modals() {
    loop {
        let next = APP.with(|cell| {
            let Ok(mut guard) = cell.try_borrow_mut() else {
                return None;
            };
            let a = guard.as_mut()?;
            if a.modal_open {
                return None;
            }
            let modal = a.modals.pop_front()?;
            a.modal_open = true;
            Some(modal)
        });
        let Some(modal) = next else {
            break;
        };
        match modal {
            Modal::Message { hwnd, text, flags } => {
                message(hwnd, &text, flags);
                finish_modal(|_| {});
            }
            Modal::Prompt {
                hwnd,
                text,
                on_answer,
            } => {
                let yes = message(hwnd, &text, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
                finish_modal(move |a| on_answer(a, yes));
            }
            Modal::File {
                owner,
                exe,
                on_pick,
            } => {
                let res = actions::file_dialog(owner, exe);
                finish_modal(move |a| match res {
                    Ok(Some(path)) => on_pick(a, path),
                    Ok(None) => {}
                    Err(e) => a.warn(&e.to_string()),
                });
            }
            Modal::Save { owner, on_save } => {
                let res = actions::save_config_dialog(owner);
                finish_modal(move |a| match res {
                    Ok(Some(path)) => on_save(a, path),
                    Ok(None) => {}
                    Err(e) => a.warn(&e.to_string()),
                });
            }
            Modal::TrayMenu { hwnd, busy } => {
                let id = unsafe {
                    let menu = CreatePopupMenu();
                    AppendMenuW(menu, MF_STRING, GO_BACK, wide("Открыть VIP VPN").as_ptr());
                    if busy {
                        AppendMenuW(menu, MF_STRING, CONNECT, wide("Отключить").as_ptr());
                    }
                    AppendMenuW(menu, MF_SEPARATOR, 0, null());
                    AppendMenuW(menu, MF_STRING, EXIT, wide("Выход").as_ptr());
                    let mut pt = POINT::default();
                    GetCursorPos(&mut pt);
                    SetForegroundWindow(hwnd);
                    let chosen = TrackPopupMenu(
                        menu,
                        TPM_RETURNCMD | TPM_RIGHTBUTTON,
                        pt.x,
                        pt.y,
                        0,
                        hwnd,
                        null(),
                    );
                    PostMessageW(hwnd, WM_NULL, 0, 0);
                    DestroyMenu(menu);
                    chosen
                };
                finish_modal(move |a| {
                    if id == GO_BACK as i32 {
                        a.show();
                    } else if id != 0 {
                        unsafe {
                            PostMessageW(a.hwnd, WM_COMMAND, id as usize, 0);
                        }
                    }
                });
            }
        }
    }
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, w: usize, l: isize) -> isize {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let taskbar_msg = taskbar_created_msg();
        if taskbar_msg != 0 && msg == taskbar_msg {
            APP.with(|cell| {
                if let Ok(guard) = cell.try_borrow() {
                    if let Some(a) = guard.as_ref() {
                        if a.tray && hwnd == a.hwnd {
                            Shell_NotifyIconW(NIM_ADD, &a.tray_data());
                        }
                    }
                }
            });
            return 0;
        }
        match msg {
            WM_ERASEBKGND => return 1,
            WM_SIZE => {
                APP.with(|cell| {
                    if let Ok(mut guard) = cell.try_borrow_mut() {
                        if let Some(a) = guard.as_mut() {
                            if hwnd == a.hwnd {
                                a.sync_timer();
                            }
                        }
                    }
                });
                return DefWindowProcW(hwnd, msg, w, l);
            }
            WM_NCHITTEST => {
                let mut pt = POINT {
                    x: w_signed(l),
                    y: w_signed(l >> 16),
                };
                ScreenToClient(hwnd, &mut pt);
                let mut r = RECT::default();
                GetClientRect(hwnd, &mut r);
                if pt.y < px(28)
                    && pt.x
                        < r.right
                            - px(if GetWindow(hwnd, GW_OWNER).is_null() {
                                51
                            } else {
                                28
                            })
                {
                    return HTCAPTION as isize;
                }
                return HTCLIENT as isize;
            }
            WM_MEASUREITEM => {
                if l == 0 {
                    return 0;
                }
                let m = &mut *(l as *mut Controls::MEASUREITEMSTRUCT);
                if m.CtlID == LIST as u32 {
                    m.itemHeight = px(39) as u32;
                    return 1;
                }
                return 0;
            }
            WM_DESTROY => {
                KillTimer(hwnd, 1);
                PostQuitMessage(0);
                return 0;
            }
            WM_CLOSE => {
                PostMessageW(hwnd, WM_COMMAND, EXIT, 0);
                return 0;
            }
            WM_ENDSESSION if w != 0 => {
                APP.with(|cell| {
                    if let Ok(mut guard) = cell.try_borrow_mut() {
                        if let Some(a) = guard.as_mut() {
                            if a.tray {
                                Shell_NotifyIconW(NIM_DELETE, &a.tray_data());
                                a.tray = false;
                            }
                            a.app_proxy = None;
                            a.worker.take();
                        }
                    }
                });
                PostQuitMessage(0);
                return 0;
            }
            _ => {}
        }
        if msg == WM_PAINT
            || msg == WM_DRAWITEM
            || msg == WM_CTLCOLORSTATIC
            || msg == WM_CTLCOLORBTN
            || msg == WM_CTLCOLORLISTBOX
        {
            if let Some(result) = APP.with(|cell| {
                let guard = cell.try_borrow().ok()?;
                let a = guard.as_ref()?;
                match msg {
                    WM_PAINT => {
                        a.paint(hwnd);
                        Some(0)
                    }
                    WM_DRAWITEM => {
                        if l == 0 {
                            return Some(0);
                        }
                        a.draw_item(&*(l as *const Controls::DRAWITEMSTRUCT));
                        Some(1)
                    }
                    WM_CTLCOLORSTATIC | WM_CTLCOLORBTN
                        if GetDlgCtrlID(l as HWND) != HISTORY as i32 =>
                    {
                        SetBkColor(w as HDC, rgb(FACE));
                        SetTextColor(w as HDC, rgb(INK));
                        Some(a.theme.brush as isize)
                    }
                    WM_CTLCOLORSTATIC | WM_CTLCOLORLISTBOX => {
                        SetBkColor(w as HDC, rgb(WHITE));
                        SetTextColor(w as HDC, rgb(INK));
                        Some(GetStockObject(WHITE_BRUSH) as isize)
                    }
                    _ => None,
                }
            }) {
                return result;
            }
        }
        // Уведомление кнопки синхронное. Пересоздавать элементы можно только
        // после возврата в очередь сообщений и освобождения захвата мыши USER32.
        if msg == WM_COMMAND {
            let id = w & 0xffff;
            if w >> 16 == 0
                || matches!(
                    id,
                    LIST | PROTOCOL | SEC | TRANSPORT | RULE_LIST | RULE_PROCESS | ROUTE_DEFAULT
                )
                || (id == RULE_SEARCH && (w >> 16) as u32 == EN_CHANGE)
            {
                PostMessageW(hwnd, ACTION, w, l);
            }
            return 0;
        }
        if matches!(msg, ACTION | WM_TIMER | TRAY_MSG | SHOW | START) {
            APP.with(|cell| {
                if let Ok(mut guard) = cell.try_borrow_mut() {
                    if let Some(a) = guard.as_mut() {
                        if a.modal_open {
                            return;
                        }
                        match msg {
                            WM_TIMER => a.tick(),
                            TRAY_MSG => a.tray_click(l as u32),
                            SHOW => a.show(),
                            START => {
                                if a.state.current().is_some() {
                                    a.handle(CONNECT, 0);
                                }
                            }
                            ACTION
                                if (hwnd == a.active_window()
                                    || (hwnd == a.hwnd && (w & 0xffff) == EXIT && l == 0))
                                    && (l == 0 || a.child(w & 0xffff) == l as HWND) =>
                            {
                                a.handle(w & 0xffff, (w >> 16) as u32)
                            }
                            _ => {}
                        }
                    }
                }
            });
            drain_modals();
            return 0;
        }
        DefWindowProcW(hwnd, msg, w, l)
    }))
    .unwrap_or_else(|_| DefWindowProcW(hwnd, msg, w, l))
}
fn w_signed(n: isize) -> i32 {
    n as i16 as i32
}

static INSTANCE_LOCK: std::sync::Mutex<Option<usize>> = std::sync::Mutex::new(None);

pub(crate) fn release_instance_lock() {
    let handle = INSTANCE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some(raw) = handle {
        let h = raw as HANDLE;
        unsafe {
            ReleaseMutex(h);
            CloseHandle(h);
        }
    }
}

pub(crate) fn reacquire_instance_lock() -> bool {
    let mut slot = INSTANCE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_some() {
        return true;
    }
    unsafe {
        let lock = CreateMutexW(null(), 0, wide(&mutex_name()).as_ptr());
        if lock.is_null() {
            return false;
        }
        if !matches!(WaitForSingleObject(lock, 0), WAIT_OBJECT_0 | WAIT_ABANDONED) {
            CloseHandle(lock);
            return false;
        }
        *slot = Some(lock as usize);
        true
    }
}

struct LockGuard;
impl Drop for LockGuard {
    fn drop(&mut self) {
        release_instance_lock();
    }
}

fn parse_launch_args() -> (Option<std::ffi::OsString>, bool, bool, Option<PathBuf>) {
    let mut args = std::env::args_os().skip(1);
    let mut first = None;
    let mut start_tun = false;
    let mut relaunch = false;
    let mut update_ready = None;
    while let Some(arg) = args.next() {
        if first.is_none() {
            first = Some(arg.clone());
        }
        if arg == "--start-tun" {
            start_tun = true;
        } else if arg == "--relaunch" {
            relaunch = true;
        } else if arg == "--update-ready" {
            if let Some(p) = args.next() {
                update_ready = Some(PathBuf::from(p));
            }
        }
    }
    (first, start_tun, relaunch, update_ready)
}

unsafe fn focus_existing(class_name: &str) {
    let existing = FindWindowW(wide(class_name).as_ptr(), null());
    if !existing.is_null() {
        PostMessageW(existing, SHOW, 0, 0);
        ShowWindow(existing, SW_RESTORE);
        SetForegroundWindow(existing);
    }
}
pub fn run() -> Result<()> {
    unsafe {
        DPI.set(GetDpiForSystem().max(96) as i32).ok();
        let (arg, start_tun, relaunch, update_ready) = parse_launch_args();
        let elevated = start_tun && admin();
        let win_class = window_class();
        let dlg_class = dialog_class();
        let lock = CreateMutexW(null(), 0, wide(&mutex_name()).as_ptr());
        if lock.is_null() {
            if GetLastError() == ERROR_ACCESS_DENIED {
                focus_existing(&win_class);
                return Ok(());
            }
            anyhow::bail!("Не удалось открыть блокировку приложения.");
        }
        if !matches!(
            WaitForSingleObject(lock, if start_tun || relaunch { 10_000 } else { 0 }),
            WAIT_OBJECT_0 | WAIT_ABANDONED
        ) {
            focus_existing(&win_class);
            CloseHandle(lock);
            return Ok(());
        }
        *INSTANCE_LOCK.lock().unwrap_or_else(|e| e.into_inner()) = Some(lock as usize);
        let _lock = LockGuard;
        let proxy_warn = crate::proxy::restore_with_warning()?;
        let state = State::load()?;
        let pending_bundle = if start_tun || relaunch || update_ready.is_some() {
            None
        } else if let Some(p) = arg.as_ref().map(PathBuf::from).filter(|p| p.is_file()) {
            Some(p)
        } else if state.profiles.is_empty() {
            std::env::current_exe()
                .ok()
                .and_then(|e| e.parent().map(|d| d.join("vip-config.vipvpn")))
                .filter(|p| p.is_file())
        } else {
            None
        };
        let auto = pending_bundle.is_none()
            && (state.settings.auto || (elevated && state.settings.mode == Mode::Tun));
        let module = GetModuleHandleW(null());
        let init = Controls::INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<Controls::INITCOMMONCONTROLSEX>() as u32,
            dwICC: Controls::ICC_WIN95_CLASSES,
        };
        ensure!(
            Controls::InitCommonControlsEx(&init) != 0,
            "Не удалось подключить элементы Windows."
        );
        let class = wide(&win_class);
        let wc = WNDCLASSW {
            lpfnWndProc: Some(proc),
            hInstance: module,
            hIcon: icon(),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: class.as_ptr(),
            ..Default::default()
        };
        ensure!(
            RegisterClassW(&wc) != 0,
            "Не удалось зарегистрировать окно."
        );
        let dialog_name = wide(&dlg_class);
        let dialog_wc = WNDCLASSW {
            lpfnWndProc: Some(dialog::dialog_proc),
            lpszClassName: dialog_name.as_ptr(),
            ..wc
        };
        ensure!(
            RegisterClassW(&dialog_wc) != 0,
            "Не удалось зарегистрировать диалоги."
        );
        let mut area = RECT::default();
        SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut area as *mut RECT).cast(), 0);
        let x = area.left + (area.right - area.left - px(W)).max(0) / 2;
        let y = area.top + (area.bottom - area.top - px(H)).max(0) / 2;
        let hwnd = CreateWindowExW(
            WS_EX_APPWINDOW,
            class.as_ptr(),
            wide(TITLE).as_ptr(),
            WS_POPUP | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN,
            x,
            y,
            px(W),
            px(H),
            null_mut(),
            null_mut(),
            module,
            null(),
        );
        ensure!(!hwnd.is_null(), "Не удалось создать окно.");
        ChangeWindowMessageFilterEx(hwnd, SHOW, MSGFLT_ALLOW, null_mut());
        let mut app = App::new(hwnd, state);
        app.pending_bundle = pending_bundle;
        if let Some(msg) = proxy_warn {
            app.log(&msg);
        }
        app.log("VIP VPN готов к работе.");
        app.build();
        APP.with(|cell| *cell.borrow_mut() = Some(app));
        ShowWindow(hwnd, SW_SHOWNORMAL);
        UpdateWindow(hwnd);
        if let Some(ready_path) = update_ready.as_deref() {
            crate::update::signal_update_ready(ready_path);
        }
        if !relaunch {
            crate::update::cleanup_old();
        }
        APP.with(|cell| {
            if let Some(a) = cell.borrow_mut().as_mut() {
                if relaunch {
                    a.delayed_cleanup = Some(Instant::now() + std::time::Duration::from_secs(3));
                }
                a.sync_timer();
            }
        });
        if auto {
            PostMessageW(hwnd, START, 0, 0);
        }
        let mut m = MSG::default();
        while GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
            let target = APP.with(|cell| cell.borrow().as_ref().map_or(hwnd, App::active_window));
            if m.message == WM_KEYDOWN {
                let ctrl = GetKeyState(VK_CONTROL as i32) < 0;
                let key = m.wParam as u16;
                let id = APP.with(|cell| {
                    let guard = cell.borrow();
                    let Some(a) = guard.as_ref() else {
                        return 0;
                    };
                    if a.modal_open {
                        return 0;
                    }
                    let f = GetDlgCtrlID(GetFocus()) as usize;
                    let combo = matches!(
                        f,
                        PROTOCOL | SEC | TRANSPORT | RESERVE | RULE_PROCESS | ROUTE_DEFAULT
                    ) && a.send(f, CB_GETDROPPEDSTATE, 0, 0) != 0;
                    match key {
                        VK_RETURN | VK_ESCAPE if combo => 0,
                        VK_ESCAPE if a.page != Page::Home => CANCEL,
                        VK_F1 if a.page == Page::Home => ABOUT,
                        VK_F2 if f == LIST => EDIT,
                        VK_DELETE if f == LIST => DELETE,
                        VK_DELETE if f == RULE_LIST => RULE_DELETE,
                        VK_R if ctrl && matches!(a.page, Page::Home | Page::Settings) => ROUTES,
                        VK_RETURN if f == RULE_INPUT && !ctrl => 0,
                        VK_RETURN if f == RULE_INPUT && ctrl => RULE_VPN,
                        VK_RETURN if f == RULE_LIST => RULE_SWITCH,
                        VK_RETURN if a.buttons.contains_key(&f) => f,
                        VK_RETURN if f != RAW || ctrl || a.page == Page::Subscription => {
                            match a.page {
                                Page::Home => CONNECT,
                                Page::Settings => APPLY,
                                Page::Routes => OK,
                                Page::About => CANCEL,
                                Page::Log | Page::Update => 0,
                                _ => OK,
                            }
                        }
                        VK_V if ctrl && a.page == Page::Home => IMPORT,
                        VK_N if ctrl && a.page == Page::Home => MANUAL,
                        _ => 0,
                    }
                });
                if id != 0 {
                    let c = GetDlgItem(target, id as i32);
                    if c.is_null() || IsWindowEnabled(c) != 0 {
                        PostMessageW(target, WM_COMMAND, id, 0);
                    }
                    continue;
                }
            }
            if m.message == ACTION || IsDialogMessageW(target, &m) == 0 {
                TranslateMessage(&m);
                DispatchMessageW(&m);
            }
        }
        APP.with(|cell| {
            if let Some(mut a) = cell.borrow_mut().take() {
                if a.tray {
                    Shell_NotifyIconW(NIM_DELETE, &a.tray_data());
                }
                a.worker.take();
            }
        });
        Ok(())
    }
}
pub fn error(msg: &str) {
    message(null_mut(), msg, MB_ICONERROR);
}
