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
    collections::HashMap,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
    ptr::{null, null_mut},
    sync::{mpsc, OnceLock},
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
struct App {
    static_paint: Surface,
    animation_paint: Surface,
    row_paint: Surface,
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
    testing: bool,
    online: bool,
    active_server: Option<usize>,
    active_direct: bool,
    degraded: bool,
    stopping: bool,
    traffic: Traffic,
    hover: usize,
    tray: bool,
    loading: Option<mpsc::Receiver<Result<Vec<Profile>>>>,
    update_check: Option<(bool, mpsc::Receiver<Result<crate::update::CheckResult>>)>,
    update_dl: Option<(String, mpsc::Receiver<Result<PathBuf>>)>,
    pending_bundle: Option<PathBuf>,
    last_poll: Instant,
}
thread_local! {static APP:RefCell<Option<App>>=const{RefCell::new(None)};}
impl App {
    fn new(hwnd: HWND, state: State) -> Self {
        Self {
            static_paint: Surface::new(hwnd, W, H),
            animation_paint: Surface::new(hwnd, W, H),
            row_paint: Surface::new(hwnd, PANEL_W, 40),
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
            testing: false,
            online: false,
            active_server: None,
            active_direct: false,
            degraded: false,
            stopping: false,
            traffic: Traffic::default(),
            hover: 0,
            tray: false,
            loading: None,
            update_check: None,
            update_dl: None,
            pending_bundle: None,
            last_poll: Instant::now(),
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
        unsafe {
            InvalidateRect(self.hwnd, null(), 0);
            if !self.dialog.is_null() {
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
    fn hide(&mut self) {
        unsafe {
            if self.tray || Shell_NotifyIconW(NIM_ADD, &self.tray_data()) != 0 {
                self.tray = true;
                ShowWindow(self.hwnd, SW_HIDE);
            } else {
                ShowWindow(self.hwnd, SW_MINIMIZE);
            }
        }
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
    }
    fn tray_click(&mut self, msg: u32) {
        unsafe {
            if msg == WM_LBUTTONUP || msg == WM_LBUTTONDBLCLK {
                self.show();
            }
            if msg == WM_RBUTTONUP {
                let menu = CreatePopupMenu();
                AppendMenuW(menu, MF_STRING, GO_BACK, wide("Открыть VIP VPN").as_ptr());
                if self.busy() {
                    AppendMenuW(menu, MF_STRING, CONNECT, wide("Отключить").as_ptr());
                }
                AppendMenuW(menu, MF_SEPARATOR, 0, null());
                AppendMenuW(menu, MF_STRING, EXIT, wide("Выход").as_ptr());
                let mut pt = POINT::default();
                GetCursorPos(&mut pt);
                SetForegroundWindow(self.hwnd);
                let id = TrackPopupMenu(
                    menu,
                    TPM_RETURNCMD | TPM_RIGHTBUTTON,
                    pt.x,
                    pt.y,
                    0,
                    self.hwnd,
                    null(),
                );
                DestroyMenu(menu);
                if id == GO_BACK as i32 {
                    self.show();
                } else if id != 0 {
                    PostMessageW(self.hwnd, WM_COMMAND, id as usize, 0);
                }
            }
        }
    }
    fn paint(&self, hwnd: HWND) {
        // Обе поверхности главного окна и временная поверхность диалога
        // живут до завершения копирования в DC, выданный BeginPaint.
        unsafe {
            let mut ps = PAINTSTRUCT::default();
            let dc = BeginPaint(hwnd, &mut ps);
            if hwnd != self.hwnd {
                if hwnd == self.dialog {
                    let (w, h) = self.page.size();
                    let canvas = Surface::new(hwnd, w, h);
                    self.draw_dialog(&Draw::new(canvas.dc, &self.theme));
                    BitBlt(dc, 0, 0, px(w), px(h), canvas.dc, 0, 0, SRCCOPY);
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
            self.banner(&d);
            self.left_gifs(&d);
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

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, w: usize, l: isize) -> isize {
    match msg {
        WM_ERASEBKGND => return 1,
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
            (*(l as *mut Controls::MEASUREITEMSTRUCT)).itemHeight = px(39) as u32;
            return 1;
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            return 0;
        }
        WM_CLOSE => {
            PostMessageW(hwnd, WM_COMMAND, EXIT, 0);
            return 0;
        }
        WM_ENDSESSION if w != 0 => {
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
                    a.draw_item(&*(l as *const Controls::DRAWITEMSTRUCT));
                    Some(1)
                }
                WM_CTLCOLORSTATIC | WM_CTLCOLORBTN if GetDlgCtrlID(l as HWND) != HISTORY as i32 => {
                    SetBkColor(w as HDC, rgb(FACE));
                    SetTextColor(w as HDC, rgb(INK));
                    Some(a.theme.brush as isize)
                }
                WM_CTLCOLORSTATIC | WM_CTLCOLORLISTBOX => {
                    SetBkColor(w as HDC, rgb(WHITE));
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
                            if hwnd == a.active_window()
                                && (l == 0 || a.child(w & 0xffff) == l as HWND) =>
                        {
                            a.handle(w & 0xffff, (w >> 16) as u32)
                        }
                        _ => {}
                    }
                }
            }
        });
        return 0;
    }
    DefWindowProcW(hwnd, msg, w, l)
}
fn w_signed(n: isize) -> i32 {
    n as i16 as i32
}

struct Lock(HANDLE);
impl Drop for Lock {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}
pub fn run() -> Result<()> {
    unsafe {
        DPI.set(GetDpiForSystem().max(96) as i32).ok();
        let arg = std::env::args_os().nth(1);
        let elevated = arg.as_ref().is_some_and(|s| s == "--start-tun") && admin();
        let relaunch =
            arg.as_ref().is_some_and(|s| s == "--relaunch") || crate::update::has_pending_old();
        let lock = CreateMutexW(null(), 0, wide("Local\\Mistmanager.VIP.VPN.v1").as_ptr());
        ensure!(!lock.is_null(), "Не удалось открыть блокировку приложения.");
        if !matches!(
            WaitForSingleObject(lock, if elevated || relaunch { 10_000 } else { 0 }),
            WAIT_OBJECT_0 | WAIT_ABANDONED
        ) {
            let existing = FindWindowW(wide(CLASS).as_ptr(), null());
            if !existing.is_null() {
                PostMessageW(existing, SHOW, 0, 0);
                ShowWindow(existing, SW_RESTORE);
                SetForegroundWindow(existing);
            }
            CloseHandle(lock);
            return Ok(());
        }
        let _lock = Lock(lock);
        crate::update::cleanup_old();
        crate::proxy::restore()?;
        let state = State::load()?;
        let pending_bundle = if elevated || relaunch {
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
        let class = wide(CLASS);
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
        let dialog_name = wide(DIALOG_CLASS);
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
        let mut app = App::new(hwnd, state);
        app.pending_bundle = pending_bundle;
        app.log("VIP VPN готов к работе.");
        app.build();
        app.start_update_check(false);
        APP.with(|cell| *cell.borrow_mut() = Some(app));
        ShowWindow(hwnd, SW_SHOWNORMAL);
        UpdateWindow(hwnd);
        SetTimer(hwnd, 1, 50, None);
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
                        VK_R if ctrl && a.page == Page::Home => ROUTES,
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
                                Page::Log => 0,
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
