use super::*;
use art::{ARROW, FILE, FOLDER, GLOBE, INFO, KEY, ON, PC, PEN, REMOVE, SEARCH, STOP, TOOLS};
use Kind::*;

impl App {
    pub(super) fn control(
        &mut self,
        id: usize,
        class: &str,
        s: &str,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        style: u32,
        ex: u32,
    ) -> HWND {
        unsafe {
            // Родитель и все элементы принадлежат циклу сообщений приложения.
            let win = CreateWindowExW(
                ex,
                wide(class).as_ptr(),
                wide(s).as_ptr(),
                WS_CHILD | WS_VISIBLE | style,
                px(x),
                px(y),
                px(w),
                px(h),
                self.parent_for(id),
                id as _,
                GetModuleHandleW(null()),
                null(),
            );
            SendMessageW(win, WM_SETFONT, self.theme.body() as usize, 1);
            if !dialog::is_dialog_control(id) {
                self.children.push(win);
            }
            win
        }
    }
    pub(super) fn button(
        &mut self,
        id: usize,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        label: &str,
        icon: &'static str,
        kind: Kind,
    ) {
        let flags = if kind == Caption { 0 } else { WS_TABSTOP };
        self.buttons.insert(
            id,
            super::Button {
                kind,
                icon,
                label: label.to_owned(),
            },
        );
        self.control(
            id,
            "BUTTON",
            label,
            x,
            y,
            w,
            h,
            flags | BS_OWNERDRAW as u32,
            0,
        );
    }
    pub(super) fn edit(&mut self, id: usize, x: i32, y: i32, w: i32, s: &str, password: bool) {
        self.control(
            id,
            "EDIT",
            s,
            x,
            y,
            w,
            23,
            WS_TABSTOP | ES_AUTOHSCROLL as u32 | if password { ES_PASSWORD as u32 } else { 0 },
            WS_EX_CLIENTEDGE,
        );
        self.send(
            id,
            Controls::EM_SETLIMITTEXT,
            if id == NAME { 72 } else { 2048 },
            0,
        );
    }
    pub(super) fn combo(
        &mut self,
        id: usize,
        x: i32,
        y: i32,
        w: i32,
        labels: &[&str],
        choice: usize,
    ) {
        self.control(
            id,
            "COMBOBOX",
            "",
            x,
            y,
            w,
            235,
            WS_VSCROLL | WS_TABSTOP | CBS_DROPDOWNLIST as u32,
            0,
        );
        for label in labels {
            self.send(id, CB_ADDSTRING, 0, wide(label).as_ptr() as isize);
        }
        self.send(id, CB_SETCURSEL, choice, 0);
    }
    pub(super) fn toggle(&mut self, id: usize, x: i32, y: i32, w: i32, name: &str, on: bool) {
        self.control(
            id,
            "BUTTON",
            name,
            x,
            y,
            w,
            20,
            WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            0,
        );
        self.check(id, on);
    }
    fn add_tooltip(&mut self, id: usize, label: &str) {
        if self.tips.is_null() {
            return;
        }
        let mut text = wide(label);
        let info = Controls::TTTOOLINFOW {
            // С классическим comctl32 v5 структура заканчивается до lpReserved.
            cbSize: std::mem::offset_of!(Controls::TTTOOLINFOW, lpReserved) as u32,
            uFlags: Controls::TTF_IDISHWND | Controls::TTF_SUBCLASS,
            hwnd: self.hwnd,
            uId: self.child(id) as usize,
            lpszText: text.as_mut_ptr(),
            ..Controls::TTTOOLINFOW::default()
        };
        // Буфер с подписью живёт до удаления системного окна подсказок.
        unsafe {
            SendMessageW(
                self.tips,
                Controls::TTM_ADDTOOLW,
                0,
                &info as *const _ as isize,
            );
        }
        self.tip_text.push(text);
    }
    pub(super) fn build(&mut self) {
        self.dirty.set(true);
        // Перестраиваем только главное окно. Поля открытой формы сохраняются.
        unsafe {
            SendMessageW(self.hwnd, WM_SETREDRAW, 0, 0);
            if !self.tips.is_null() {
                DestroyWindow(self.tips);
            }
            self.tip_text.clear();
            for win in self.children.drain(..) {
                DestroyWindow(win);
            }
            self.tips = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_NOACTIVATE,
                Controls::TOOLTIPS_CLASSW,
                null(),
                WS_POPUP | Controls::TTS_ALWAYSTIP | Controls::TTS_NOPREFIX,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                self.hwnd,
                null_mut(),
                GetModuleHandleW(null()),
                null(),
            );
            SendMessageW(
                self.tips,
                Controls::TTM_SETDELAYTIME,
                Controls::TTDT_INITIAL as usize,
                320,
            );
        }
        self.buttons.retain(|id, _| dialog::is_dialog_control(*id));
        self.hover = 0;
        self.button(MINIMIZE, W - 47, 7, 19, 17, "Свернуть", "", Caption);
        self.button(EXIT, W - 25, 7, 19, 17, "Закрыть", "", Caption);
        let filled = !self.state.profiles.is_empty();
        let idle = !self.busy();
        let (action, symbol) = if idle {
            ("Подключить", ARROW)
        } else if self.testing {
            ("Отменить", STOP)
        } else {
            ("Отключить", STOP)
        };
        for (id, x, label, icon, tip) in [
            (IMPORT, 7, "Вставить ключ", KEY, "Вставить ключ (Ctrl+V)"),
            (MANUAL, 27, "Свой сервер", PC, "Свой сервер (Ctrl+N)"),
            (PICK, 47, "Из файла", FOLDER, "Открыть файл или QR-код"),
            (SUBSCRIBE, 67, "Подписка", GLOBE, "Импорт подписки"),
            (CONNECT, 91, action, symbol, action),
            (TEST, 111, "Проверить", SEARCH, "Проверить соединение"),
            (LOG, 135, "Журнал и трафик", FILE, "Журнал и трафик"),
            (PREFS, 155, "Настройки", TOOLS, "Настройки и режим работы"),
            (TRAY, 175, "В трей", art::TRAY, "Свернуть в трей"),
            (ABOUT, 195, "Справка", INFO, "Справка (F1)"),
        ] {
            self.button(id, x, 95, 20, 24, label, icon, Toolbar);
            self.add_tooltip(id, tip);
            self.enable(
                id,
                match id {
                    CONNECT => filled && !self.stopping,
                    TEST => filled && idle,
                    LOG | PREFS | TRAY | ABOUT => true,
                    _ => idle,
                },
            );
        }
        // Анимация строки не должна заново разбирать ключ каждые 50 мс.
        self.protocols = self
            .state
            .profiles
            .iter()
            .map(|p| Endpoint::parse(&p.key).ok().map(|e| e.protocol))
            .collect();
        if filled {
            let rows = (self.state.profiles.len() as i32).min(6);
            self.control(
                LIST,
                "LISTBOX",
                "",
                13,
                PANEL + 30,
                PANEL_W - 6,
                39 * rows,
                WS_TABSTOP
                    | WS_VSCROLL
                    | (LBS_HASSTRINGS | LBS_NOTIFY | LBS_OWNERDRAWFIXED | LBS_NOINTEGRALHEIGHT)
                        as u32,
                0,
            );
            for p in &self.state.profiles {
                self.send(LIST, LB_ADDSTRING, 0, wide(&p.name).as_ptr() as isize);
            }
            self.send(LIST, LB_SETCURSEL, self.state.selected, 0);
            self.enable(LIST, idle);
        }
        self.button(ADD, 10, 455, 92, 36, "Добавить", art::ADD, Button);
        self.button(EDIT, 106, 455, 61, 36, "Изм.", PEN, Button);
        self.button(DELETE, 171, 455, 41, 36, "Удалить", REMOVE, Button);
        self.add_tooltip(EDIT, "Изменить профиль (F2)");
        self.add_tooltip(DELETE, "Удалить профиль (Del)");
        self.enable(ADD, idle);
        self.enable(EDIT, idle && filled);
        self.enable(DELETE, idle && filled);
        // WM_SETREDRAW возвращает WS_VISIBLE. Для свёрнутого в трей
        // клиента оставляем окно скрытым.
        unsafe {
            SendMessageW(self.hwnd, WM_SETREDRAW, 1, 0);
            if self.tray {
                ShowWindow(self.hwnd, SW_HIDE);
            }
            RedrawWindow(
                self.hwnd,
                null(),
                null_mut(),
                RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_ERASE | RDW_FRAME,
            );
        }
        if self.page == Page::Home && !self.tray {
            self.focus(if !filled {
                ADD
            } else if idle {
                LIST
            } else {
                CONNECT
            });
        }
    }

    pub(super) fn build_dialog(&mut self) -> usize {
        let (w, h) = self.page.size();
        self.button(DIALOG_CLOSE, w - 25, 7, 19, 17, "Закрыть", "", Caption);
        match self.page {
            Page::Home => return ADD,
            Page::Log => {
                self.control(
                    HISTORY,
                    "EDIT",
                    "",
                    13,
                    172,
                    w - 26,
                    201,
                    WS_TABSTOP | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
                    WS_EX_CLIENTEDGE,
                );
                self.send(HISTORY, Controls::EM_SETLIMITTEXT, 262144, 0);
                self.show_logs();
                self.button(COPY, 13, 384, 139, 31, "Копировать", FILE, Button);
                self.button(CLEAR, 159, 384, 130, 31, "Очистить", REMOVE, Button);
                self.button(CANCEL, 323, 384, 114, 31, "Закрыть", "", Default);
            }
            Page::Settings => self.build_settings(),
            Page::Routes => self.build_routes(),
            Page::Manual => {
                self.edit(NAME, 144, 58, 230, "", false);
                self.combo(PROTOCOL, 465, 59, 155, TYPES, 0);
                self.edit(HOST, 144, 91, 230, "", false);
                self.edit(PORT, 465, 91, 155, "443", false);
                self.edit(USER, 144, 124, 230, "", true);
                self.edit(PASS, 465, 124, 155, "", true);
                self.combo(SEC, 144, 182, 120, &["TLS", "REALITY", "Без TLS"], 0);
                self.edit(SNI, 354, 181, 266, "", false);
                self.edit(PBK, 144, 213, 265, "", false);
                self.edit(SID, 488, 213, 132, "", false);
                self.combo(
                    TRANSPORT,
                    144,
                    246,
                    120,
                    &["TCP", "WebSocket", "gRPC", "HTTPUpgrade"],
                    0,
                );
                self.edit(PATH, 354, 245, 266, "", false);
                self.toggle(FLOW, 144, 277, 176, "XTLS Vision", false);
                self.edit(HEADER, 354, 277, 266, "", false);
                self.toggle(REVEAL, 27, 330, 205, "Показать пароль", false);
                self.manual_fields(false);
                self.actions("Сохранить");
            }
            Page::Key | Page::Edit | Page::Subscription => {
                let sub = self.page == Page::Subscription;
                let profile = if self.page == Page::Edit {
                    self.state.current().cloned()
                } else {
                    None
                };
                if !sub {
                    self.edit(
                        NAME,
                        178,
                        55,
                        442,
                        profile.as_ref().map_or("", |p| &p.name),
                        false,
                    );
                }
                let y = if sub { 81 } else { 117 };
                self.control(
                    RAW,
                    "EDIT",
                    "",
                    35,
                    y,
                    if sub { w - 70 } else { 585 },
                    if sub { 25 } else { 112 },
                    WS_TABSTOP
                        | if sub {
                            (ES_AUTOHSCROLL | ES_PASSWORD) as u32
                        } else {
                            WS_VSCROLL | (ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN) as u32
                        },
                    WS_EX_CLIENTEDGE,
                );
                self.send(RAW, Controls::EM_SETLIMITTEXT, 1048576, 0);
                let by = if sub { 117 } else { 241 };
                self.button(PASTE, 35, by, 185, 29, "Вставить из буфера", KEY, Button);
                if !sub {
                    self.button(BROWSE, 230, by, 165, 29, "Открыть файл", FOLDER, Button);
                    if self.page == Page::Edit {
                        self.button(
                            REVEAL,
                            410,
                            by,
                            201,
                            29,
                            "Показать текущий ключ",
                            SEARCH,
                            Button,
                        );
                    }
                } else {
                    self.toggle(REVEAL, 235, by + 3, 205, "Показать ссылку", false);
                }
                self.actions(if sub {
                    "Загрузить"
                } else if self.page == Page::Edit {
                    "Сохранить"
                } else {
                    "Добавить"
                });
            }
            Page::About => {
                let update_label = if self.staged_update.is_some() {
                    "Установить"
                } else {
                    "Обновления"
                };
                self.button(
                    UPDATE,
                    w - 285,
                    h - 43,
                    142,
                    31,
                    update_label,
                    art::GLOBE,
                    Button,
                );
                self.enable(
                    UPDATE,
                    self.update_check.is_none() && self.update_dl.is_none(),
                );
                self.button(CANCEL, w - 135, h - 43, 122, 31, "Закрыть", "", Default);
            }
            Page::Update => {
                self.button(CANCEL, w - 124, h - 43, 110, 31, "Отмена", "", Button);
            }
        }
        match self.page {
            Page::Manual => HOST,
            Page::Edit => NAME,
            Page::Key | Page::Subscription => RAW,
            Page::Log => HISTORY,
            Page::Settings if !self.busy() => PORT,
            Page::Routes => RULE_INPUT,
            _ => CANCEL,
        }
    }
    pub(super) fn enable_settings(&self) {
        for id in [
            TUN,
            SYSTEM,
            LOCAL,
            PORT,
            MTU,
            DNS,
            URL,
            RETRY,
            HIDE,
            AUTO,
            DEFAULTS,
            APPLY,
            STRICT,
            SECURE_DNS,
            BLOCK_QUIC,
            TLS_RETRY,
            NETWORK_LOCK,
            RESERVE,
        ] {
            self.enable(id, !self.busy());
        }
        self.enable(NETWORK_LOCK, !self.busy() && self.checked(TUN));
    }
    pub(super) fn actions(&mut self, label: &str) {
        let (w, h) = self.page.size();
        self.button(OK, w - 273, h - 43, 130, 32, label, ON, Default);
        self.button(CANCEL, w - 135, h - 43, 122, 32, "Отмена", "", Button);
    }
    pub(super) fn manual_fields(&self, changed: bool) {
        let i = self.index(PROTOCOL);
        let vless = i == 0;
        let vmess = i == 8;
        let is_uuid = matches!(i, 0 | 7 | 8);
        let mut sec = self.index(SEC);
        if vmess && sec == 1 {
            self.send(SEC, CB_SETCURSEL, 0, 0);
            sec = 0;
        }
        let reality = vless && sec == 1;
        let tr = self.index(TRANSPORT);
        self.enable(USER, !matches!(i, 1 | 2));
        self.enable(PASS, !vless && !vmess);
        self.enable(REVEAL, true);
        self.send(
            USER,
            Controls::EM_SETPASSWORDCHAR,
            if is_uuid && !self.checked(REVEAL) {
                42
            } else {
                0
            },
            0,
        );
        self.refresh(USER);
        self.enable(SEC, vless || vmess);
        self.enable(
            SNI,
            if vless || vmess {
                sec != 2
            } else {
                matches!(i, 1 | 2 | 6 | 7)
            },
        );
        self.enable(PBK, reality);
        self.enable(SID, reality);
        self.enable(FLOW, vless && tr == 0 && sec != 2);
        self.enable(TRANSPORT, vless || vmess || i == 2);
        self.enable(PATH, (vless || vmess || i == 2) && tr > 0);
        self.enable(HEADER, (vless || vmess || i == 2) && matches!(tr, 1 | 3));
        if changed {
            if matches!(
                self.value(PORT).as_str(),
                "443" | "1080" | "8080" | "8388" | ""
            ) {
                self.set(
                    PORT,
                    match i {
                        3 => "8388",
                        4 => "1080",
                        5 => "8080",
                        _ => "443",
                    },
                );
            }
            if i == 3 {
                self.set(USER, "aes-256-gcm");
            } else if self.value(USER) == "aes-256-gcm" {
                self.set(USER, "");
            }
            if !vless && !vmess {
                self.send(SEC, CB_SETCURSEL, if matches!(i, 3..=5) { 2 } else { 0 }, 0);
            }
            if !matches!(i, 0 | 2 | 8) {
                self.send(TRANSPORT, CB_SETCURSEL, 0, 0);
            }
        }
        self.invalidate();
    }

    pub(super) fn draw_item(&self, item: &Controls::DRAWITEMSTRUCT) {
        let id = item.CtlID as usize;
        let rect = item.rcItem;
        let w = units(rect.right - rect.left);
        let h = units(rect.bottom - rect.top);
        let pressed = item.itemState & Controls::ODS_SELECTED != 0;
        let disabled = item.itemState & Controls::ODS_DISABLED != 0;
        let focus = item.itemState & Controls::ODS_FOCUS != 0;
        if id == LIST {
            let i = item.itemID as usize;
            let d = Draw::new(self.row_paint.dc, &self.theme);
            let y = 0;
            if let Some(p) = self.state.profiles.get(i) {
                let sel = i == self.active_server.unwrap_or(self.state.selected);
                let burning = sel && self.burning();
                if burning {
                    let t = self.forum.time();
                    d.gif(&self.forum.burn, t, 0, y, w / 2, h);
                    d.gif(&self.forum.burn, t, w / 2, y, w - w / 2, h);
                    d.gif(&self.forum.torch, t, 2, y + 2, 24, 35);
                } else {
                    if sel {
                        d.gradient(0, y, w, h, 0x0c367b, 0x346ab6);
                    } else {
                        d.gradient(0, y, w, h, 0xe5f2ff, 0xffffff);
                    }
                    d.sprite(6, y + 11, if sel && self.busy() { art::CLOCK } else { PC });
                }
                if burning {
                    d.text(30, y + 3, w - 36, 18, &p.name, 1, 0);
                }
                d.text(
                    29,
                    y + 2,
                    w - 36,
                    18,
                    &p.name,
                    1,
                    if sel { WHITE } else { BLUE },
                );
                if let Some(Some(protocol)) = self.protocols.get(i) {
                    let line = match (self.delays.get(&i), self.tcp_rtt.filter(|_| burning)) {
                        (Some(ms), Some(rtt)) => format!("RTT {rtt} · HTTPS {ms} мс"),
                        (Some(ms), None) => {
                            let name = match *protocol {
                                "Shadowsocks" => "SS",
                                "WireGuard" => "WG",
                                "Hysteria 2" => "Hy2",
                                name => name,
                            };
                            format!("{name} · HTTPS {ms} мс")
                        }
                        _ => protocol.to_string(),
                    };
                    if burning {
                        for (dx, dy) in [(-1, 0), (1, 0), (0, 1), (0, -1), (1, 1)] {
                            d.text(29 + dx, y + 19 + dy, w - 34, 17, &line, 2, 0);
                        }
                    }
                    d.text(
                        29,
                        y + 19,
                        w - 34,
                        17,
                        &line,
                        2,
                        if burning {
                            WHITE
                        } else if sel {
                            0xe0f3ff
                        } else {
                            SUB
                        },
                    );
                }
                if focus {
                    d.focus(1, y + 1, w - 2, h - 2);
                }
                // Копируем уже готовую строку целиком. DC списка действителен
                // до возврата из WM_DRAWITEM, буфер принадлежит App.
                unsafe {
                    BitBlt(
                        item.hDC,
                        rect.left,
                        rect.top,
                        rect.right - rect.left,
                        rect.bottom - rect.top,
                        self.row_paint.dc,
                        0,
                        0,
                        SRCCOPY,
                    );
                }
            }
            return;
        }
        let Some(btn) = self.buttons.get(&id) else {
            return;
        };
        let d = Draw::new(item.hDC, &self.theme);
        let hot = self.hover == id && !disabled;
        let delta = if pressed { 1 } else { 0 };
        d.fill(0, 0, w + 1, h + 1, FACE);
        match btn.kind {
            Toolbar if !pressed && !hot => {}
            Default => {
                d.edge(0, 0, w, h, INK, INK);
                if pressed {
                    d.sunken(1, 1, w - 2, h - 2)
                } else {
                    d.raised(1, 1, w - 2, h - 2)
                }
            }
            _ if pressed => d.sunken(0, 0, w, h),
            _ => d.raised(0, 0, w, h),
        }
        if btn.kind == Caption {
            if matches!(id, EXIT | DIALOG_CLOSE) {
                for i in 0..8 {
                    d.fill(5 + i + delta, 4 + i + delta, 2, 1, INK);
                    d.fill(12 - i + delta, 4 + i + delta, 2, 1, INK);
                }
            } else {
                d.fill(5 + delta, 11 + delta, 9, 2, INK);
            }
            return;
        }
        let size = if btn.kind == Default { 1 } else { 0 };
        let text = if id == DELETE || btn.kind == Toolbar {
            ""
        } else {
            &btn.label
        };
        let tw = if text.is_empty() {
            0
        } else {
            d.width(text, size)
        };
        let iw = if btn.icon.is_empty() {
            0
        } else if tw == 0 {
            16
        } else {
            22
        };
        let x = (w - iw - tw) / 2 + delta;
        if iw > 0 {
            let y = (h - 16) / 2 + delta;
            if disabled && btn.kind == Toolbar {
                art::pixels(btn.icon, |a, b, c| {
                    let luma = (77 * (c >> 16) + 150 * ((c >> 8) & 255) + 29 * (c & 255)) >> 8;
                    let gray = 110 + luma / 2;
                    d.fill(x + a, y + b, 1, 1, gray * 0x010101);
                });
            } else {
                d.sprite(x, y, btn.icon);
            }
        }
        if disabled {
            d.text(x + iw + 1, delta + 1, w - x - iw, h, text, size, WHITE);
        }
        d.text(
            x + iw,
            delta,
            w - x - iw,
            h,
            text,
            size,
            if disabled {
                MID
            } else if hot {
                BLUE
            } else {
                INK
            },
        );
        if focus && btn.kind == Toolbar {
            d.focus(1, 1, w - 2, h - 2);
        } else if focus {
            d.focus(4, 4, w - 8, h - 8);
        }
    }
}
