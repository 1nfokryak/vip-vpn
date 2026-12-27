use super::*;
use clipboard_win::{get_clipboard_string, set_clipboard_string};

pub(super) fn file_dialog(owner: HWND, exe: bool) -> Result<Option<PathBuf>> {
    unsafe {
        let mut buffer = vec![0u16; 32768];
        // Буфер и строки фильтра принадлежат этому вызову GetOpenFileNameW.
        let filters = if exe {
            wide("Приложения Windows\0*.exe\0")
        } else {
            wide("Конфигурация, ключи и QR-коды\0*.vipvpn;*.json;*.txt;*.conf;*.png;*.jpg;*.jpeg;*.bmp;*.webp\0Конфигурация VIP VPN\0*.vipvpn;*.json\0Текст и WireGuard\0*.txt;*.conf\0Изображения\0*.png;*.jpg;*.jpeg;*.bmp;*.webp\0Все файлы\0*.*\0")
        };
        let title = wide(if exe {
            "Выберите приложение"
        } else {
            "Выберите ключи или QR-код"
        });
        let mut dlg = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: owner,
            lpstrFilter: filters.as_ptr(),
            lpstrFile: buffer.as_mut_ptr(),
            nMaxFile: buffer.len() as u32,
            lpstrTitle: title.as_ptr(),
            Flags: OFN_FILEMUSTEXIST
                | OFN_NOCHANGEDIR
                | OFN_PATHMUSTEXIST
                | OFN_DONTADDTORECENT
                | OFN_EXPLORER,
            ..Default::default()
        };
        if GetOpenFileNameW(&mut dlg) == 0 {
            ensure!(
                CommDlgExtendedError() == 0,
                "Не удалось открыть окно выбора файла."
            );
            return Ok(None);
        }
        let n = buffer.iter().position(|&x| x == 0).unwrap_or(buffer.len());
        Ok(Some(std::ffi::OsString::from_wide(&buffer[..n]).into()))
    }
}
pub(super) fn save_config_dialog(owner: HWND) -> Result<Option<PathBuf>> {
    unsafe {
        let mut buffer = vec![0u16; 32768];
        let default_name = wide("vip-config.vipvpn");
        buffer[..default_name.len()].copy_from_slice(&default_name);
        let filters = wide("Конфигурация VIP VPN (*.vipvpn)\0*.vipvpn\0Все файлы\0*.*\0");
        let title = wide("Сохранить настройки и правила (без ключей)");
        let def_ext = wide("vipvpn");
        let mut dlg = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: owner,
            lpstrFilter: filters.as_ptr(),
            lpstrFile: buffer.as_mut_ptr(),
            nMaxFile: buffer.len() as u32,
            lpstrTitle: title.as_ptr(),
            lpstrDefExt: def_ext.as_ptr(),
            Flags: OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT | OFN_EXPLORER,
            ..Default::default()
        };
        if GetSaveFileNameW(&mut dlg) == 0 {
            ensure!(
                CommDlgExtendedError() == 0,
                "Не удалось открыть окно сохранения файла."
            );
            return Ok(None);
        }
        let n = buffer.iter().position(|&x| x == 0).unwrap_or(buffer.len());
        Ok(Some(std::ffi::OsString::from_wide(&buffer[..n]).into()))
    }
}
impl App {
    pub(super) fn prompt(&self, msg: &str) -> bool {
        message(
            self.active_window(),
            msg,
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        ) == IDYES
    }
    fn update_proxy(&self) -> Option<String> {
        (self.online && !self.testing)
            .then(|| format!("http://127.0.0.1:{}", self.state.settings.port))
    }
    pub(super) fn start_update_check(&mut self, manual: bool) {
        if self.update_check.is_some() || self.update_dl.is_some() {
            if manual {
                self.warn("Проверка или загрузка обновления уже выполняется.");
            }
            return;
        }
        let proxy = self.update_proxy();
        let (s, r) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = s.send(crate::update::check(proxy.as_deref()));
        });
        self.update_check = Some((manual, r));
        if manual {
            self.enable(UPDATE, false);
            self.log("Проверка обновлений на GitHub…");
        }
    }
    fn import_bundle(&mut self, path: &std::path::Path, raw: &str) -> Result<()> {
        let bundle = store::Bundle::parse(raw)?;
        let rules_count = bundle.settings.routes.rules.len();
        let profiles_count = bundle.profiles.len();
        let mode = bundle.settings.mode.label();
        let lock_txt = if bundle.settings.network_lock {
            "включена"
        } else {
            "выключена"
        };
        let doh_txt = if bundle.settings.secure_dns {
            "включено"
        } else {
            "выключено"
        };
        let strict_txt = if bundle.settings.strict {
            "строгая"
        } else {
            "обычная"
        };
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "vip-config.vipvpn".into());
        let msg = format!(
            "Применить конфигурацию «{file_name}»?\n\n• Режим: {mode}\n• Правил маршрутизации: {rules_count}\n• Шифрование DNS (DoH): {doh_txt}\n• Блокировка при обрыве: {lock_txt}\n• Проверка ключей: {strict_txt}\n• Профилей (ключей) в файле: {profiles_count}"
        );
        if !self.prompt(&msg) {
            return Ok(());
        }
        let has_profiles = profiles_count > 0;
        let mut next = self.state.clone();
        let added = next.apply_bundle(bundle)?;
        self.change(next)?;
        self.delays.clear();
        self.status = "Отключено".to_owned();
        self.log(&format!(
            "Применена конфигурация: правил — {rules_count}, добавлено профилей — {added}."
        ));
        self.open(Page::Home);
        if has_profiles
            && self.prompt(
                "Конфигурация применена и сохранена в защищённом хранилище Windows.\n\nУдалить исходный файл с ключом с диска?",
            )
        {
            if let Err(err) = std::fs::remove_file(path) {
                self.warn(&format!("Не удалось удалить файл: {err}"));
            } else {
                self.log("Исходный файл конфигурации удалён.");
            }
        }
        Ok(())
    }
    fn warn(&self, msg: &str) {
        message(self.active_window(), msg, MB_OK | MB_ICONWARNING);
    }
    pub(super) fn change(&mut self, mut state: State) -> Result<()> {
        if state.reserve_index().is_none() {
            state.settings.reserve = None;
        }
        state.save()?;
        self.state = state;
        Ok(())
    }
    fn clipboard(&self) -> Result<String> {
        let text = get_clipboard_string()
            .ok()
            .context("Скопируйте ключ или ссылку в буфер обмена.")?;
        ensure!(
            !text.trim().is_empty() && text.len() <= 1048576,
            "Буфер пуст или текст больше 1 МБ."
        );
        Ok(text)
    }
    fn add(&mut self, list: Vec<Profile>) -> Result<()> {
        let mut next = self.state.clone();
        let added = next.merge(list)?;
        self.change(next)?;
        self.status = "Отключено".to_owned();
        self.log(&format!("Добавлено профилей: {added}."));
        self.open(Page::Home);
        if added == 0 {
            message(
                self.hwnd,
                "Такой профиль уже сохранён. Он выбран в списке.",
                MB_ICONINFORMATION,
            );
        }
        Ok(())
    }
    fn save_form(&mut self) -> Result<()> {
        let name = self.value(NAME);
        let key = Form {
            kind: self.index(PROTOCOL),
            host: &self.value(HOST),
            port: &self.value(PORT),
            user: &self.value(USER),
            pass: &self.value(PASS),
            sni: &self.value(SNI),
            security: self.index(SEC),
            public_key: &self.value(PBK),
            short_id: &self.value(SID),
            vision: self.checked(FLOW),
            transport: self.index(TRANSPORT),
            path: &self.value(PATH),
            header: &self.value(HEADER),
        }
        .key()?;
        self.add(vec![Profile::new(&key, &name)?])
    }
    fn submit(&mut self) -> Result<()> {
        match self.page {
            Page::Manual => self.save_form()?,
            Page::Key => {
                let mut profiles = Profile::list(&self.value(RAW))?;
                let name = self.value(NAME);
                if profiles.len() == 1 && !name.trim().is_empty() {
                    profiles[0] = Profile::new(&profiles[0].key, &name)?;
                } else {
                    ensure!(
                        name.trim().is_empty(),
                        "Для списка ключей оставьте имя пустым."
                    );
                }
                self.add(profiles)?;
            }
            Page::Edit => {
                let mut next = self.state.clone();
                let raw = self.value(RAW);
                let key = if raw.trim().is_empty() {
                    &next.profiles[next.selected].key
                } else {
                    &raw
                };
                let p = Profile::new(key, &self.value(NAME))?;
                ensure!(
                    !next
                        .profiles
                        .iter()
                        .enumerate()
                        .any(|(i, x)| i != next.selected && x.key == p.key),
                    "Другой профиль уже содержит этот ключ."
                );
                next.profiles[next.selected] = p;
                self.change(next)?;
                self.delays.remove(&self.state.selected);
                self.status = "Отключено".to_owned();
                self.log("Профиль обновлён.");
                self.open(Page::Home);
            }
            Page::Subscription => {
                let link = self.value(RAW);
                ensure!(
                    link.trim().starts_with("https://"),
                    "Укажите HTTPS-ссылку на подписку."
                );
                let (s, r) = mpsc::channel();
                std::thread::spawn(move || {
                    let _ = s.send(store::subscription(&link));
                });
                self.loading = Some(r);
                for id in [RAW, PASTE, OK, REVEAL] {
                    self.enable(id, false);
                }
                self.invalidate();
            }
            _ => {}
        }
        Ok(())
    }
    fn edit_settings(&self) -> Result<Settings> {
        let reserve = self
            .index(RESERVE)
            .checked_sub(1)
            .and_then(|i| self.state.profiles.get(i));
        if let Some(profile) = reserve {
            Endpoint::parse(&profile.key)?.check_security(true)?;
        }
        let s = Settings {
            port: self
                .value(PORT)
                .trim()
                .parse()
                .ok()
                .context("Проверьте порт прокси.")?,
            mtu: self
                .value(MTU)
                .trim()
                .parse()
                .ok()
                .context("Проверьте MTU.")?,
            dns: self.value(DNS).trim().to_owned(),
            probe: self.value(URL).trim().to_owned(),
            mode: if self.checked(LOCAL) {
                Mode::Local
            } else if self.checked(SYSTEM) {
                Mode::System
            } else {
                Mode::Tun
            },
            tray: self.checked(HIDE),
            retry: self.checked(RETRY),
            auto: self.checked(AUTO),
            reserve: reserve.map(Profile::identity),
            strict: self.checked(STRICT),
            secure_dns: self.checked(SECURE_DNS),
            tls_retry: self.checked(TLS_RETRY),
            network_lock: self.checked(NETWORK_LOCK),
            routes: self
                .draft
                .as_ref()
                .unwrap_or(&self.state.settings)
                .routes
                .clone(),
        };
        s.validate()?;
        Ok(s)
    }
    fn defaults(&self) {
        let s = Settings::default();
        self.set(PORT, &s.port.to_string());
        self.set(MTU, &s.mtu.to_string());
        self.set(DNS, &s.dns);
        self.set(URL, &s.probe);
        for (i, id) in [TUN, SYSTEM, LOCAL].into_iter().enumerate() {
            self.check(id, i == s.mode as usize);
        }
        self.invalidate();
        self.check(RETRY, s.retry);
        self.check(HIDE, s.tray);
        self.check(AUTO, s.auto);
        self.check(STRICT, s.strict);
        self.check(SECURE_DNS, s.secure_dns);
        self.check(TLS_RETRY, s.tls_retry);
        self.check(NETWORK_LOCK, s.network_lock);
        self.send(RESERVE, CB_SETCURSEL, 0, 0);
        self.enable(NETWORK_LOCK, true);
    }
    fn elevate(&self) -> Result<()> {
        let path: Vec<_> = std::env::current_exe()?
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let result = unsafe {
            ShellExecuteW(
                self.hwnd,
                wide("runas").as_ptr(),
                path.as_ptr(),
                wide("--start-tun").as_ptr(),
                null(),
                SW_SHOWNORMAL,
            )
        };
        ensure!(
            result as isize > 32,
            "Запуск с правами администратора отменён. Маршруты не изменены."
        );
        unsafe {
            DestroyWindow(self.hwnd);
        }
        Ok(())
    }
    fn connect(&mut self, test: bool) -> Result<()> {
        if let Some(worker) = &self.worker {
            worker.stop();
            self.stopping = true;
            self.status = "Отключение…".to_owned();
            self.enable(CONNECT, false);
            self.refresh(LIST);
            self.invalidate();
            self.update_tray();
            return Ok(());
        }
        let Some(profile) = self.state.current().cloned() else {
            self.open(Page::Key);
            return Ok(());
        };
        let e = Endpoint::parse(&profile.key)?;
        let settings = self.state.settings.clone();
        e.check_security(settings.strict)?;
        if settings.mode == Mode::Tun && !test && !admin() {
            if self.prompt("Полный VPN изменит маршруты и DNS на время подключения. Сначала отключите другие VPN.\n\nПерезапустить VIP VPN с правами администратора?"){self.elevate()?;}
            return Ok(());
        }
        if let Some(warning) = e.warning {
            if !self.prompt(&format!("{warning}\n\nПродолжить?")) {
                return Ok(());
            }
        }
        if !test
            && settings.mode == Mode::System
            && !self
                .prompt("Применить локальный прокси к приложениям Windows на время подключения?")
        {
            return Ok(());
        }
        self.testing = test;
        self.active_direct = settings.routes.default == crate::routing::Path::Direct;
        self.online = false;
        self.stopping = false;
        self.degraded = false;
        self.status = "Запуск…".into();
        self.traffic = Traffic::default();
        self.delays.remove(&self.state.selected);
        self.log(&format!(
            "{} · {}",
            if test {
                "Проверка HTTPS"
            } else {
                settings.mode.label()
            },
            e.protocol
        ));
        let reserve = self
            .state
            .reserve_index()
            .map(|i| self.state.profiles[i].clone());
        self.worker = Some(Worker::spawn(profile, reserve, settings, test));
        self.open(Page::Home);
        self.update_tray();
        Ok(())
    }
    fn quit(&mut self) {
        if self.busy() && !self.testing && !self.prompt("Отключить соединение и выйти из VIP VPN?")
        {
            return;
        }
        if self.tray {
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &self.tray_data());
            }
            self.tray = false;
        }
        if let Some(worker) = self.worker.take() {
            drop(worker);
        }
        unsafe {
            DestroyWindow(self.hwnd);
        }
    }
    fn command(&mut self, id: usize, code: u32) -> Result<()> {
        if id == EXIT {
            self.quit();
            return Ok(());
        }
        if id == MINIMIZE || id == TRAY {
            if id == TRAY || self.state.settings.tray {
                self.hide();
            } else {
                unsafe {
                    ShowWindow(self.hwnd, SW_MINIMIZE);
                }
            }
            return Ok(());
        }
        if self.page == Page::Routes {
            return self.route_action(id, code);
        }
        if matches!(id, CANCEL | DIALOG_CLOSE | 2) {
            self.draft = None;
            self.close_dialog();
            return Ok(());
        }
        if self.loading.is_some() {
            return Ok(());
        }
        if self.busy()
            && !matches!(
                id,
                LOG | PREFS | ABOUT | CONNECT | COPY | CLEAR | ROUTES | UPDATE | EXPORT_CFG
            )
        {
            return Ok(());
        }
        match id {
            LOG => self.open(Page::Log),
            PREFS => {
                self.draft = Some(self.state.settings.clone());
                self.open(Page::Settings);
            }
            ROUTES => {
                if self.page == Page::Settings {
                    self.draft = if self.busy() {
                        None
                    } else {
                        Some(self.edit_settings()?)
                    };
                    self.close_dialog();
                } else {
                    self.draft = None;
                }
                self.editor.policy = self
                    .draft
                    .as_ref()
                    .unwrap_or(&self.state.settings)
                    .routes
                    .clone();
                self.open(Page::Routes);
            }
            ABOUT => self.open(Page::About),
            IMPORT | ADD => {
                self.open(Page::Key);
                if id == IMPORT {
                    if let Ok(clip) = self.clipboard() {
                        if clip.contains("://")
                            || clip.to_ascii_lowercase().contains("[interface]")
                            || Profile::list(&clip).is_ok()
                        {
                            self.set(RAW, &clip);
                        }
                    }
                }
            }
            PICK | BROWSE => {
                if let Some(path) = file_dialog(self.active_window(), false)? {
                    let text = store::read_file(&path)?;
                    if store::Bundle::is_bundle_text(&text) {
                        self.import_bundle(&path, &text)?;
                        return Ok(());
                    }
                    if id == PICK {
                        self.open(Page::Key);
                        if text.trim().to_ascii_lowercase().starts_with("[interface]") {
                            if let Some(n) = path.file_stem() {
                                self.set(NAME, &n.to_string_lossy());
                            }
                        }
                    }
                    self.set(RAW, &text);
                }
            }
            EXPORT_CFG => {
                let settings = if self.busy() {
                    self.state.settings.clone()
                } else {
                    self.edit_settings()?
                };
                let json = store::Bundle::export_settings(&settings)?;
                if let Some(path) = save_config_dialog(self.active_window())? {
                    std::fs::write(&path, json.as_bytes())
                        .context("Не удалось записать файл конфигурации.")?;
                    self.log("Настройки и правила экспортированы (без ключей).");
                    message(
                        self.active_window(),
                        "Настройки и правила сохранены (без ключей).",
                        MB_ICONINFORMATION,
                    );
                }
            }
            UPDATE => self.start_update_check(true),
            SUBSCRIBE => self.open(Page::Subscription),
            PASTE => {
                self.set(RAW, &self.clipboard()?);
                self.focus(RAW);
            }
            REVEAL => {
                if self.page == Page::Edit {
                    if self.value(RAW).trim().is_empty()
                        || self.prompt("Заменить введённый текст текущим ключом?")
                    {
                        if let Some(p) = self.state.current() {
                            self.set(RAW, &p.key.replace("\r\n", "\n").replace('\n', "\r\n"));
                        }
                    }
                } else {
                    let id = if self.page == Page::Manual { PASS } else { RAW };
                    self.send(
                        id,
                        Controls::EM_SETPASSWORDCHAR,
                        if self.checked(REVEAL) { 0 } else { 42 },
                        0,
                    );
                    self.refresh(id);
                }
            }
            MANUAL => self.open(Page::Manual),
            PROTOCOL | SEC | TRANSPORT if code == CBN_SELCHANGE => {
                self.manual_fields(id == PROTOCOL)
            }
            EDIT if self.state.current().is_some() => self.open(Page::Edit),
            DELETE if self.state.current().is_some() => {
                if self.prompt("Удалить выбранный профиль и его ключ из VIP VPN?")
                {
                    let mut next = self.state.clone();
                    next.profiles.remove(next.selected);
                    next.selected = next.selected.min(next.profiles.len().saturating_sub(1));
                    self.change(next)?;
                    self.delays.clear();
                    self.status = "Отключено".to_owned();
                    self.log("Профиль удалён.");
                    self.build();
                }
            }
            LIST if code == LBN_SELCHANGE || code == LBN_DBLCLK => {
                let i = self.send(LIST, LB_GETCURSEL, 0, 0) as usize;
                if i < self.state.profiles.len() {
                    if self.state.selected != i {
                        let mut next = self.state.clone();
                        next.selected = i;
                        self.change(next)?;
                        self.status = "Отключено".to_owned();
                    }
                    self.invalidate();
                    self.refresh(LIST);
                    if code == LBN_DBLCLK {
                        self.connect(false)?;
                    }
                }
            }
            TUN | SYSTEM | LOCAL => {
                self.enable(NETWORK_LOCK, self.checked(TUN));
                self.invalidate();
            }
            CONNECT | TEST if self.state.current().is_some() => self.connect(id == TEST)?,
            COPY => {
                set_clipboard_string(&self.logs.join("\r\n"))
                    .ok()
                    .context("Не удалось скопировать журнал.")?;
                self.log("Журнал скопирован.");
            }
            CLEAR => {
                self.logs.clear();
                self.show_logs();
            }
            DEFAULTS => self.defaults(),
            APPLY => {
                let mut next = self.state.clone();
                next.settings = self.edit_settings()?;
                if next.settings.network_lock && next.settings.mode == Mode::Tun
                    && (!self.state.settings.network_lock || self.state.settings.mode != Mode::Tun)
                    && !self.prompt("После запуска TUN временный фильтр Windows заблокирует выход приложений мимо VPN, в том числе в локальную сеть. Прямые правила внутри VIP VPN продолжат работать. При сбое ядра нажмите «Отключить», чтобы снять блокировку. При выходе из клиента фильтр снимается.\n\nВключить эту функцию при следующем подключении TUN?") {
                    return Ok(());
                }
                self.change(next)?;
                self.draft = None;
                self.delays.clear();
                self.status = "Отключено".to_owned();
                self.log("Настройки сохранены.");
                self.open(Page::Home);
            }
            OK | 1 => self.submit()?,
            _ => {}
        }
        Ok(())
    }
    pub(super) fn handle(&mut self, id: usize, code: u32) {
        if id != LIST
            && !matches!(
                id,
                PROTOCOL | SEC | TRANSPORT | RULE_LIST | RULE_PROCESS | ROUTE_DEFAULT | RULE_SEARCH
            )
            && code != 0
        {
            return;
        }
        if let Err(e) = self.command(id, code) {
            if id == LIST {
                self.build();
            }
            self.warn(&e.to_string());
        }
    }

    fn on_event(&mut self, event: Event) {
        if self.stopping && !matches!(event, Event::End(_)) {
            return;
        }
        match event {
            Event::Stage(msg) => {
                self.status = msg.to_owned();
                self.log(msg);
                if msg.starts_with("Переподключение") {
                    self.online = false;
                    self.degraded = false;
                    self.traffic = Traffic::default();
                }
            }
            Event::Verified(ms) => {
                self.delays.insert(self.state.selected, ms);
                self.log(&format!("Проверка HTTPS прошла за {ms} мс."));
            }
            Event::Latency(ms) => {
                if let Some(i) = self.active_server {
                    self.delays.insert(i, ms);
                    self.refresh(LIST);
                }
                return;
            }
            Event::Online { ms, reserve, retry } => {
                self.online = true;
                self.degraded = false;
                let i = if reserve {
                    self.state.reserve_index().unwrap_or(self.state.selected)
                } else {
                    self.state.selected
                };
                self.active_server = Some(i);
                self.send(LIST, LB_SETCURSEL, i, 0);
                self.status = if reserve {
                    "На резерве"
                } else if self.active_direct {
                    "VPN по списку"
                } else {
                    "Подключено"
                }
                .to_owned();
                self.traffic.start.get_or_insert_with(Instant::now);
                self.delays.insert(i, ms);
                if reserve {
                    self.log("Выбран доверенный резервный сервер.");
                }
                if let Some(msg) = retry {
                    self.log(msg);
                }
                self.log(&format!("Подключено. Ответ HTTPS за {ms} мс."));
                self.refresh(LIST);
            }
            Event::Traffic(down, up) => {
                self.traffic.update(down, up);
                if self.page == Page::Log && !self.tray {
                    self.invalidate();
                }
                return;
            }
            Event::Alert(err) => {
                if let Some(i) = self.active_server {
                    self.delays.remove(&i);
                }
                self.degraded = true;
                self.status = "Нет ответа".to_owned();
                self.log(&err);
            }
            Event::Locked(err) => {
                self.degraded = true;
                self.online = false;
                self.status = "Сеть закрыта".into();
                self.log(&err);
                self.log("Сеть заблокирована до нажатия «Отключить» или выхода из VIP VPN.");
                if self.tray {
                    self.show();
                }
                self.warn("VPN остановлен. Защита блокирует выход в сеть. Чтобы снять блокировку, нажмите «Отключить» или закройте VIP VPN. Подробности в журнале.");
            }
            Event::End(error) => {
                self.worker.take();
                self.active_server = None;
                self.online = false;
                self.degraded = false;
                self.status = if error.is_some() {
                    "Ошибка соединения".into()
                } else if self.testing && !self.stopping {
                    "Проверка пройдена".into()
                } else {
                    "Отключено".into()
                };
                self.stopping = false;
                self.testing = false;
                if let Some(err) = &error {
                    self.log(err);
                } else if self.status == "Отключено" {
                    self.log("Отключено.");
                }
                self.traffic = Traffic::default();
                if self.tray {
                    self.show();
                }
                self.build();
                if self.page == Page::Settings {
                    self.enable_settings();
                }
                self.invalidate();
                self.update_tray();
                if let Some(err) = error {
                    self.warn(&err);
                }
                return;
            }
        }
        self.update_tray();
        self.refresh(LIST);
        if !self.tray {
            self.invalidate();
        }
    }
    pub(super) fn tick(&mut self) {
        if !self.busy() && self.loading.is_none() {
            if let Some(path) = self.pending_bundle.take() {
                match store::read_file(&path) {
                    Ok(text) => {
                        if let Err(err) = self.import_bundle(&path, &text) {
                            self.warn(&err.to_string());
                        }
                    }
                    Err(err) => self.warn(&format!("Не удалось прочитать конфигурацию: {err}")),
                }
            }
        }
        if let Some((manual, recv)) = &self.update_check {
            let manual = *manual;
            let result = match recv.try_recv() {
                Ok(r) => Some(r),
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err(anyhow!("Проверка обновлений прервана.")))
                }
                _ => None,
            };
            if let Some(r) = result {
                self.update_check = None;
                self.enable(UPDATE, true);
                match r {
                    Ok(crate::update::CheckResult::UpToDate(ver)) => {
                        if manual {
                            message(
                                self.active_window(),
                                &format!("Установлена последняя версия VIP VPN ({ver})."),
                                MB_ICONINFORMATION,
                            );
                        }
                    }
                    Ok(crate::update::CheckResult::Available(release)) => {
                        let ver = release.version.clone();
                        self.log(&format!("Доступно обновление VIP VPN {ver}."));
                        let msg = format!(
                            "Доступна новая версия VIP VPN ({ver}).\n\nСкачать, проверить SHA-256 и установить обновление с перезапуском?"
                        );
                        if self.prompt(&msg) {
                            let proxy = self.update_proxy();
                            let (s, dl_r) = mpsc::channel();
                            std::thread::spawn(move || {
                                let _ = s.send(crate::update::download_verified(
                                    &release,
                                    proxy.as_deref(),
                                ));
                            });
                            self.update_dl = Some((ver, dl_r));
                            self.enable(UPDATE, false);
                            self.log("Загрузка обновления…");
                        }
                    }
                    Err(err) => {
                        if manual {
                            self.warn(&err.to_string());
                        }
                    }
                }
            }
        }
        if let Some((ver, recv)) = &self.update_dl {
            let ver = ver.clone();
            let result = match recv.try_recv() {
                Ok(r) => Some(r),
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err(anyhow!("Загрузка обновления прервана.")))
                }
                _ => None,
            };
            if let Some(r) = result {
                self.update_dl = None;
                self.enable(UPDATE, true);
                match r {
                    Ok(staged) => {
                        self.log(&format!(
                            "Обновление {ver} проверено (SHA-256). Перезапуск…"
                        ));
                        if self.busy() {
                            if let Some(w) = self.worker.take() {
                                drop(w);
                            }
                        }
                        if self.tray {
                            unsafe {
                                Shell_NotifyIconW(NIM_DELETE, &self.tray_data());
                            }
                            self.tray = false;
                        }
                        match crate::update::swap_and_relaunch(&staged) {
                            Ok(()) => unsafe {
                                DestroyWindow(self.hwnd);
                            },
                            Err(err) => {
                                self.warn(&format!("Не удалось установить обновление: {err:#}"));
                            }
                        }
                        return;
                    }
                    Err(err) => self.warn(&format!("Ошибка загрузки обновления: {err:#}")),
                }
            }
        }
        if !self.tray && unsafe { IsIconic(self.hwnd) == 0 } {
            self.hover();
            // Анимации остаются в главном окне даже при открытом диалоге.
            // Обе области заданы в координатах его клиентской части.
            unsafe {
                InvalidateRect(self.hwnd, &rc(12, BANNER + 2, PANEL_W - 4, BANNER_H - 4), 0);
                if self.state.profiles.len() <= 4 {
                    let y = PANEL
                        + if self.state.profiles.is_empty() {
                            84
                        } else {
                            203
                        };
                    InvalidateRect(self.hwnd, &rc((W - 67) / 2, y, 67, 50), 0);
                }
                InvalidateRect(self.hwnd, &rc((W - 183) / 2, PANEL + 278, 183, 31), 0);
            }
            if self.burning() {
                self.refresh(LIST);
            }
        }
        if let Some(recv) = &self.loading {
            let result = match recv.try_recv() {
                Ok(r) => Some(r),
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err(anyhow!("Прерван импорт подписки.")))
                }
                _ => None,
            };
            if let Some(r) = result {
                self.loading = None;
                if let Err(err) = r.and_then(|list| self.add(list)) {
                    for id in [RAW, PASTE, OK, REVEAL] {
                        self.enable(id, true);
                    }
                    self.invalidate();
                    self.warn(&err.to_string());
                }
            }
        }
        while let Some(w) = &self.worker {
            let e = match w.recv.try_recv() {
                Ok(e) => e,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    Event::End(Some("Сетевой процесс остановился.".into()))
                }
            };
            self.on_event(e);
        }
        if self.page == Page::Log
            && self.online
            && !self.tray
            && self.last_poll.elapsed().as_secs() >= 1
        {
            self.last_poll = Instant::now();
            self.invalidate();
        }
    }
}
