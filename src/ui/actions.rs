use super::*;
use clipboard_win::{get_clipboard_string, set_clipboard_string};

fn update_route(
    busy: bool,
    app_proxy: Option<&str>,
    busy_msg: &str,
) -> Result<Option<Zeroizing<String>>> {
    if !busy {
        return Ok(None);
    }
    let proxy = app_proxy
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context(busy_msg.to_owned())?;
    Ok(Some(Zeroizing::new(proxy.to_owned())))
}

fn sanitize_display_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut truncated = false;
    for ch in raw.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
        {
            continue;
        }
        if out.chars().count() >= max_chars {
            truncated = true;
            break;
        }
        out.push(ch);
    }
    if truncated {
        out.push('…');
    }
    out
}

fn format_bundle_confirmation(
    file_name: &str,
    bundle_profiles: &[Profile],
    next: &State,
) -> String {
    let safe_name = sanitize_display_text(file_name, 64);
    let safe_name = if safe_name.is_empty() {
        "vip-config.vipvpn".to_owned()
    } else {
        safe_name
    };
    let profiles_count = bundle_profiles.len();
    let rules_count = next.settings.routes.rules.len();
    let default_path = next.settings.routes.default.label();
    let direct_rules: Vec<String> = next
        .settings
        .routes
        .rules
        .iter()
        .filter(|r| r.path == crate::routing::Path::Direct)
        .map(|r| sanitize_display_text(&r.target.display(), 48))
        .collect();
    let direct = direct_rules.len();
    let direct_preview = if direct == 0 {
        String::new()
    } else {
        let mut shown: Vec<&str> = direct_rules.iter().take(5).map(String::as_str).collect();
        let extra = direct.saturating_sub(shown.len());
        let joined = if extra > 0 {
            shown.push("…");
            format!("{} (ещё {extra})", shown.join(", "))
        } else {
            shown.join(", ")
        };
        format!("\n  Прямые правила: {joined}")
    };
    let profiles_preview = if profiles_count == 0 {
        String::new()
    } else {
        let items: Vec<String> = bundle_profiles
            .iter()
            .take(5)
            .map(|p| {
                let proto = Endpoint::parse(&p.key).map(|e| e.protocol).unwrap_or("?");
                let name = sanitize_display_text(&p.name, 40);
                format!("{name} ({proto})")
            })
            .collect();
        let extra = profiles_count.saturating_sub(items.len());
        let suffix = if extra > 0 {
            format!(", … (ещё {extra})")
        } else {
            String::new()
        };
        format!("\n  Список: {}{suffix}", items.join(", "))
    };
    let mode = next.settings.mode.label();
    let auto = if next.settings.auto { "да" } else { "нет" };
    let lock_txt = if next.settings.network_lock && next.settings.mode == Mode::Tun {
        "включена"
    } else {
        "выключена"
    };
    let doh_txt = if next.settings.secure_dns {
        "включено"
    } else {
        "выключено"
    };
    let quic_txt = if next.settings.block_quic {
        "включена"
    } else {
        "выключена"
    };
    let strict_txt = if next.settings.strict {
        "строгая"
    } else {
        "обычная"
    };
    let dns = sanitize_display_text(&next.settings.dns, 45);
    let probe = sanitize_display_text(&next.settings.probe, 80);
    let port = next.settings.port;
    format!(
        "Применить конфигурацию «{safe_name}»?\n\n• Режим — {mode}\n• Порт — {port}\n• DNS — {dns}\n• Проверка HTTPS — {probe}\n• Основной маршрут — {default_path}\n• Новых правил взамен текущих — {rules_count}, из них напрямую — {direct}{direct_preview}\n• Шифрование DNS (DoH) — {doh_txt}\n• Блокировка QUIC (UDP 443) — {quic_txt}\n• Блокировка при обрыве — {lock_txt}\n• Проверка ключей — {strict_txt}\n• Автоподключение при запуске — {auto}\n• Профилей в файле — {profiles_count}{profiles_preview}"
    )
}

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
    fn pinned_proxy(&self, busy_msg: &str) -> Result<Option<Zeroizing<String>>> {
        let active_proxy = if self.testing {
            None
        } else {
            self.app_proxy.as_deref().map(String::as_str)
        };
        update_route(self.busy(), active_proxy, busy_msg)
    }
    fn update_route(&self) -> Result<Option<Zeroizing<String>>> {
        self.pinned_proxy("Проверка обновлений приостановлена до восстановления VPN.")
    }
    fn sync_update_button(&mut self) {
        if self.page != Page::About {
            return;
        }
        let label = if self.staged_update.is_some() {
            "Установить"
        } else {
            "Обновления"
        };
        if let Some(btn) = self.buttons.get_mut(&UPDATE) {
            btn.label = label.to_owned();
        }
        self.enable(
            UPDATE,
            self.update_check.is_none()
                && self.update_dl.is_none()
                && self.update_install.is_none(),
        );
        self.refresh(UPDATE);
        self.invalidate_dialog();
    }
    fn install_update(&mut self, version: String, staged: crate::update::StagedUpdate) {
        if self.update_install.is_some() {
            if staged.exists() {
                self.staged_update = Some((version, staged));
            }
            return;
        }
        if self.busy() {
            self.staged_update = Some((version, staged));
            self.sync_update_button();
            self.warn("Установка возможна только после отключения VPN.");
            return;
        }
        if self.page != Page::Update {
            if !self.dialog.is_null() {
                self.close_dialog();
            }
            self.open(Page::Update);
        }
        self.status = "Проверка и установка обновления…".to_owned();
        self.log("Проверка и установка обновления…");
        self.enable(CANCEL, false);
        self.invalidate_dialog();
        self.update_tray();
        let (s, r) = mpsc::channel();
        // Освобождаем Win32-мьютекс строго в главном потоке (владельце),
        // чтобы ReleaseMutex не завершался с ERROR_NOT_OWNER в фоновом потоке.
        super::release_instance_lock();
        std::thread::spawn(move || {
            let res = crate::update::swap_and_relaunch_with(&staged, || {});
            let msg = match res {
                Ok(()) => Ok(()),
                Err(err) => Err((format!("{err:#}"), Some(staged))),
            };
            let _ = s.send(msg);
        });
        self.update_install = Some(UpdateInstall { version, result: r });
        self.sync_update_button();
    }
    fn cancel_update(&mut self) {
        if self.update_install.is_some() {
            return;
        }
        if let Some(dl) = self.update_dl.take() {
            dl.control.cancel();
            self.log("Загрузка обновления отменена.");
        }
        if let Some(check) = self.update_check.take() {
            check.cancelled.store(true, Ordering::Relaxed);
            self.log("Проверка обновлений отменена.");
        }
        self.update_offer = None;
        if self.page == Page::Update {
            self.close_dialog();
        }
        self.sync_update_button();
    }
    #[cfg(debug_assertions)]
    fn start_qa_update_preview(&mut self) {
        if self.update_check.is_some() || self.update_dl.is_some() || self.update_install.is_some()
        {
            return;
        }
        let total = 48u64 * 1024 * 1024;
        let ctrl = Arc::new(crate::update::DownloadControl::new(total));
        let bg = Arc::clone(&ctrl);
        let (s, dl_r) = mpsc::channel();
        std::thread::spawn(move || {
            let _keep = s;
            bg.set_stage(crate::update::DownloadStage::CheckingSha);
            for _ in 0..10 {
                if bg.is_cancelled() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            bg.set_stage(crate::update::DownloadStage::Downloading);
            let chunk: u64 = 32 * 1024;
            let mut done: u64 = 0;
            // Примерно 1700 КБ/с (32 КБ каждые ~18 мс).
            while done < total {
                if bg.is_cancelled() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(18));
                done = (done + chunk).min(total);
                bg.set_downloaded(done);
            }
            bg.set_stage(crate::update::DownloadStage::Verifying);
            for _ in 0..20 {
                if bg.is_cancelled() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        });
        if self.page != Page::Update {
            if !self.dialog.is_null() {
                self.close_dialog();
            }
            self.open(Page::Update);
        }
        self.update_dl = Some(UpdateDownload {
            version: "1.4.0".to_owned(),
            defer_install: true,
            via_vpn: true,
            control: ctrl,
            tracker: ProgressTracker::new(total),
            result: dl_r,
        });
        self.invalidate_dialog();
        self.log("Запущен предпросмотр окна загрузки обновления.");
    }
    fn spawn_update_check(&mut self, manual: bool, proxy: Option<Zeroizing<String>>) {
        if self.update_check.is_some() || self.update_dl.is_some() || self.update_install.is_some()
        {
            if manual {
                self.warn("Проверка или загрузка обновления уже выполняется.");
            }
            return;
        }
        if self.update_route().ok().as_ref() != Some(&proxy) {
            if manual {
                self.warn("Состояние подключения изменилось. Повторите проверку обновлений.");
            }
            return;
        }
        self.check_after_connect = false;
        let via_vpn = proxy.is_some();
        let cancelled = Arc::new(AtomicBool::new(false));
        let (s, r) = mpsc::channel();
        let request_proxy = proxy.clone();
        std::thread::spawn(move || {
            let _ = s.send(crate::update::check(
                request_proxy.as_deref().map(String::as_str),
            ));
        });
        self.update_check = Some(UpdateCheck {
            manual,
            proxy,
            via_vpn,
            cancelled,
            result: r,
        });
        if manual {
            if !self.dialog.is_null() && self.page != Page::Update {
                self.close_dialog();
            }
            if self.page != Page::Update {
                self.open(Page::Update);
            }
            self.invalidate_dialog();
            self.log("Проверка обновлений на GitHub…");
        }
        self.sync_update_button();
    }
    fn begin_update_download(
        &mut self,
        release: crate::update::Release,
        proxy: Option<Zeroizing<String>>,
    ) {
        if self.update_dl.is_some() || self.update_install.is_some() {
            return;
        }
        let ver = release.version.clone();
        let size = release.size();
        if self.page != Page::Update {
            if !self.dialog.is_null() {
                self.close_dialog();
            }
            self.open(Page::Update);
        }
        let via_vpn = proxy.is_some();
        let control = Arc::new(crate::update::DownloadControl::new(size));
        let bg_ctrl = Arc::clone(&control);
        let (s, dl_r) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = s.send(crate::update::download_verified_with_progress(
                &release,
                proxy.as_deref().map(String::as_str),
                Some(&bg_ctrl),
            ));
        });
        self.update_dl = Some(UpdateDownload {
            version: ver,
            defer_install: self.busy(),
            via_vpn,
            control,
            tracker: ProgressTracker::new(size),
            result: dl_r,
        });
        self.sync_update_button();
        self.invalidate_dialog();
        self.log("Загрузка обновления…");
    }
    fn prompt_update_release(
        &mut self,
        release: crate::update::Release,
        proxy: Option<Zeroizing<String>>,
    ) {
        let ver = release.version.clone();
        let size = release.size();
        if self.page == Page::Update {
            self.update_offer = Some((ver.clone(), size));
            self.invalidate_dialog();
        }
        let action = if self.busy() {
            "Скачать и проверить обновление без разрыва связи? Установить его можно после отключения VPN через «Обновления»."
        } else {
            "Скачать, проверить SHA-256 и установить обновление с перезапуском?"
        };
        let msg = format!(
            "Доступна новая версия VIP VPN ({ver}, {:.2} МБ).\n\n{action}",
            size as f64 / (1024.0 * 1024.0)
        );
        self.queue_prompt_or(
            &msg,
            move |a| {
                a.update_offer = None;
                let current_proxy = match a.update_route() {
                    Ok(p) => p,
                    Err(e) => {
                        if a.page == Page::Update {
                            a.close_dialog();
                        }
                        a.warn(&e.to_string());
                        return;
                    }
                };
                if proxy.is_some() && current_proxy.is_none() {
                    let confirm_ver = release.version.clone();
                    a.queue_prompt_or(
                        &format!(
                            "VPN отключён. Скачать обновление VIP VPN ({confirm_ver}) напрямую через текущее подключение Windows?"
                        ),
                        move |a| {
                            let fresh_proxy = match a.update_route() {
                                Ok(p) => p,
                                Err(e) => {
                                    if a.page == Page::Update {
                                        a.close_dialog();
                                    }
                                    a.warn(&e.to_string());
                                    return;
                                }
                            };
                            a.begin_update_download(release, fresh_proxy);
                        },
                        |a| {
                            if a.page == Page::Update {
                                a.close_dialog();
                            }
                        },
                    );
                    return;
                }
                a.begin_update_download(release, current_proxy);
            },
            |a| {
                a.update_offer = None;
                if a.page == Page::Update {
                    a.close_dialog();
                }
            },
        );
    }
    pub(super) fn start_update_check(&mut self, manual: bool) {
        #[cfg(debug_assertions)]
        if manual && std::env::var("VIP_VPN_QA_UPDATE_PREVIEW").is_ok_and(|v| v == "1") {
            self.start_qa_update_preview();
            return;
        }
        if let Some((version, exists)) = self
            .staged_update
            .as_ref()
            .map(|(v, s)| (v.clone(), s.exists()))
        {
            if !exists {
                self.staged_update = None;
                self.sync_update_button();
                if manual {
                    self.warn("Временный файл обновления не найден. Повторите проверку.");
                }
                return;
            }
            if self.busy() {
                if manual {
                    self.warn(
                        "Обновление готово. После отключения VPN нажмите «Обновления» ещё раз.",
                    );
                }
            } else if manual {
                self.queue_prompt(
                    &format!(
                        "Обновление {version} уже загружено. Установить и перезапустить VIP VPN?"
                    ),
                    |a| {
                        if let Some((ver, staged)) = a.staged_update.take() {
                            a.install_update(ver, staged);
                        }
                    },
                );
            }
            return;
        }
        if self.update_check.is_some() || self.update_dl.is_some() || self.update_install.is_some()
        {
            if manual {
                self.warn("Проверка или загрузка обновления уже выполняется.");
            }
            return;
        }
        let proxy = match self.update_route() {
            Ok(route) => route,
            Err(e) => {
                if manual {
                    self.warn(&e.to_string());
                }
                return;
            }
        };
        if proxy.is_none() {
            if !manual {
                return;
            }
            self.queue_prompt(
                "VPN отключён. Проверить обновления на GitHub через текущее подключение Windows?",
                |a| a.spawn_update_check(true, None),
            );
            return;
        }
        self.spawn_update_check(manual, proxy);
    }
    fn import_bundle(&mut self, path: &std::path::Path, raw: &str) -> Result<()> {
        let bundle = store::Bundle::parse(raw)?;
        let bundle_profiles = bundle.profiles.clone();
        let profiles_count = bundle_profiles.len();
        let mut next = self.state.clone();
        let added = next.apply_bundle(bundle)?;
        let rules_count = next.settings.routes.rules.len();
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "vip-config.vipvpn".into());
        let msg = format_bundle_confirmation(&file_name, &bundle_profiles, &next);
        let path_owned = path.to_path_buf();
        let has_profiles = profiles_count > 0;
        self.queue_prompt(&msg, move |a| {
            if a.busy() {
                a.warn("Отключите VPN перед применением конфигурации.");
                return;
            }
            if let Err(err) = a.change(next) {
                a.warn(&err.to_string());
                return;
            }
            a.delays.clear();
            a.status = "Отключено".to_owned();
            a.log(&format!(
                "Применена конфигурация: правил — {rules_count}, добавлено профилей — {added}."
            ));
            a.open(Page::Home);
            if has_profiles {
                a.queue_prompt(
                    "Конфигурация применена и сохранена в защищённом хранилище Windows.\n\nУдалить исходный файл с ключом с диска?",
                    move |a| {
                        if let Err(err) = std::fs::remove_file(&path_owned) {
                            a.warn(&format!("Не удалось удалить файл: {err}"));
                        } else {
                            a.log("Исходный файл конфигурации удалён.");
                        }
                    },
                );
            }
        });
        Ok(())
    }
    pub(super) fn warn(&mut self, msg: &str) {
        self.queue_message(self.active_window(), msg, MB_OK | MB_ICONWARNING);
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
        let prev_selected = self.state.selected;
        let added = next.merge(list)?;
        if self.busy() && !self.state.profiles.is_empty() {
            next.selected = prev_selected.min(next.profiles.len().saturating_sub(1));
        }
        self.change(next)?;
        if !self.busy() {
            self.status = "Отключено".to_owned();
        }
        self.log(&format!("Добавлено профилей: {added}."));
        self.open(Page::Home);
        if added == 0 {
            self.queue_message(
                self.hwnd,
                "Такой профиль уже сохранён. Он выбран в списке.",
                MB_ICONINFORMATION,
            );
        }
        Ok(())
    }
    fn start_subscription(&mut self, link: String, proxy: Option<Zeroizing<String>>) {
        if self
            .pinned_proxy("Загрузка подписки приостановлена до восстановления VPN.")
            .ok()
            .as_ref()
            != Some(&proxy)
        {
            self.warn("Состояние подключения изменилось. Повторите загрузку подписки.");
            return;
        }
        let (s, r) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = s.send(store::subscription(
                &link,
                proxy.as_deref().map(String::as_str),
            ));
        });
        self.loading = Some(r);
        for id in [RAW, PASTE, OK, REVEAL] {
            self.enable(id, false);
        }
        self.invalidate_dialog();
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
                let link = self.value(RAW).trim().to_owned();
                let url = url::Url::parse(&link)
                    .ok()
                    .context("Укажите HTTPS-ссылку на подписку.")?;
                ensure!(
                    url.scheme() == "https"
                        && url.has_host()
                        && url.username().is_empty()
                        && url.password().is_none(),
                    "Подписка требует HTTPS без логина и пароля."
                );
                let proxy =
                    self.pinned_proxy("Загрузка подписки приостановлена до восстановления VPN.")?;
                if proxy.is_none() {
                    self.queue_prompt(
                        "VPN отключён. Скачать подписку через текущее подключение Windows?",
                        move |a| a.start_subscription(link, None),
                    );
                } else {
                    self.start_subscription(link, proxy);
                }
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
            bridge: self.state.settings.bridge,
            strict: self.checked(STRICT),
            secure_dns: self.checked(SECURE_DNS),
            block_quic: self.checked(BLOCK_QUIC),
            tls_retry: self.checked(TLS_RETRY),
            network_lock: self.checked(NETWORK_LOCK),
            routes: self
                .draft
                .as_ref()
                .unwrap_or(&self.state.settings)
                .routes
                .clone(),
            auto_pause: self.state.settings.auto_pause,
            auto_pause_packages: self.state.settings.auto_pause_packages.clone(),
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
        self.check(BLOCK_QUIC, s.block_quic);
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
    fn start_worker(&mut self, test: bool) -> Result<()> {
        if self.busy() {
            return Ok(());
        }
        let Some(profile) = self.state.current().cloned() else {
            self.open(Page::Key);
            return Ok(());
        };
        let e = Endpoint::parse(&profile.key)?;
        let settings = self.state.settings.clone();
        e.check_security(settings.strict)?;
        self.testing = test;
        self.active_direct = settings.routes.default == crate::routing::Path::Direct;
        self.active_reserve = false;
        self.active_server = None;
        self.app_proxy = None;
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
    fn connect_after_warning(&mut self, test: bool) -> Result<()> {
        if !test && self.state.settings.mode == Mode::System {
            self.queue_prompt(
                "Применить локальный прокси к приложениям Windows на время подключения?",
                move |a| {
                    if let Err(err) = a.start_worker(test) {
                        a.warn(&err.to_string());
                    }
                },
            );
            return Ok(());
        }
        self.start_worker(test)
    }
    fn connect(&mut self, test: bool) -> Result<()> {
        if let Some(worker) = &self.worker {
            worker.stop();
            self.app_proxy = None;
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
            self.queue_prompt(
                "Полный VPN изменит маршруты и DNS на время подключения. Сначала отключите другие VPN.\n\nПерезапустить VIP VPN с правами администратора?",
                |a| {
                    if let Err(err) = a.elevate() {
                        a.warn(&err.to_string());
                    }
                },
            );
            return Ok(());
        }
        if let Some(warning) = e.warning {
            self.queue_prompt(&format!("{warning}\n\nПродолжить?"), move |a| {
                if let Err(err) = a.connect_after_warning(test) {
                    a.warn(&err.to_string());
                }
            });
            return Ok(());
        }
        self.connect_after_warning(test)
    }
    fn force_quit(&mut self) {
        if self.update_install.is_some() {
            return;
        }
        if self.tray {
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &self.tray_data());
            }
            self.tray = false;
        }
        self.app_proxy = None;
        if let Some(worker) = self.worker.take() {
            drop(worker);
        }
        unsafe {
            DestroyWindow(self.hwnd);
        }
    }
    fn quit(&mut self) {
        if self.busy() && !self.testing {
            self.queue_prompt(
                "Отключить соединение и выйти из VIP VPN?",
                |a| {
                    a.force_quit();
                },
            );
            return;
        }
        self.force_quit();
    }
    fn apply_settings(&mut self, next: State) {
        if let Err(err) = self.change(next) {
            self.warn(&err.to_string());
            return;
        }
        self.draft = None;
        self.delays.clear();
        self.status = "Отключено".to_owned();
        self.log("Настройки сохранены.");
        self.open(Page::Home);
    }
    fn command(&mut self, id: usize, code: u32) -> Result<()> {
        if id == EXIT {
            if self.update_install.is_some() {
                self.log("Идёт установка обновления. Дождитесь завершения перезапуска.");
                return Ok(());
            }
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
            if self.page == Page::Update {
                self.cancel_update();
                return Ok(());
            }
            if self.update_install.is_some() {
                return Ok(());
            }
            self.draft = None;
            self.close_dialog();
            return Ok(());
        }
        if self.loading.is_some() || self.update_install.is_some() {
            return Ok(());
        }
        let sub_busy = self.page == Page::Subscription && matches!(id, OK | 1 | PASTE | REVEAL);
        if self.busy()
            && !sub_busy
            && !matches!(
                id,
                LOG | PREFS
                    | ABOUT
                    | CONNECT
                    | COPY
                    | CLEAR
                    | ROUTES
                    | UPDATE
                    | EXPORT_CFG
                    | SUBSCRIBE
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
                self.queue_file(self.active_window(), false, move |a, path| {
                    let text = match store::read_file(&path) {
                        Ok(t) => t,
                        Err(err) => {
                            a.warn(&err.to_string());
                            return;
                        }
                    };
                    if store::Bundle::is_bundle_text(&text) {
                        if let Err(err) = a.import_bundle(&path, &text) {
                            a.warn(&err.to_string());
                        }
                        return;
                    }
                    if id == PICK {
                        a.open(Page::Key);
                        if text.trim().to_ascii_lowercase().starts_with("[interface]") {
                            if let Some(n) = path.file_stem() {
                                a.set(NAME, &n.to_string_lossy());
                            }
                        }
                    }
                    a.set(RAW, &text);
                });
            }
            EXPORT_CFG => {
                let settings = if self.busy() {
                    self.state.settings.clone()
                } else {
                    self.edit_settings()?
                };
                let json = store::Bundle::export_settings(&settings)?;
                self.queue_save(self.active_window(), move |a, path| {
                    if let Err(err) = std::fs::write(&path, json.as_bytes())
                        .context("Не удалось записать файл конфигурации.")
                    {
                        a.warn(&format!("{err:#}"));
                        return;
                    }
                    a.log("Настройки и правила экспортированы (без ключей).");
                    a.queue_message(
                        a.active_window(),
                        "Настройки и правила сохранены (без ключей).",
                        MB_ICONINFORMATION,
                    );
                });
            }
            UPDATE => self.start_update_check(true),
            SUBSCRIBE => self.open(Page::Subscription),
            PASTE => {
                self.set(RAW, &self.clipboard()?);
                self.focus(RAW);
            }
            REVEAL => {
                if self.page == Page::Edit {
                    let fill_key = |a: &mut App| {
                        if let Some(p) = a.state.current() {
                            a.set(RAW, &p.key.replace("\r\n", "\n").replace('\n', "\r\n"));
                        }
                    };
                    if self.value(RAW).trim().is_empty() {
                        fill_key(self);
                    } else {
                        self.queue_prompt("Заменить введённый текст текущим ключом?", fill_key);
                    }
                } else {
                    let ch = if self.checked(REVEAL) { 0 } else { 42 };
                    if self.page == Page::Manual {
                        self.send(PASS, Controls::EM_SETPASSWORDCHAR, ch, 0);
                        self.refresh(PASS);
                        let is_uuid = matches!(self.index(PROTOCOL), 0 | 7 | 8);
                        self.send(
                            USER,
                            Controls::EM_SETPASSWORDCHAR,
                            if is_uuid { ch } else { 0 },
                            0,
                        );
                        self.refresh(USER);
                    } else {
                        self.send(RAW, Controls::EM_SETPASSWORDCHAR, ch, 0);
                        self.refresh(RAW);
                    }
                }
            }
            MANUAL => self.open(Page::Manual),
            PROTOCOL | SEC | TRANSPORT if code == CBN_SELCHANGE => {
                self.manual_fields(id == PROTOCOL)
            }
            EDIT if self.state.current().is_some() => self.open(Page::Edit),
            DELETE if self.state.current().is_some() => {
                self.queue_prompt(
                    "Удалить выбранный профиль и его ключ из VIP VPN?",
                    |a| {
                        if a.busy() || a.state.current().is_none() {
                            return;
                        }
                        let mut next = a.state.clone();
                        next.profiles.remove(next.selected);
                        next.selected = next.selected.min(next.profiles.len().saturating_sub(1));
                        if let Err(err) = a.change(next) {
                            a.warn(&err.to_string());
                            return;
                        }
                        a.delays.clear();
                        a.status = "Отключено".to_owned();
                        a.log("Профиль удалён.");
                        a.build();
                    },
                );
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
                if next.settings.network_lock
                    && next.settings.mode == Mode::Tun
                    && (!self.state.settings.network_lock || self.state.settings.mode != Mode::Tun)
                {
                    self.queue_prompt(
                        "После запуска TUN временный фильтр Windows заблокирует выход приложений мимо VPN, в том числе в локальную сеть. Прямые правила внутри VIP VPN продолжат работать. При сбое ядра нажмите «Отключить», чтобы снять блокировку. При выходе из клиента фильтр снимается.\n\nВключить эту функцию при следующем подключении TUN?",
                        move |a| a.apply_settings(next),
                    );
                    return Ok(());
                }
                self.apply_settings(next);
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

    pub(super) fn drain_worker_events(&mut self) {
        let mut latest_traffic: Option<(u64, u64)> = None;
        while let Some(w) = &self.worker {
            let e = match w.recv.try_recv() {
                Ok(e) => e,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    Event::End(Some("Сетевой процесс остановился.".into()))
                }
            };
            // Сохраняем только последний замер трафика за пакет событий,
            // чтобы после закрытия модального окна не делить секундную дельту на 0.1 с.
            if let Event::Traffic(down, up) = e {
                if !self.stopping {
                    latest_traffic = Some((down, up));
                }
                continue;
            }
            if matches!(e, Event::End(_))
                || matches!(e, Event::Stage(msg) if msg.starts_with("Переподключение"))
            {
                latest_traffic = None;
            }
            self.on_event(e);
        }
        if let Some((down, up)) = latest_traffic {
            if !self.stopping && self.worker.is_some() {
                self.traffic.update(down, up);
                if self.page == Page::Log && !self.tray {
                    self.invalidate_dialog();
                }
            }
        }
    }
    fn on_event(&mut self, event: Event) {
        if self.stopping && !matches!(event, Event::End(_)) {
            return;
        }
        match event {
            Event::AppProxy(proxy) => {
                self.app_proxy = proxy;
                return;
            }
            Event::Stage(msg) => {
                self.status = msg.to_owned();
                self.log(msg);
                if msg.starts_with("Переподключение") {
                    self.online = false;
                    self.degraded = false;
                    self.active_reserve = false;
                    self.active_server = None;
                    self.app_proxy = None;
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
                    self.refresh_active_row();
                }
                if self.degraded {
                    self.degraded = false;
                    self.status = if self.active_reserve {
                        "На резерве"
                    } else if self.active_direct {
                        "VPN по списку"
                    } else {
                        "Подключено"
                    }
                    .to_owned();
                    self.update_tray();
                    self.invalidate();
                }
                return;
            }
            Event::Online { ms, reserve, retry } => {
                self.online = true;
                self.degraded = false;
                self.active_reserve = reserve;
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
                if self.check_after_connect && !no_auto_update() {
                    self.start_update_check(false);
                }
                self.refresh(LIST);
            }
            Event::Traffic(_, _) => return,
            Event::Notice(msg) => {
                self.log(&msg);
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
                self.app_proxy = None;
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
                self.app_proxy = None;
                self.active_server = None;
                self.active_reserve = false;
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
                if self.tray && error.is_some() {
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
        self.sync_timer();
        if self.delayed_cleanup.is_some_and(|at| Instant::now() >= at) {
            self.delayed_cleanup = None;
            crate::update::cleanup_old();
        }
        self.drain_worker_events();
        if !self.busy() && self.loading.is_none() && !self.has_modals() {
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
        if !self.tray
            && unsafe { IsIconic(self.hwnd) == 0 }
            && !self.has_modals()
            && self.dialog.is_null()
            && self.update_install.is_none()
        {
            if let Some((release, proxy)) = self.pending_update.take() {
                self.prompt_update_release(release, proxy);
            }
        }
        if let Some(check) = &self.update_check {
            if check.cancelled.load(Ordering::Relaxed) {
                self.update_check = None;
                self.sync_update_button();
            } else {
                let manual = check.manual;
                let result = match check.result.try_recv() {
                    Ok(r) => Some(r),
                    Err(mpsc::TryRecvError::Disconnected) => {
                        Some(Err(anyhow!("Проверка обновлений прервана.")))
                    }
                    _ => None,
                };
                if let Some(r) = result {
                    let proxy = check.proxy.clone();
                    self.update_check = None;
                    self.sync_update_button();
                    match r {
                        Ok(crate::update::CheckResult::UpToDate(ver)) => {
                            if self.page == Page::Update {
                                self.close_dialog();
                            }
                            if manual {
                                self.queue_message(
                                    self.active_window(),
                                    &format!("Установлена последняя версия VIP VPN ({ver})."),
                                    MB_ICONINFORMATION,
                                );
                            }
                        }
                        Ok(crate::update::CheckResult::Available(release)) => {
                            let ver = release.version.clone();
                            self.log(&format!("Доступно обновление VIP VPN {ver}."));
                            if self.tray
                                || unsafe { IsIconic(self.hwnd) != 0 }
                                || (!self.dialog.is_null() && self.page != Page::Update)
                            {
                                self.pending_update = Some((release, proxy));
                            } else {
                                self.prompt_update_release(release, proxy);
                            }
                        }
                        Err(err) => {
                            if self.page == Page::Update {
                                self.close_dialog();
                            }
                            self.log(&format!("Ошибка проверки обновлений: {err:#}"));
                            if manual {
                                self.warn(&err.to_string());
                            }
                        }
                    }
                }
            }
        }
        if let Some(download) = &mut self.update_dl {
            download.tracker.update(
                Instant::now(),
                download.control.downloaded(),
                download.control.total(),
            );
            let result = match download.result.try_recv() {
                Ok(r) => Some(r),
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err(anyhow!("Загрузка обновления прервана.")))
                }
                _ => None,
            };
            if let Some(r) = result {
                let ver = download.version.clone();
                let defer_install = download.defer_install;
                let cancelled = download.control.is_cancelled();
                self.update_dl = None;
                let deferred = defer_install || self.busy();
                self.update_offer = None;
                if self.page == Page::Update && (cancelled || deferred || r.is_err()) {
                    self.close_dialog();
                }
                if !cancelled {
                    match r {
                        Ok(staged) => {
                            if deferred {
                                self.log(&format!(
                                    "Обновление {ver} проверено. Установка отложена."
                                ));
                                self.staged_update = Some((ver, staged));
                                self.sync_update_button();
                                self.queue_message(
                                    self.active_window(),
                                    "Загрузка завершена. Для установки нажмите «Обновления» при отключённом VPN до выхода из программы.",
                                    MB_ICONINFORMATION,
                                );
                            } else {
                                self.sync_update_button();
                                self.install_update(ver, staged);
                            }
                            return;
                        }
                        Err(err) => {
                            self.sync_update_button();
                            self.warn(&format!("Ошибка загрузки обновления: {err:#}"));
                        }
                    }
                } else {
                    self.sync_update_button();
                }
            }
        }
        if let Some(install) = &self.update_install {
            let result = match install.result.try_recv() {
                Ok(r) => Some(r),
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err(("Установка обновления прервана.".to_owned(), None)))
                }
                _ => None,
            };
            if let Some(r) = result {
                let ver = install.version.clone();
                self.update_install = None;
                match r {
                    Ok(()) => unsafe {
                        if self.tray {
                            Shell_NotifyIconW(NIM_DELETE, &self.tray_data());
                            self.tray = false;
                        }
                        DestroyWindow(self.hwnd);
                        return;
                    },
                    Err((err, staged)) => {
                        if !super::reacquire_instance_lock() {
                            self.log(
                                "Не удалось повторно захватить блокировку экземпляра приложения.",
                            );
                        }
                        if !self.busy() {
                            self.status = "Отключено".to_owned();
                        }
                        if let Some(staged) = staged {
                            if staged.exists() {
                                self.staged_update = Some((ver, staged));
                            }
                        }
                        self.enable(CANCEL, true);
                        if self.page == Page::Update {
                            self.close_dialog();
                        }
                        self.sync_update_button();
                        self.invalidate();
                        self.update_tray();
                        let msg = format!("Не удалось установить обновление: {err}");
                        self.log(&msg);
                        self.warn(&msg);
                        return;
                    }
                }
            }
        }
        if !self.tray && unsafe { IsIconic(self.hwnd) == 0 } {
            if self.page == Page::Update {
                self.invalidate_dialog();
            }
            self.hover();
            let frames = self.forum.frame_indices(self.forum.time());
            let prev = self.last_gif_frames.get();
            // Анимации остаются в главном окне даже при открытом диалоге.
            // Все области заданы в координатах его клиентской части.
            unsafe {
                if frames[0] != prev[0] {
                    let (x, y, w, h) = forum::banner_rect();
                    InvalidateRect(self.hwnd, &rc(x, y, w, h), 0);
                }
                if self.state.profiles.len() <= 4 && frames[1] != prev[1] {
                    let (x, y, w, h) = forum::pc_rect(self.state.profiles.is_empty());
                    InvalidateRect(self.hwnd, &rc(x, y, w, h), 0);
                }
                if frames[2] != prev[2] {
                    let (x, y, w, h) = forum::privacy_rect();
                    InvalidateRect(self.hwnd, &rc(x, y, w, h), 0);
                }
                if frames[3] != prev[3] {
                    let (x, y, w, h) = forum::coffee_rect();
                    InvalidateRect(self.hwnd, &rc(x, y, w, h), 0);
                }
            }
            if self.burning() && (frames[4] != prev[4] || frames[5] != prev[5]) {
                self.refresh_active_row();
            }
            self.last_gif_frames.set(frames);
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
                let strict = self.state.settings.strict;
                if let Err(err) = r.and_then(|list| {
                    for p in &list {
                        Endpoint::parse(&p.key)?.check_security(strict)?;
                    }
                    self.add(list)
                }) {
                    for id in [RAW, PASTE, OK, REVEAL] {
                        self.enable(id, true);
                    }
                    self.invalidate_dialog();
                    self.warn(&err.to_string());
                }
            }
        }
        if self.page == Page::Log
            && self.online
            && !self.tray
            && self.last_poll.elapsed().as_secs() >= 1
        {
            self.last_poll = Instant::now();
            self.invalidate_dialog();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updater_does_not_fall_back_while_tunnel_is_unavailable() {
        let msg = "Проверка обновлений приостановлена до восстановления VPN.";
        assert!(update_route(true, None, msg).is_err());
        assert!(update_route(true, Some("  "), msg).is_err());
        assert_eq!(
            update_route(true, Some("http://127.0.0.1:15000"), msg)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("http://127.0.0.1:15000")
        );
        assert!(update_route(false, None, msg).unwrap().is_none());
    }

    #[test]
    fn sanitize_strips_control_and_bidi_chars() {
        let dirty = "cfg\u{202E}exe\n\r\t\u{200F}.vipvpn";
        assert_eq!(sanitize_display_text(dirty, 64), "cfgexe.vipvpn");
        assert_eq!(sanitize_display_text("abcdef", 4), "abcd…");
    }

    #[test]
    fn bundle_confirmation_lists_security_fields_and_direct_preview() {
        let mut next = State::default();
        next.settings
            .routes
            .insert("bank.example\nshop.example", crate::routing::Path::Direct)
            .unwrap();
        let profile = Profile::new("hy2://secret@example.org:443#node", "Узел\u{202E}1").unwrap();
        let text = format_bundle_confirmation("test\u{202E}.vipvpn", &[profile], &next);
        assert!(text.contains("test.vipvpn"));
        assert!(!text.contains('\u{202E}'));
        assert!(text.contains(&format!("Порт — {}", next.settings.port)));
        assert!(text.contains(&format!("DNS — {}", next.settings.dns)));
        assert!(text.contains(&format!("Проверка HTTPS — {}", next.settings.probe)));
        assert!(text.contains("из них напрямую — 2"));
        assert!(text.contains("bank.example"));
        assert!(text.contains("Узел1 (Hysteria 2)"));
    }
}
