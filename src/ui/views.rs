use super::*;

impl App {
    fn frame(&self, d: &Draw, page: Page) {
        let (w, h) = page.size();
        d.fill(0, 0, w, h, FACE);
        d.raised(0, 0, w, h);
        let (label, icon) = page.heading();
        d.gradient(4, 4, w - 8, 23, 0x09256c, 0x98b9df);
        if page == Page::Home {
            d.logo(7, 6, 19);
            d.text(30, 4, w - 81, 23, label, 2, WHITE);
        } else {
            d.sprite(10, 8, icon);
            d.text(32, 4, w - 66, 23, label, 4, WHITE);
        }
    }

    pub(super) fn draw(&self, d: &Draw) {
        self.frame(d, Page::Home);
        d.sunken(10, BANNER, PANEL_W, BANNER_H);
        d.divider(88, 97, 20);
        d.divider(132, 97, 20);
        d.line(9, 123, W - 18);
        d.sunken(10, PANEL, PANEL_W, 317);
        d.gradient(12, PANEL + 2, PANEL_W - 4, 313, 0xe5f2ff, WHITE);
        d.gradient(12, PANEL + 2, PANEL_W - 4, 27, 0xd9e4f3, 0xf4f8fc);
        d.fill(12, PANEL + 28, PANEL_W - 4, 1, 0x96a8bd);
        d.sprite(19, PANEL + 8, art::FOLDER);
        d.text(
            41,
            PANEL + 2,
            PANEL_W - 36,
            26,
            &format!("Мои серверы ({})", self.state.profiles.len()),
            1,
            BLUE,
        );
        if self.state.profiles.is_empty() {
            d.center(12, PANEL + 143, PANEL_W - 4, 20, "Список пуст", 1, BLUE);
            d.center(12, PANEL + 168, PANEL_W - 4, 18, "Скопируйте ключ", 0, SUB);
            d.center(12, PANEL + 185, PANEL_W - 4, 18, "и нажмите Ctrl+V", 0, INK);
        }
        d.line(17, PANEL + 271, PANEL_W - 14);
        self.footer(d);
    }

    fn footer(&self, d: &Draw) {
        let has_profile = self.state.current().is_some();
        let symbol = if self.burning() {
            art::ON
        } else if self.busy() && !self.degraded {
            art::CLOCK
        } else {
            art::OFF
        };
        let text = if self.loading.is_some() {
            "Загрузка подписки…"
        } else {
            &self.status
        };
        let mode = match self.state.settings.mode {
            Mode::Tun => "TUN",
            Mode::System => "Прокси",
            Mode::Local => "Локально",
        };
        let mode_width = 64;
        let available = if has_profile {
            W - 18 - mode_width
        } else {
            W - 16
        };
        let status_x = if has_profile { 31 } else { 35 };
        let text_width = 8 + available - status_x - 3;
        d.edge(8, 502, available, 22, MID, WHITE);
        d.sprite(13, 505, symbol);
        d.text(
            status_x,
            502,
            text_width,
            22,
            text,
            if d.width(text, 0) > text_width { 2 } else { 0 },
            if self.degraded { RED } else { INK },
        );
        if has_profile {
            let x = W - 8 - mode_width;
            d.edge(x, 502, mode_width, 22, MID, WHITE);
            d.center(x, 502, mode_width, 22, mode, 2, BLUE);
        }
    }

    pub(super) fn draw_dialog(&self, d: &Draw) {
        self.frame(d, self.page);
        let (w, h) = self.page.size();
        match self.page {
            Page::Home => {}
            Page::Log => self.journal(d),
            Page::Settings => self.draw_settings(d),
            Page::Routes => self.draw_routes(d),
            Page::Manual => {
                d.group(23, 47, 610, 111, "Параметры сервера");
                for (x, y, s) in [
                    (35, 58, "Имя профиля"),
                    (386, 58, "Протокол"),
                    (35, 91, "Адрес / IP"),
                    (386, 91, "Порт"),
                    (
                        35,
                        124,
                        match self.index(PROTOCOL) {
                            0 | 7 | 8 => "UUID",
                            3 => "Метод",
                            _ => "Логин",
                        },
                    ),
                    (386, 124, "Пароль"),
                    (35, 181, "Защита"),
                    (281, 181, "SNI"),
                    (35, 213, "Ключ REALITY"),
                    (421, 213, "Short ID"),
                    (35, 245, "Транспорт"),
                    (
                        281,
                        245,
                        if self.index(TRANSPORT) == 2 {
                            "Сервис"
                        } else {
                            "Путь"
                        },
                    ),
                    (281, 277, "Host"),
                ] {
                    d.text(x, y, 108, 22, s, 0, INK);
                }
                d.group(23, 169, 610, 138, "Параметры соединения");
            }
            Page::Subscription => {
                d.group(17, 44, w - 34, 174, "Ссылка на подписку");
                d.text(
                    35,
                    57,
                    w - 70,
                    22,
                    "Введите адрес HTTPS со списком ключей",
                    0,
                    INK,
                );
                d.line(35, 159, w - 70);
                d.sprite(
                    36,
                    175,
                    if self.loading.is_some() {
                        art::CLOCK
                    } else {
                        art::INFO
                    },
                );
                let help = if self.loading.is_some() {
                    "Загрузка подписки…"
                } else {
                    "Клиент загрузит ключи в формате UTF-8 или Base64. Чтобы обновить список, вставьте адрес повторно."
                };
                d.wrap(60, 172, w - 92, 41, help, 0, BLUE);
            }
            Page::Key | Page::Edit => {
                d.group(23, 41, 610, 250, "Профиль");
                d.text(35, 54, 140, 24, "Имя (необязательно)", 0, INK);
                d.text(
                    35,
                    89,
                    580,
                    22,
                    if self.page == Page::Edit {
                        "Новый ключ. Оставьте поле пустым, чтобы сохранить текущий ключ."
                    } else {
                        "Вставьте ключ, список ссылок по одной в строке или конфигурацию WireGuard."
                    },
                    0,
                    INK,
                );
                if self.page != Page::Edit {
                    d.text(406, 241, 213, 29, "TXT, CONF, QR-код на картинке", 2, SUB);
                }
            }
            Page::About => {
                d.sunken(13, 38, w - 26, 74);
                d.gradient(15, 40, w - 30, 70, 0xcde6ff, WHITE);
                d.logo(26, 48, 54);
                d.text(94, 49, w - 110, 26, TITLE, 3, BLUE);
                d.text(
                    94,
                    76,
                    w - 110,
                    21,
                    concat!(
                        "Версия ",
                        env!("CARGO_PKG_VERSION"),
                        "    •    Rust / Win32    •    sing-box 1.14.11"
                    ),
                    0,
                    SUB,
                );
                d.text(20, 119, w - 40, 20, "Подключение", 1, INK);
                d.wrap(20,142,w-40,67,"Вставьте ключ (Ctrl+V) или задайте сервер вручную (Ctrl+N). Выберите режим в настройках. Лупа проверяет соединение, зелёная стрелка или двойной щелчок по серверу подключает его. Красный квадрат останавливает соединение.",0,INK);
                d.wrap(20,213,w-40,41,"Ctrl+R открывает маршруты сайтов и приложений. Выбор резерва, защита DNS и блокировка сети при сбое находятся в настройках.",0,SUB);
                d.text(
                    19,
                    h - 43,
                    w - 309,
                    31,
                    &self.staged_update.as_ref().map_or_else(
                        || "F2 — изм.   Del — удал.   Esc — закр.".to_owned(),
                        |(ver, _)| format!("Готово обновление {ver}"),
                    ),
                    2,
                    BLUE,
                );
            }
            Page::Update => self.draw_update(d, w, h),
        }
        if !matches!(self.page, Page::Log | Page::Settings) {
            d.line(14, h - 54, w - 28);
        }
    }

    fn journal(&self, d: &Draw) {
        d.sprite(14, 37, art::PC);
        d.text(
            36,
            34,
            120,
            21,
            &format!("127.0.0.1:{}", self.state.settings.port),
            0,
            BLUE,
        );
        d.sprite(165, 37, art::CLOCK);
        d.text(186, 34, 80, 21, &self.traffic.elapsed(), 0, INK);
        d.text(
            276,
            34,
            160,
            21,
            &self.status,
            0,
            if self.burning() { GOOD } else { INK },
        );
        let caption = self
            .active_server
            .filter(|_| self.burning())
            .and_then(|i| self.delays.get(&i))
            .map(|ms| match self.tcp_rtt {
                Some(rtt) => {
                    format!("Трафик    ·    RTT до сервера {rtt} мс    ·    HTTPS {ms} мс")
                }
                None => format!("Трафик    ·    HTTPS {ms} мс"),
            })
            .unwrap_or_else(|| "Трафик".to_owned());
        d.group(13, 69, 424, 75, &caption);
        d.sunken(25, 83, 145, 49);
        d.fill(27, 85, 141, 45, 0x001d22);
        for i in 0..14 {
            d.fill(37 + i * 10, 85, 1, 45, 0x114443);
        }
        for i in 0..5 {
            d.fill(27, 89 + i * 9, 141, 1, 0x114443);
        }
        let max = self
            .traffic
            .sample
            .iter()
            .flatten()
            .copied()
            .max()
            .unwrap_or(0)
            .max(1024);
        for (i, icon) in [art::DOWN, art::UP].into_iter().enumerate() {
            let y = 83 + i as i32 * 24;
            let col = if i == 0 { LINK } else { GOOD };
            d.sprite(185, y + 4, icon);
            let speed = self.traffic.sample[i].last().copied().unwrap_or(0);
            d.text(
                208,
                y,
                104,
                23,
                &format!("{}/с", format_bytes(speed)),
                1,
                col,
            );
            d.text(
                324,
                y,
                96,
                23,
                &format_bytes(self.traffic.totals[i]),
                0,
                INK,
            );
            if !self.traffic.sample[i].is_empty() {
                d.curve(
                    27,
                    85,
                    141,
                    45,
                    &self.traffic.sample[i],
                    max,
                    if i == 0 { 0x49d5ff } else { 0x50fb43 },
                );
            }
        }
        if self.traffic.sample[0].is_empty() {
            d.fill(27, 128, 141, 1, 0x4bdf5e);
        }
        d.text(13, 148, 136, 22, "Журнал", 1, BLUE);
        if let Some(e) = self.current() {
            d.text(
                154,
                148,
                282,
                22,
                &format!("{}   •   порт {}   •   адрес скрыт", e.protocol, e.port),
                2,
                SUB,
            );
        }
    }

    fn draw_update(&self, d: &Draw, w: i32, h: i32) {
        let time_ms = self.forum.time();
        let (title, subtitle, fraction, indeterminate, pct_text, eta_text, rate_text, hint) =
            if let Some(dl) = &self.update_dl {
                let stage = dl.control.stage();
                let downloaded = dl.control.downloaded();
                let total = dl.control.total();
                let via = if dl.via_vpn {
                    "Через VPN"
                } else {
                    "Прямое подключение"
                };
                match stage {
                    crate::update::DownloadStage::CheckingSha => (
                        format!("Подготовка обновления VIP VPN {}…", dl.version),
                        "Получение контрольной суммы SHA-256".to_owned(),
                        0.0,
                        true,
                        "—".to_owned(),
                        format!("Подготовка… ({})", format_transfer(downloaded, total)),
                        "—".to_owned(),
                        "Можно отменить в любой момент",
                    ),
                    crate::update::DownloadStage::Downloading => {
                        let frac = if total > 0 {
                            (downloaded as f64 / total as f64).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        let pct = update_percent(downloaded, total);
                        let rem = total.saturating_sub(downloaded);
                        (
                            format!("Загрузка обновления VIP VPN {}", dl.version),
                            format!("GitHub Releases  •  {via}"),
                            frac,
                            false,
                            format!("{pct}%"),
                            format!(
                                "{} ({})",
                                format_eta(rem, dl.tracker.speed_bps),
                                format_transfer(downloaded, total)
                            ),
                            format_rate(dl.tracker.speed_bps),
                            "После загрузки будет проверен SHA-256",
                        )
                    }
                    crate::update::DownloadStage::Verifying => (
                        format!("Проверка обновления VIP VPN {}…", dl.version),
                        "Сверка контрольной суммы SHA-256".to_owned(),
                        1.0,
                        false,
                        "100%".to_owned(),
                        format!("Завершено ({})", format_transfer(total, total)),
                        "—".to_owned(),
                        "После загрузки будет проверен SHA-256",
                    ),
                }
            } else if let Some((ver, size)) = &self.update_offer {
                (
                    format!("Доступна версия VIP VPN {ver}"),
                    "Подтвердите загрузку обновления".to_owned(),
                    0.0,
                    true,
                    "—".to_owned(),
                    format!(
                        "Ожидание подтверждения ({:.2} МБ)",
                        *size as f64 / (1024.0 * 1024.0)
                    ),
                    "—".to_owned(),
                    "Можно отменить в любой момент",
                )
            } else if let Some(inst) = &self.update_install {
                (
                    format!("Установка VIP VPN {}", inst.version),
                    "Проверка SHA-256, подписи и запуск новой версии…".to_owned(),
                    0.0,
                    true,
                    "—".to_owned(),
                    "Проверка…".to_owned(),
                    "—".to_owned(),
                    "Не закрывайте окно до завершения установки",
                )
            } else {
                let via = self.update_check.as_ref().is_some_and(|c| c.via_vpn);
                (
                    "Проверка обновлений VIP VPN…".to_owned(),
                    if via {
                        "Обращение к GitHub Releases  •  Через VPN".to_owned()
                    } else {
                        "Обращение к GitHub Releases".to_owned()
                    },
                    0.0,
                    true,
                    "—".to_owned(),
                    "Оценка…".to_owned(),
                    "—".to_owned(),
                    "Можно отменить в любой момент",
                )
            };

        d.sunken(13, 36, w - 26, 46);
        d.gradient(15, 38, w - 30, 42, 0xd2e7ff, WHITE);
        d.logo(22, 43, 32);
        d.text(64, 42, w - 82, 19, &title, 1, BLUE);
        d.text(64, 61, w - 82, 17, &subtitle, 2, SUB);

        d.progress_bar(16, 96, w - 74, 19, fraction, indeterminate, time_ms);
        d.text(w - 50, 96, 38, 19, &pct_text, 0, INK);

        d.text(16, 125, 128, 18, "Осталось времени:", 0, INK);
        d.text(148, 125, w - 164, 18, &eta_text, 0, INK);
        d.text(16, 145, 128, 18, "Скорость загрузки:", 0, INK);
        d.text(148, 145, w - 164, 18, &rate_text, 0, INK);

        d.text(16, h - 43, w - 150, 31, hint, 2, SUB);
    }
}
