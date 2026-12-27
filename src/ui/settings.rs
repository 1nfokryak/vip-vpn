use super::*;
use Kind::{Button, Default};

impl App {
    pub(super) fn build_settings(&mut self) {
        let s = self.draft.as_ref().unwrap_or(&self.state.settings).clone();
        for (i, (id, name)) in [
            (TUN, "VPN (TUN)"),
            (SYSTEM, "Прокси Windows"),
            (LOCAL, "Локальный прокси"),
        ]
        .into_iter()
        .enumerate()
        {
            let style = BS_AUTORADIOBUTTON as u32 | if i == 0 { WS_GROUP | WS_TABSTOP } else { 0 };
            self.control(
                id,
                "BUTTON",
                name,
                26,
                52 + i as i32 * 24,
                158,
                21,
                style,
                0,
            );
            self.check(id, s.mode as usize == i);
        }
        self.button(
            ROUTES,
            322,
            55,
            189,
            33,
            "Маршруты (Ctrl+R)",
            art::GLOBE,
            Button,
        );
        self.edit(PORT, 112, 159, 78, &s.port.to_string(), false);
        self.edit(MTU, 248, 159, 61, &s.mtu.to_string(), false);
        self.edit(DNS, 368, 159, 143, &s.dns, false);
        self.edit(URL, 146, 189, 365, &s.probe, false);
        self.toggle(
            SECURE_DNS,
            26,
            218,
            487,
            "Шифровать DNS через HTTPS (DoH), в том числе для поиска сервера",
            s.secure_dns,
        );
        self.toggle(
            BLOCK_QUIC,
            26,
            244,
            487,
            "Отключать QUIC в браузере (быстрее через VPN)",
            s.block_quic,
        );
        self.toggle(
            STRICT,
            26,
            301,
            486,
            "Отклонять небезопасные ключи и отключённую проверку сертификата",
            s.strict,
        );
        self.toggle(
            TLS_RETRY,
            26,
            327,
            486,
            "При сбое пробовать разделение TLS или другой uTLS для REALITY",
            s.tls_retry,
        );
        self.toggle(
            NETWORK_LOCK,
            26,
            353,
            486,
            "Блокировать выход мимо VPN при обрыве связи (только TUN)",
            s.network_lock,
        );
        let mut names = vec!["Не использовать".to_owned()];
        names.extend(
            self.state
                .profiles
                .iter()
                .enumerate()
                .map(|(i, p)| format!("{}. {}", i + 1, p.name)),
        );
        let idx = s
            .reserve
            .and_then(|id| self.state.profiles.iter().position(|p| p.identity() == id));
        self.combo(
            RESERVE,
            166,
            382,
            345,
            &names.iter().map(String::as_str).collect::<Vec<_>>(),
            idx.map_or(0, |i| i + 1),
        );
        self.toggle(RETRY, 26, 444, 260, "Перезапускать ядро при сбое", s.retry);
        self.toggle(HIDE, 289, 444, 225, "Сворачивать в трей", s.tray);
        self.toggle(
            AUTO,
            26,
            469,
            482,
            "Подключаться при запуске VIP VPN",
            s.auto,
        );
        self.button(DEFAULTS, 13, 516, 118, 31, "По умолчанию", "", Button);
        self.button(EXPORT_CFG, 137, 516, 118, 31, "Экспорт…", art::FILE, Button);
        self.button(APPLY, 261, 516, 151, 31, "Применить", art::ON, Default);
        self.button(CANCEL, 419, 516, 108, 31, "Отмена", "", Button);
        self.enable_settings();
        self.enable(NETWORK_LOCK, !self.busy() && s.mode == Mode::Tun);
    }

    pub(super) fn draw_settings(&self, d: &Draw) {
        let s = self.draft.as_ref().unwrap_or(&self.state.settings);
        d.group(13, 41, 514, 90, "Режим работы");
        d.divider(181, 52, 68);
        for (i, label) in ["Весь компьютер", "Системный прокси", "HTTP и SOCKS5"]
            .iter()
            .enumerate()
        {
            d.text(
                191,
                52 + i as i32 * 24,
                128,
                20,
                label,
                2,
                if self.checked(TUN + i) { BLUE } else { SUB },
            );
        }
        d.center(
            319,
            94,
            195,
            22,
            &format!(
                "{}  •  Правил — {}",
                s.routes.default.label(),
                s.routes.rules.len()
            ),
            2,
            BLUE,
        );
        d.group(13, 145, 514, 129, "Сеть");
        d.text(26, 159, 84, 22, "Порт прокси", 0, INK);
        d.text(208, 159, 38, 22, "MTU", 0, INK);
        d.text(328, 159, 39, 22, "DNS", 0, INK);
        d.text(26, 189, 118, 22, "Проверка HTTPS", 0, INK);
        d.group(13, 289, 514, 129, "Защита соединения");
        d.text(26, 382, 138, 22, "Резервный сервер", 0, INK);
        d.group(13, 432, 514, 68, "Общие настройки");
        if self.busy() {
            d.text(
                16,
                501,
                510,
                14,
                "Маршруты можно сохранить для следующего подключения.",
                2,
                RED,
            );
        }
    }
}
