use super::*;
use crate::routing::{Path, Policy};
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;

#[derive(Default)]
pub(super) struct Editor {
    pub policy: Policy,
    visible: Vec<usize>,
    last_search: String,
}

// Снимок имён без чтения памяти процессов или их командных строк.
fn applications() -> Vec<String> {
    let mut names = vec![];
    // Снимок закрывается в том же потоке после перебора. Размер структуры
    // указан до первого вызова, строку читаем только внутри szExeFile.
    unsafe {
        let handle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if handle == INVALID_HANDLE_VALUE {
            return names;
        }
        let mut info = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = Process32FirstW(handle, &mut info);
        while ok != 0 {
            let buf = &info.szExeFile;
            let name = String::from_utf16_lossy(
                &buf[..buf.iter().position(|&x| x == 0).unwrap_or(buf.len())],
            );
            if name.to_ascii_lowercase().ends_with(".exe") {
                names.push(name);
            }
            ok = Process32NextW(handle, &mut info);
        }
        CloseHandle(handle);
    }
    names.sort_by_key(|s| s.to_lowercase());
    names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    names
}

impl App {
    pub(super) fn build_routes(&mut self) {
        use Kind::Button;
        self.combo(
            ROUTE_DEFAULT,
            165,
            52,
            166,
            &[Path::Vpn.label(), Path::Direct.label()],
            self.editor.policy.default as usize,
        );
        self.control(
            RULE_INPUT,
            "EDIT",
            "",
            26,
            143,
            369,
            57,
            WS_TABSTOP
                | WS_VSCROLL
                | (ES_MULTILINE | ES_WANTRETURN | ES_AUTOVSCROLL | ES_AUTOHSCROLL) as u32,
            WS_EX_CLIENTEDGE,
        );
        self.send(RULE_INPUT, Controls::EM_SETLIMITTEXT, 262144, 0);
        self.button(
            RULE_EXE,
            406,
            142,
            193,
            27,
            "Выбрать файл .exe",
            art::FOLDER,
            Button,
        );
        let names = applications();
        let mut items = vec!["Из запущенных программ"];
        items.extend(names.iter().map(String::as_str));
        self.combo(RULE_PROCESS, 406, 176, 193, &items, 0);
        self.button(RULE_VPN, 26, 208, 180, 28, "Через VPN", art::ON, Button);
        self.button(
            RULE_DIRECT,
            215,
            208,
            180,
            28,
            "Напрямую",
            art::ARROW,
            Button,
        );
        self.edit(RULE_SEARCH, 368, 259, 201, "", false);
        self.button(RULE_CLEAR, 574, 259, 31, 23, "", art::REMOVE, Button);
        self.control(
            RULE_LIST,
            "LISTBOX",
            "",
            16,
            288,
            594,
            138,
            WS_VSCROLL
                | WS_HSCROLL
                | WS_TABSTOP
                | (LBS_NOINTEGRALHEIGHT | LBS_NOTIFY | LBS_USETABSTOPS) as u32,
            WS_EX_CLIENTEDGE,
        );
        let tabs = [56i32, 109i32];
        self.send(
            RULE_LIST,
            LB_SETTABSTOPS,
            tabs.len(),
            tabs.as_ptr() as isize,
        );
        self.button(
            RULE_SWITCH,
            16,
            434,
            195,
            29,
            "Сменить маршрут",
            art::ARROW,
            Button,
        );
        self.button(
            RULE_DELETE,
            218,
            434,
            124,
            29,
            "Удалить",
            art::REMOVE,
            Button,
        );
        self.actions(if self.draft.is_some() {
            "Готово"
        } else {
            "Сохранить"
        });
        self.refresh_rules(None);
    }

    fn selected_rule(&self) -> Option<usize> {
        let row = self.send(RULE_LIST, LB_GETCURSEL, 0, 0) as usize;
        self.editor.visible.get(row).copied()
    }
    fn refresh_rules(&mut self, select: Option<usize>) {
        let query = self.value(RULE_SEARCH).to_lowercase();
        self.editor.last_search = self.value(RULE_SEARCH);
        self.send(RULE_LIST, WM_SETREDRAW, 0, 0);
        self.send(RULE_LIST, LB_RESETCONTENT, 0, 0);
        let cap = self.editor.policy.rules.len();
        if cap > 0 {
            self.send(RULE_LIST, LB_INITSTORAGE, cap, (cap * 64) as isize);
        }
        self.editor.visible.clear();
        let mut chosen = 0;
        let mut width = 0;
        for (index, r) in self.editor.policy.rules.iter().enumerate() {
            let text = format!(
                "{}\t{}\t{}",
                r.path.label(),
                r.target.label(),
                r.target.display()
            );
            if !query.is_empty() && !text.to_lowercase().contains(&query) {
                continue;
            }
            if select == Some(index) {
                chosen = self.editor.visible.len();
            }
            width = width.max(text.chars().count() as i32 * 8 + 85);
            self.editor.visible.push(index);
            self.send(RULE_LIST, LB_ADDSTRING, 0, wide(&text).as_ptr() as isize);
        }
        self.send(RULE_LIST, LB_SETHORIZONTALEXTENT, px(width) as usize, 0);
        self.send(RULE_LIST, LB_SETCURSEL, chosen, 0);
        self.send(RULE_LIST, WM_SETREDRAW, 1, 0);
        self.refresh(RULE_LIST);
        for id in [RULE_DELETE, RULE_SWITCH] {
            self.enable(id, !self.editor.visible.is_empty());
        }
        self.invalidate_dialog();
    }

    fn route_input(&self, value: &str) {
        let mut s = self.value(RULE_INPUT);
        if !s.trim().is_empty() && !s.ends_with('\n') {
            s.push_str("\r\n");
        }
        s.push_str(value);
        self.set(RULE_INPUT, &s);
        self.send(
            RULE_INPUT,
            Controls::EM_SETSEL,
            s.encode_utf16().count(),
            -1,
        );
        self.send(RULE_INPUT, Controls::EM_SCROLLCARET, 0, 0);
        self.focus(RULE_INPUT);
    }

    pub(super) fn route_action(&mut self, id: usize, code: u32) -> Result<()> {
        match id {
            RULE_EXE => {
                self.queue_file(self.dialog, true, |a, path| match path.to_str() {
                    Some(s) => a.route_input(s),
                    None => a.warn("Проверьте путь к программе."),
                });
            }
            RULE_PROCESS if code == CBN_SELCHANGE && self.index(id) > 0 => {
                self.route_input(&self.value(id));
                self.send(id, CB_SETCURSEL, 0, 0);
            }
            RULE_VPN | RULE_DIRECT => {
                let path = if id == RULE_VPN {
                    Path::Vpn
                } else {
                    Path::Direct
                };
                let index = self.editor.policy.insert(&self.value(RULE_INPUT), path)?;
                self.set(RULE_INPUT, "");
                if !self.value(RULE_SEARCH).is_empty() {
                    self.editor.last_search.clear();
                    self.set(RULE_SEARCH, "");
                }
                self.refresh_rules(Some(index));
                self.focus(RULE_INPUT);
            }
            ROUTE_DEFAULT if code == CBN_SELCHANGE => self.invalidate_dialog(),
            RULE_SEARCH if code == EN_CHANGE => {
                let current = self.value(RULE_SEARCH);
                if current != self.editor.last_search {
                    self.refresh_rules(self.selected_rule());
                }
            }
            RULE_CLEAR => {
                if !self.value(RULE_SEARCH).is_empty() {
                    self.set(RULE_SEARCH, "");
                }
                self.focus(RULE_SEARCH);
            }
            RULE_LIST if code != LBN_DBLCLK => {}
            RULE_SWITCH | RULE_DELETE | RULE_LIST => {
                if let Some(i) = self.selected_rule() {
                    let row = self.send(RULE_LIST, LB_GETCURSEL, 0, 0) as usize;
                    let next_select = if id == RULE_DELETE {
                        let next_vis = self
                            .editor
                            .visible
                            .get(row + 1)
                            .copied()
                            .map(|orig| if orig > i { orig - 1 } else { orig })
                            .or_else(|| {
                                row.checked_sub(1)
                                    .and_then(|r| self.editor.visible.get(r).copied())
                                    .map(|orig| if orig > i { orig - 1 } else { orig })
                            });
                        self.editor.policy.rules.remove(i);
                        next_vis
                    } else {
                        let rules = &mut self.editor.policy.rules;
                        rules[i].path = if rules[i].path == Path::Vpn {
                            Path::Direct
                        } else {
                            Path::Vpn
                        };
                        Some(i)
                    };
                    self.refresh_rules(next_select);
                    self.focus(RULE_LIST);
                }
            }
            OK | 1 | CANCEL | DIALOG_CLOSE | 2 => {
                if matches!(id, OK | 1) {
                    ensure!(self.value(RULE_INPUT).trim().is_empty(),
                        "Выберите «Через VPN» или «Напрямую» для введённых строк либо очистите поле.");
                    let vpn = self.send_default_vpn();
                    let policy = &mut self.editor.policy;
                    policy.default = if vpn { Path::Vpn } else { Path::Direct };
                    policy.validate()?;
                    if let Some(draft) = &mut self.draft {
                        draft.routes = policy.clone();
                    } else {
                        let mut next = self.state.clone();
                        next.settings.routes = policy.clone();
                        self.change(next)?;
                        self.log("Маршруты сохранены.");
                    }
                }
                self.close_dialog();
                self.editor = Editor::default();
                if self.draft.is_some() {
                    self.open(Page::Settings);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn send_default_vpn(&self) -> bool {
        self.index(ROUTE_DEFAULT) == 0
    }

    pub(super) fn draw_routes(&self, d: &Draw) {
        let mode = self.draft.as_ref().unwrap_or(&self.state.settings).mode;
        d.group(13, 40, 600, 62, "Основной маршрут");
        d.text(26, 52, 138, 21, "Остальной трафик", 0, INK);
        d.text(
            346,
            52,
            256,
            21,
            if mode == Mode::Tun {
                "TUN  •  Все программы"
            } else {
                "Только программы с этим прокси"
            },
            2,
            if mode == Mode::Tun { BLUE } else { RED },
        );
        let vpn = self.send_default_vpn();
        d.text(
            26,
            76,
            571,
            19,
            if vpn {
                "Сайт важнее IP, затем идут путь к файлу, имя программы и основной маршрут."
            } else {
                "Нераспознанные сайты и программы пойдут напрямую. DNS в TUN остаётся в VPN."
            },
            2,
            if vpn { SUB } else { RED },
        );
        d.group(13, 116, 600, 131, "Добавить правила");
        d.text(
            26,
            123,
            562,
            18,
            "Сайт, ссылка, IP, сеть или .exe  •  По одному адресу в строке",
            2,
            INK,
        );
        d.wrap(
            407,
            204,
            192,
            37,
            "example.org с поддоменами\n=example.org только этот сайт",
            2,
            SUB,
        );
        d.text(
            17,
            258,
            263,
            24,
            &format!(
                "Правила  ({}/{})",
                self.editor.visible.len(),
                self.editor.policy.rules.len()
            ),
            1,
            BLUE,
        );
        d.sprite(300, 262, art::SEARCH);
        d.text(322, 258, 46, 24, "Поиск", 0, INK);
        d.text(350, 434, 256, 29, "Двойной щелчок меняет маршрут", 2, SUB);
        d.text(
            16,
            485,
            323,
            31,
            if self.draft.is_some() {
                "Затем нажмите «Применить» в настройках."
            } else if self.busy() {
                "Применится при следующем подключении."
            } else {
                "Изменения вступят в силу при подключении."
            },
            2,
            BLUE,
        );
    }
}
