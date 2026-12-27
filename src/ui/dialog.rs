use super::*;

impl Page {
    pub(super) fn size(self) -> (i32, i32) {
        match self {
            Self::Home => (W, H),
            Self::Log => (450, 427),
            Self::Settings => (540, 533),
            Self::Routes => (626, 528),
            Self::Key | Self::Edit => (646, 362),
            Self::Subscription => (502, 280),
            Self::Manual => (646, 370),
            Self::About => (514, 312),
            Self::Update => (486, 228),
        }
    }

    pub(super) fn heading(self) -> (&'static str, &'static str) {
        match self {
            Self::Home => (TITLE, art::GLOBE),
            Self::Log => ("Журнал и трафик", art::FILE),
            Self::Settings => ("Настройки", art::TOOLS),
            Self::Routes => ("Маршрутизация", art::GLOBE),
            Self::Key => ("Добавление по ключу", art::KEY),
            Self::Edit => ("Изменение профиля", art::PEN),
            Self::Subscription => ("Импорт подписки", art::GLOBE),
            Self::Manual => ("Свой сервер", art::PC),
            Self::About => ("Справка", art::INFO),
            Self::Update => ("Обновление VIP VPN", art::DOWN),
        }
    }
}

pub(super) fn is_dialog_control(id: usize) -> bool {
    matches!(id, DIALOG_CLOSE | TUN | SYSTEM | LOCAL | COPY..=HISTORY | ROUTES..=EXPORT_CFG)
}

// Оставляем список видимым рядом с формой, если хватает места на мониторе.
fn position(owner: RECT, area: RECT, w: i32, h: i32, gap: i32) -> (i32, i32) {
    let x = if owner.right + gap + w <= area.right {
        owner.right + gap
    } else if owner.left - gap - w >= area.left {
        owner.left - gap - w
    } else {
        (owner.left + owner.right - w) / 2
    };
    (
        x.clamp(area.left, (area.right - w).max(area.left)),
        owner.top.clamp(area.top, (area.bottom - h).max(area.top)),
    )
}

impl App {
    pub(super) fn active_window(&self) -> HWND {
        if self.dialog.is_null() {
            self.hwnd
        } else {
            self.dialog
        }
    }

    pub(super) fn parent_for(&self, id: usize) -> HWND {
        if is_dialog_control(id) {
            self.dialog
        } else {
            self.hwnd
        }
    }

    pub(super) fn open(&mut self, page: Page) {
        if page == Page::Home {
            self.close_dialog();
            self.build();
            return;
        }
        if !self.dialog.is_null() {
            return;
        }
        let (w, h) = page.size();
        // Окно принадлежит главному HWND и создаётся на том же потоке.
        // Временные UTF-16 строки нужны только на время CreateWindowExW.
        unsafe {
            let mut owner = RECT::default();
            GetWindowRect(self.hwnd, &mut owner);
            let monitor = MonitorFromWindow(self.hwnd, MONITOR_DEFAULTTONEAREST);
            let mut info = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            if GetMonitorInfoW(monitor, &mut info) == 0 {
                SystemParametersInfoW(
                    SPI_GETWORKAREA,
                    0,
                    (&mut info.rcWork as *mut RECT).cast(),
                    0,
                );
            }
            let (x, y) = position(owner, info.rcWork, px(w), px(h), px(9));
            let popup = CreateWindowExW(
                WS_EX_CONTROLPARENT,
                wide(&dialog_class()).as_ptr(),
                wide(page.heading().0).as_ptr(),
                WS_POPUP | WS_SYSMENU | WS_CLIPCHILDREN,
                x,
                y,
                px(w),
                px(h),
                self.hwnd,
                null_mut(),
                GetModuleHandleW(null()),
                null(),
            );
            if popup.is_null() {
                self.queue_message(self.hwnd, "Не удалось открыть окно.", MB_ICONERROR);
                return;
            }
            self.previous_focus = GetFocus();
            self.dialog = popup;
            self.dialog_paint = Some(Surface::new(popup, w, h));
            self.page = page;
            self.hover = 0;
            EnableWindow(self.hwnd, 0);
            let focus = self.build_dialog();
            ShowWindow(popup, SW_SHOWNORMAL);
            self.focus(focus);
            RedrawWindow(
                popup,
                null(),
                null_mut(),
                RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_ERASE,
            );
            RedrawWindow(
                self.hwnd,
                null(),
                null_mut(),
                RDW_INVALIDATE | RDW_ALLCHILDREN,
            );
        }
    }

    pub(super) fn close_dialog(&mut self) {
        if self.dialog.is_null() {
            return;
        }
        self.loading = None;
        self.page = Page::Home;
        self.dialog_paint = None;
        let popup = std::mem::replace(&mut self.dialog, null_mut());
        self.hover = 0;
        // Включаем владельца перед уничтожением диалога, чтобы Windows
        // не передала фокус постороннему приложению.
        unsafe {
            EnableWindow(self.hwnd, 1);
            DestroyWindow(popup);
            self.buttons.retain(|id, _| !is_dialog_control(*id));
            SetActiveWindow(self.hwnd);
            if IsChild(self.hwnd, self.previous_focus) != 0
                && IsWindowEnabled(self.previous_focus) != 0
            {
                SetFocus(self.previous_focus);
            } else {
                self.focus(if self.state.profiles.is_empty() {
                    ADD
                } else {
                    LIST
                });
            }
            self.previous_focus = null_mut();
            self.invalidate();
            RedrawWindow(
                self.hwnd,
                null(),
                null_mut(),
                RDW_INVALIDATE | RDW_ALLCHILDREN,
            );
        }
    }
}

// Только главный класс завершает цикл сообщений. Закрытие формы равно отмене.
pub(super) unsafe extern "system" fn dialog_proc(
    hwnd: HWND,
    msg: u32,
    w: usize,
    l: isize,
) -> isize {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match msg {
        WM_CLOSE => {
            PostMessageW(hwnd, WM_COMMAND, CANCEL, 0);
            0
        }
        WM_DESTROY => 0,
        _ => proc(hwnd, msg, w, l),
    }))
    .unwrap_or_else(|_| DefWindowProcW(hwnd, msg, w, l))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stays_in_work_area() {
        let area = RECT {
            left: -1200,
            top: 0,
            right: 0,
            bottom: 730,
        };
        let left = RECT {
            left: -1200,
            top: 10,
            right: -978,
            bottom: 541,
        };
        let right = RECT {
            left: -222,
            top: 410,
            right: 0,
            bottom: 941,
        };
        assert_eq!(position(left, area, 646, 370, 9), (-969, 10));
        assert_eq!(position(right, area, 646, 370, 9), (-877, 360));
        assert_eq!(position(left, area, 1300, 800, 9), (-1200, 0));
    }
}
