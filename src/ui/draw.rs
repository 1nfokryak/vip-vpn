use super::*;
pub const FACE: u32 = 0xd4d0c8;
pub const WHITE: u32 = 0xffffff;
pub const MID: u32 = 0x808080;
pub const INK: u32 = 0x101010;
pub const EDGE: u32 = 0x404040;
pub const BLUE: u32 = 0x0b377f;
pub const LINK: u32 = 0x083fa1;
pub const GOOD: u32 = 0x107119;
pub const RED: u32 = 0xb22216;
pub const SUB: u32 = 0x474f60;

pub fn rgb(n: u32) -> u32 {
    ((n & 255) << 16) | (n & 0xff00) | ((n >> 16) & 255)
}
pub fn rc(x: i32, y: i32, w: i32, h: i32) -> RECT {
    RECT {
        left: px(x),
        top: px(y),
        right: px(x + w),
        bottom: px(y + h),
    }
}
pub fn font(size: i32, bold: bool) -> HFONT {
    unsafe {
        CreateFontW(
            -px(size),
            0,
            0,
            0,
            if bold { 700 } else { 400 },
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            wide("Tahoma").as_ptr(),
        )
    }
}
pub struct Surface {
    pub dc: HDC,
    bitmap: HBITMAP,
    previous: HGDIOBJ,
}
impl Surface {
    pub fn new(win: HWND, width: i32, height: i32) -> Self {
        unsafe {
            let screen = GetDC(win);
            let dc = CreateCompatibleDC(screen);
            let bitmap = CreateCompatibleBitmap(screen, px(width), px(height));
            ReleaseDC(win, screen);
            let previous = SelectObject(dc, bitmap);
            Self {
                dc,
                bitmap,
                previous,
            }
        }
    }
}
impl Drop for Surface {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.dc, self.previous);
            DeleteObject(self.bitmap);
            DeleteDC(self.dc);
        }
    }
}
pub struct Theme {
    fonts: [HFONT; 5],
    pub brush: HBRUSH,
}
impl Theme {
    pub fn new() -> Self {
        Self {
            fonts: [
                font(13, false),
                font(13, true),
                font(12, false),
                font(17, true),
                font(14, true),
            ],
            brush: unsafe { CreateSolidBrush(rgb(FACE)) },
        }
    }
    pub fn body(&self) -> HFONT {
        self.fonts[0]
    }
}
impl Drop for Theme {
    fn drop(&mut self) {
        unsafe {
            for f in self.fonts {
                DeleteObject(f);
            }
            DeleteObject(self.brush);
        }
    }
}

pub struct Draw<'a> {
    pub(super) dc: HDC,
    theme: &'a Theme,
}
impl<'a> Draw<'a> {
    pub fn new(dc: HDC, theme: &'a Theme) -> Self {
        unsafe {
            SetBkMode(dc, TRANSPARENT as i32);
        }
        Self { dc, theme }
    }
    fn rect(&self, r: RECT, c: u32) {
        unsafe {
            SetDCBrushColor(self.dc, rgb(c));
            FillRect(self.dc, &r, GetStockObject(DC_BRUSH));
        }
    }
    pub fn fill(&self, x: i32, y: i32, w: i32, h: i32, c: u32) {
        if w > 0 && h > 0 {
            self.rect(rc(x, y, w, h), c)
        }
    }
    pub fn gradient(&self, x: i32, y: i32, w: i32, h: i32, start: u32, end: u32) {
        self.gradient_dir(x, y, w, h, start, end, GRADIENT_FILL_RECT_H);
    }
    pub fn gradient_v(&self, x: i32, y: i32, w: i32, h: i32, top: u32, bottom: u32) {
        self.gradient_dir(x, y, w, h, top, bottom, GRADIENT_FILL_RECT_V);
    }
    fn gradient_dir(&self, x: i32, y: i32, w: i32, h: i32, start: u32, end: u32, mode: u32) {
        if w <= 0 || h <= 0 {
            return;
        }
        let vertex = |x, y, color: u32| TRIVERTEX {
            x: px(x),
            y: px(y),
            Red: ((color >> 16) & 255) as u16 * 257,
            Green: ((color >> 8) & 255) as u16 * 257,
            Blue: (color & 255) as u16 * 257,
            Alpha: 0,
        };
        let vertices = [vertex(x, y, start), vertex(x + w, y + h, end)];
        let mesh = GRADIENT_RECT {
            UpperLeft: 0,
            LowerRight: 1,
        };
        unsafe {
            GdiGradientFill(
                self.dc,
                vertices.as_ptr(),
                2,
                (&mesh as *const GRADIENT_RECT).cast(),
                1,
                mode,
            );
        }
    }
    pub fn progress_bar(
        &self,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        fraction: f64,
        indeterminate: bool,
        time_ms: u64,
    ) {
        if w < 6 || h < 6 {
            return;
        }
        self.edge(x, y, w, h, 0x8a8a8a, 0xb8b8b8);
        self.edge(x + 1, y + 1, w - 2, h - 2, WHITE, 0xe8e8e8);
        let ix = x + 2;
        let iy = y + 2;
        let iw = w - 4;
        let ih = h - 4;
        let top_h = ih / 2;
        let bot_h = ih - top_h;
        // Пустой трек с мягким глянцевым бликом как на референсе.
        self.gradient_v(ix, iy, iw, top_h, 0xf2f2f2, 0xe4e4e4);
        self.gradient_v(ix, iy + top_h, iw, bot_h, 0xd4d4d4, 0xe2e2e2);

        let draw_segment = |sx: i32, sw: i32, right_edge: bool| {
            if sw <= 0 {
                return;
            }
            self.gradient_v(sx, iy, sw, top_h, 0xa8f5a8, 0x5ae05f);
            self.gradient_v(sx, iy + top_h, sw, bot_h, 0x06b025, 0x26d841);
            self.fill(sx, iy, sw, 1, 0xd4fcd4);
            if right_edge && sw >= 2 {
                self.fill(sx + sw - 1, iy, 1, ih, 0x0b8a22);
            }
        };

        if indeterminate {
            let block_w = (iw / 4).max(48).min(iw);
            let span = iw + block_w;
            let phase = ((time_ms % 1500) as f64) / 1500.0;
            let raw_x = ix - block_w + (span as f64 * phase).round() as i32;
            let sx = raw_x.max(ix);
            let ex = (raw_x + block_w).min(ix + iw);
            if ex > sx {
                draw_segment(sx, ex - sx, ex < ix + iw);
            }
            return;
        }

        let frac = fraction.clamp(0.0, 1.0);
        let fill_w = (iw as f64 * frac).round() as i32;
        if fill_w <= 0 {
            return;
        }
        draw_segment(ix, fill_w, fill_w < iw);
        if fill_w >= 24 && frac < 1.0 {
            let shine_w = 44;
            let span = fill_w + shine_w;
            let phase = ((time_ms % 1800) as f64) / 1800.0;
            let raw_x = ix - shine_w + (span as f64 * phase).round() as i32;
            let sx = raw_x.max(ix);
            let ex = (raw_x + shine_w).min(ix + fill_w - if fill_w < iw { 1 } else { 0 });
            if ex > sx {
                let sw = ex - sx;
                self.gradient_v(sx, iy, sw, top_h, 0xc2fac2, 0x88ee8b);
                self.gradient_v(sx, iy + top_h, sw, bot_h, 0x2ed048, 0x4be262);
                self.fill(sx, iy, sw, 1, 0xe4fee4);
            }
        }
    }
    pub fn sprite(&self, x: i32, y: i32, s: &str) {
        art::pixels(s, |a, b, c| self.fill(x + a, y + b, 1, 1, c));
    }
    pub fn logo(&self, x: i32, y: i32, size: i32) {
        struct LogoBitmap {
            pixels: Vec<u32>,
            header: BITMAPINFO,
        }
        static LOGO: std::sync::OnceLock<LogoBitmap> = std::sync::OnceLock::new();
        let img = LOGO.get_or_init(|| {
            let rgba = image::load_from_memory(include_bytes!("../../assets/icon/logo-64.png"))
                .expect("logo-64.png")
                .to_rgba8();
            let (w, h) = rgba.dimensions();
            let pixels = rgba
                .pixels()
                .map(|p| u32::from_be_bytes([255, p[0], p[1], p[2]]))
                .collect();
            let header = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: w as i32,
                    biHeight: -(h as i32),
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    ..Default::default()
                },
                ..Default::default()
            };
            LogoBitmap { pixels, header }
        });
        unsafe {
            let prev = SetStretchBltMode(self.dc, HALFTONE);
            StretchDIBits(
                self.dc,
                px(x),
                px(y),
                px(x + size) - px(x),
                px(y + size) - px(y),
                0,
                0,
                img.header.bmiHeader.biWidth,
                -img.header.bmiHeader.biHeight,
                img.pixels.as_ptr().cast(),
                &img.header,
                DIB_RGB_COLORS,
                SRCCOPY,
            );
            SetStretchBltMode(self.dc, prev);
        }
    }
    pub fn edge(&self, x: i32, y: i32, w: i32, h: i32, top: u32, bottom: u32) {
        self.fill(x, y, w - 1, 1, top);
        self.fill(x, y + 1, 1, h - 2, top);
        self.fill(x + w - 1, y, 1, h, bottom);
        self.fill(x, y + h - 1, w, 1, bottom);
    }
    pub fn raised(&self, x: i32, y: i32, w: i32, h: i32) {
        self.edge(x, y, w, h, WHITE, EDGE);
        self.edge(x + 1, y + 1, w - 2, h - 2, 0xe8e5e0, MID);
    }
    pub fn sunken(&self, x: i32, y: i32, w: i32, h: i32) {
        self.edge(x, y, w, h, MID, WHITE);
        self.edge(x + 1, y + 1, w - 2, h - 2, EDGE, 0xe8e5e0);
    }
    pub fn line(&self, x: i32, y: i32, w: i32) {
        self.fill(x, y, w, 1, MID);
        self.fill(x, y + 1, w, 1, WHITE);
    }
    pub fn divider(&self, x: i32, y: i32, h: i32) {
        self.fill(x, y, 1, h, MID);
        self.fill(x + 1, y, 1, h, WHITE);
    }
    pub fn group(&self, x: i32, y: i32, w: i32, h: i32, label: &str) {
        self.edge(x + 1, y + 1, w - 1, h - 1, WHITE, WHITE);
        self.edge(x, y, w - 1, h - 1, MID, MID);
        let width = self.width(label, 1) + 10;
        self.fill(x + 10, y - 8, width, 16, FACE);
        self.text(x + 15, y - 9, width, 18, label, 1, INK);
    }
    pub fn width(&self, s: &str, style: usize) -> i32 {
        unsafe {
            let text = wide(s);
            let prev = SelectObject(self.dc, self.theme.fonts[style]);
            let mut size = SIZE::default();
            GetTextExtentPoint32W(self.dc, text.as_ptr(), (text.len() - 1) as i32, &mut size);
            SelectObject(self.dc, prev);
            units(size.cx) + 1
        }
    }
    pub fn text(&self, x: i32, y: i32, w: i32, h: i32, s: &str, style: usize, c: u32) {
        self.draw_text(
            rc(x, y, w, h),
            s,
            style,
            c,
            DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        )
    }
    pub fn center(&self, x: i32, y: i32, w: i32, h: i32, s: &str, style: usize, c: u32) {
        self.draw_text(
            rc(x, y, w, h),
            s,
            style,
            c,
            DT_CENTER | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
        )
    }
    pub fn wrap(&self, x: i32, y: i32, w: i32, h: i32, s: &str, style: usize, c: u32) {
        self.draw_text(rc(x, y, w, h), s, style, c, DT_LEFT | DT_WORDBREAK);
    }
    fn draw_text(&self, mut rect: RECT, s: &str, style: usize, c: u32, flag: u32) {
        unsafe {
            let prev = SelectObject(self.dc, self.theme.fonts[style]);
            SetTextColor(self.dc, rgb(c));
            DrawTextW(self.dc, wide(s).as_ptr(), -1, &mut rect, flag | DT_NOPREFIX);
            SelectObject(self.dc, prev);
        }
    }
    pub fn focus(&self, x: i32, y: i32, w: i32, h: i32) {
        unsafe {
            DrawFocusRect(self.dc, &rc(x, y, w, h));
        }
    }
    pub fn curve(&self, x: i32, y: i32, w: i32, h: i32, values: &[u64], max: u64, c: u32) {
        unsafe {
            if values.len() < 2 {
                return;
            }
            let pen = CreatePen(PS_SOLID, px(1), rgb(c));
            let prev = SelectObject(self.dc, pen);
            for (i, &v) in values.iter().rev().take(61).enumerate() {
                let a = px(x + w - 1 - (i as i32 * (w - 1) / 60));
                let b = px(y + h - 1 - ((h - 1) as u64 * v / max.max(1)) as i32);
                if i == 0 {
                    MoveToEx(self.dc, a, b, null_mut());
                } else {
                    LineTo(self.dc, a, b);
                }
            }
            SelectObject(self.dc, prev);
            DeleteObject(pen);
        }
    }
}
