use super::*;
use image::{codecs::gif::GifDecoder, AnimationDecoder};
use std::io::Cursor;

struct Frame {
    end: u64,
    pixels: Vec<u32>,
    mask: Option<Vec<u32>>,
}
pub(super) struct Animation {
    frames: Vec<Frame>,
    duration: u64,
    header: BITMAPINFO,
}
impl Animation {
    fn load(bytes: &'static [u8]) -> Self {
        // Декодер восстанавливает частичные кадры с учётом GIF disposal.
        let gif = GifDecoder::new(Cursor::new(bytes)).expect("GIF resource");
        let mut frames = vec![];
        let mut duration = 0;
        let mut header = BITMAPINFO::default();
        for f in gif.into_frames() {
            let frame = f.expect("GIF frame");
            let (n, d) = frame.delay().numer_denom_ms();
            duration += u64::from((n / d.max(1)).max(30));
            let image = frame.into_buffer();
            if frames.is_empty() {
                header.bmiHeader = BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: image.width() as i32,
                    biHeight: -(image.height() as i32),
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    ..Default::default()
                };
            }
            let mut pixels = Vec::with_capacity(image.len() / 4);
            let mut transparent = false;
            for pixel in image.pixels() {
                let [r, g, b, a] = pixel.0;
                transparent |= a == 0;
                pixels.push(if a == 0 {
                    0
                } else {
                    u32::from_be_bytes([255, r, g, b])
                });
            }
            let mask = transparent.then(|| {
                pixels
                    .iter()
                    .map(|&v| if v == 0 { 0xffffff } else { 0 })
                    .collect()
            });
            frames.push(Frame {
                end: duration,
                pixels,
                mask,
            });
        }
        Self {
            frames,
            header,
            duration,
        }
    }
    pub fn frame_index(&self, time: u64) -> usize {
        if self.frames.is_empty() || self.duration == 0 {
            return 0;
        }
        let t = time % self.duration;
        self.frames
            .partition_point(|f| f.end <= t)
            .min(self.frames.len() - 1)
    }
    fn at(&self, time: u64) -> Option<&Frame> {
        if self.frames.is_empty() {
            return None;
        }
        self.frames.get(self.frame_index(time))
    }
}
macro_rules! resources{
    ($($name:ident),*)=>{
        pub(super) struct Forum{
            start:Instant,$(pub(super) $name:Animation),*
        }
        impl Forum{
            pub(super) fn new()->Self{
                Self{start:Instant::now(),$($name:Animation::load(include_bytes!(concat!("../../assets/forum/",stringify!($name),".gif")))),*}
            }
            pub(super) fn time(&self)->u64{self.start.elapsed().as_millis()as u64}
            pub fn frame_indices(&self, time: u64) -> [usize; 6] {
                [
                    self.cooltext521674226983126.frame_index(time),
                    self.pc.frame_index(time),
                    self.privacy.frame_index(time),
                    self.coffee.frame_index(time),
                    self.burn.frame_index(time),
                    self.torch.frame_index(time),
                ]
            }
        }
        #[cfg(test)]
        #[test]
        fn decoded_animation_resources(){
            let forum=Forum::new();
            $(let a=&forum.$name;
              assert!(a.frames.len()>1 && a.duration>0);
              assert!(a.frames.iter().any(|f|f.pixels!=a.frames[0].pixels),stringify!($name));
              assert_eq!(
                  a.at(0).map(|f| f.pixels.as_slice()),
                  a.at(a.duration).map(|f| f.pixels.as_slice())
              );
            )*
        }
    }
}
resources!(cooltext521674226983126, pc, privacy, coffee, burn, torch);

pub fn banner_rect() -> (i32, i32, i32, i32) {
    (12, BANNER + 2, PANEL_W - 4, BANNER_H - 4)
}
pub fn pc_rect(empty: bool) -> (i32, i32, i32, i32) {
    ((W - 67) / 2, PANEL + if empty { 84 } else { 203 }, 67, 50)
}
pub fn privacy_rect() -> (i32, i32, i32, i32) {
    ((W - 183) / 2, PANEL + 278, 88, 31)
}
pub fn coffee_rect() -> (i32, i32, i32, i32) {
    ((W - 183) / 2 + 95, PANEL + 278, 88, 31)
}
pub fn intersects(paint: &RECT, (x, y, w, h): (i32, i32, i32, i32)) -> bool {
    let mut out = RECT::default();
    let target = rc(x, y, w, h);
    unsafe { IntersectRect(&mut out, paint, &target) != 0 }
}

impl Draw<'_> {
    pub(super) fn gif(&self, gif: &Animation, time: u64, x: i32, y: i32, w: i32, h: i32) {
        unsafe {
            let Some(fr) = gif.at(time) else {
                return;
            };
            let info = &gif.header;
            let paint = |buf: &[u32], mode| {
                StretchDIBits(
                    self.dc,
                    px(x),
                    px(y),
                    px(x + w) - px(x),
                    px(y + h) - px(y),
                    0,
                    0,
                    info.bmiHeader.biWidth,
                    -info.bmiHeader.biHeight,
                    buf.as_ptr().cast(),
                    info,
                    DIB_RGB_COLORS,
                    mode,
                )
            };
            SetStretchBltMode(self.dc, COLORONCOLOR);
            if let Some(ref mask) = fr.mask {
                paint(mask, SRCAND);
                paint(&fr.pixels, SRCPAINT);
            } else {
                paint(&fr.pixels, SRCCOPY);
            }
        }
    }
}
impl App {
    pub(super) fn banner(&self, d: &Draw, t: u64) {
        let (x, y, w, h) = forum::banner_rect();
        d.fill(x, y, w, h, 0);
        d.gif(&self.forum.cooltext521674226983126, t, x, y, w, h);
    }
    pub(super) fn left_gifs(&self, d: &Draw, t: u64, clip: &RECT) {
        let g = &self.forum;
        if self.state.profiles.len() <= 4 {
            let pr = forum::pc_rect(self.state.profiles.is_empty());
            if forum::intersects(clip, pr) {
                d.gif(&g.pc, t, pr.0, pr.1, pr.2, pr.3);
            }
        }
        let priv_r = forum::privacy_rect();
        if forum::intersects(clip, priv_r) {
            d.gif(&g.privacy, t, priv_r.0, priv_r.1, priv_r.2, priv_r.3);
        }
        let cof_r = forum::coffee_rect();
        if forum::intersects(clip, cof_r) {
            d.gif(&g.coffee, t, cof_r.0, cof_r.1, cof_r.2, cof_r.3);
        }
    }
}

#[cfg(test)]
#[test]
fn owners_logo() {
    let banner = Animation::load(include_bytes!(
        "../../assets/forum/cooltext521674226983126.gif"
    ));
    assert_eq!(banner.frames.len(), 5);
    assert_eq!(banner.duration, 250);
    assert_eq!(
        (
            banner.header.bmiHeader.biWidth,
            banner.header.bmiHeader.biHeight
        ),
        (318, -90)
    );
    for f in &banner.frames {
        assert_eq!(f.pixels[0], 0);
        assert!(f.mask.is_some());
    }
}
