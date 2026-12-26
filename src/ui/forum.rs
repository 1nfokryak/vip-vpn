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
    fn at(&self, time: u64) -> &Frame {
        let t = time % self.duration;
        &self.frames[self.frames.partition_point(|f| f.end <= t)]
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
        }
        #[cfg(test)]
        #[test]
        fn decoded_animation_resources(){
            let forum=Forum::new();
            $(let a=&forum.$name;
              assert!(a.frames.len()>1 && a.duration>0);
              assert!(a.frames.iter().any(|f|f.pixels!=a.frames[0].pixels),stringify!($name));
              assert_eq!(a.at(0).pixels,a.at(a.duration).pixels);
            )*
        }
    }
}
resources!(cooltext521674226983126, pc, privacy, coffee, burn, torch);

impl Draw<'_> {
    pub(super) fn gif(&self, gif: &Animation, time: u64, x: i32, y: i32, w: i32, h: i32) {
        unsafe {
            let fr = gif.at(time);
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
    pub(super) fn banner(&self, d: &Draw) {
        let g = &self.forum;
        d.fill(12, BANNER + 2, PANEL_W - 4, BANNER_H - 4, 0);
        d.gif(
            &g.cooltext521674226983126,
            g.time(),
            12,
            BANNER + 2,
            PANEL_W - 4,
            BANNER_H - 4,
        );
    }
    pub(super) fn left_gifs(&self, d: &Draw) {
        let g = &self.forum;
        let t = g.time();
        if self.state.profiles.len() <= 4 {
            d.gif(
                &g.pc,
                t,
                (W - 67) / 2,
                PANEL
                    + if self.state.profiles.is_empty() {
                        84
                    } else {
                        203
                    },
                67,
                50,
            );
        }
        d.gif(&g.privacy, t, (W - 183) / 2, PANEL + 278, 88, 31);
        d.gif(&g.coffee, t, (W - 183) / 2 + 95, PANEL + 278, 88, 31);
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
