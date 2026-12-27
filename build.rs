#[cfg(feature = "standalone")]
mod sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    pub struct Hasher {
        h: [u32; 8],
        buf: [u8; 64],
        buf_len: usize,
        total_len: u64,
    }

    impl Hasher {
        pub fn new() -> Self {
            Self {
                h: [
                    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                    0x1f83d9ab, 0x5be0cd19,
                ],
                buf: [0; 64],
                buf_len: 0,
                total_len: 0,
            }
        }

        fn compress(&mut self, block: &[u8; 64]) {
            let mut w = [0u32; 64];
            for (i, slot) in w.iter_mut().take(16).enumerate() {
                let j = i * 4;
                *slot = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (slot, delta) in self.h.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                *slot = slot.wrapping_add(delta);
            }
        }

        pub fn update(&mut self, mut data: &[u8]) {
            self.total_len += data.len() as u64;
            if self.buf_len > 0 {
                let take = (64 - self.buf_len).min(data.len());
                self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
                self.buf_len += take;
                data = &data[take..];
                if self.buf_len == 64 {
                    let block = self.buf;
                    self.compress(&block);
                    self.buf_len = 0;
                }
            }
            while data.len() >= 64 {
                let block: &[u8; 64] = data[..64].try_into().unwrap();
                self.compress(block);
                data = &data[64..];
            }
            if !data.is_empty() {
                self.buf[..data.len()].copy_from_slice(data);
                self.buf_len = data.len();
            }
        }

        pub fn finalize_hex(mut self) -> String {
            let bit_len = self.total_len * 8;
            self.update(&[0x80]);
            if self.buf_len > 56 {
                let pad = 64 - self.buf_len;
                self.update(&vec![0u8; pad]);
            }
            let zeros = 56 - self.buf_len;
            self.buf[self.buf_len..self.buf_len + zeros].fill(0);
            self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
            let block = self.buf;
            self.compress(&block);
            let mut out = String::with_capacity(64);
            for word in self.h {
                for byte in word.to_be_bytes() {
                    use std::fmt::Write;
                    let _ = write!(&mut out, "{byte:02x}");
                }
            }
            out
        }
    }
}

#[cfg(feature = "standalone")]
fn embed_core() -> std::io::Result<()> {
    use flate2::{write::DeflateEncoder, Compression};
    use std::{
        fs::File,
        io::{Read, Write},
        path::PathBuf,
    };
    const EXPECTED_SING_BOX_SHA256: &str =
        "221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6";
    println!("cargo:rerun-if-changed=core/sing-box.exe");
    let dest =
        PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("sing-box.deflate");
    let mut src = File::open("core/sing-box.exe")?;
    let mut encoder = DeflateEncoder::new(File::create(&dest)?, Compression::fast());
    let mut hasher = sha256::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        encoder.write_all(&buf[..n])?;
    }
    encoder.finish()?;
    let actual = hasher.finalize_hex();
    if actual != EXPECTED_SING_BOX_SHA256 {
        let _ = std::fs::remove_file(&dest);
        panic!(
            "Несовпадение SHA-256 для core/sing-box.exe: ожидалось {EXPECTED_SING_BOX_SHA256}, получено {actual}"
        );
    }
    Ok(())
}

fn main() {
    #[cfg(feature = "standalone")]
    embed_core().expect("Для сборки со встроенным ядром выполните tools/package.ps1");
    println!("cargo:rerun-if-changed=assets/icon/vip-vpn.ico");
    println!("cargo:rerun-if-changed=build.rs");
    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/icon/vip-vpn.ico")
        .set("FileDescription", "VIP VPN by mistmanager")
        .set("ProductName", "VIP VPN")
        .set("CompanyName", "mistmanager")
        .set_manifest(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
<requestedExecutionLevel level="asInvoker" uiAccess="false"/>
</requestedPrivileges></security></trustInfo>
<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>
<dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware>
</windowsSettings></application>
</assembly>"#,
        )
        .compile()
        .unwrap();
}
