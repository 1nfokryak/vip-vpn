#[allow(dead_code)]
#[path = "src/art.rs"]
mod art;

#[cfg(feature = "standalone")]
fn embed_core() -> std::io::Result<()> {
    use flate2::{write::DeflateEncoder, Compression};
    use std::{fs::File, io, path::PathBuf};
    println!("cargo:rerun-if-changed=core/sing-box.exe");
    let dest =
        PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("sing-box.deflate");
    let mut src = File::open("core/sing-box.exe")?;
    let mut encoder = DeflateEncoder::new(File::create(dest)?, Compression::fast());
    io::copy(&mut src, &mut encoder)?;
    encoder.finish()?;
    Ok(())
}

fn main() {
    #[cfg(feature = "standalone")]
    embed_core().expect("Для сборки со встроенным ядром выполните tools/package.ps1");
    println!("cargo:rerun-if-changed=src/art.rs");
    println!("cargo:rerun-if-changed=build.rs");
    let mut pixels = [0u32; 32 * 32];
    art::logo(|x, y, rgb| {
        if x < 32 && y < 32 {
            pixels[(32 * y + x) as usize] = rgb | 0xff000000
        }
    });
    let mut ico = vec![0, 0, 1, 0, 1, 0, 32, 32, 0, 0, 1, 0, 32, 0];
    for n in [
        40u32 + 4096 + 128,
        22,
        40,
        32,
        64,
        0x200001,
        0,
        4096,
        0,
        0,
        0,
        0,
    ] {
        ico.extend(n.to_le_bytes());
    }
    for line in pixels.as_chunks::<32>().0.iter().rev() {
        for pixel in line {
            ico.extend(pixel.to_le_bytes())
        }
    }
    for line in pixels.as_chunks::<32>().0.iter().rev() {
        for byte in line.as_chunks::<8>().0 {
            ico.push(
                byte.iter()
                    .fold(0, |mask, p| (mask << 1) | u8::from(*p == 0)),
            );
        }
    }
    let path = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("vip.ico");
    std::fs::write(&path, ico).unwrap();
    let mut res = winresource::WindowsResource::new();
    res.set_icon(path.to_str().unwrap())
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
