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
