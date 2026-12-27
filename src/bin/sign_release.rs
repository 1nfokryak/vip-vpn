use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

const ASSET_EXE: &str = "VIP.VPN.by.mistmanager.exe";
const SIG_PREFIX: &str = "vip-vpn-sig-v1";
const SIG_CANONICAL_HEADER: &str = "vip-vpn-windows-update-v1";
const HASH_BUF_SIZE: usize = 64 * 1024;

fn validate_tag(tag: &str) -> Result<()> {
    ensure!(
        !tag.is_empty() && !tag.chars().any(|c| c.is_whitespace() || c.is_control()),
        "Некорректный тег релиза: {tag:?}"
    );
    Ok(())
}

fn canonical_message(tag: &str, size: u64, sha256_hex: &str) -> Vec<u8> {
    format!(
        "{SIG_CANONICAL_HEADER}\ntag={tag}\nasset={ASSET_EXE}\nsize={size}\nsha256={}\n",
        sha256_hex.to_ascii_lowercase()
    )
    .into_bytes()
}

fn hash_file(path: &Path) -> Result<(u64, String)> {
    let mut file =
        File::open(path).with_context(|| format!("Не удалось открыть файл {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_BUF_SIZE];
    let mut size: u64 = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("Ошибка чтения файла {}", path.display()));
            }
        };
        size = size
            .checked_add(n as u64)
            .ok_or_else(|| anyhow!("Размер файла превышает допустимый предел"))?;
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok((size, hex))
}

fn decode_pubkey_hex(hex: &str) -> Result<[u8; 32]> {
    let clean = hex.trim();
    ensure!(
        clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()),
        "Публичный ключ должен состоять ровно из 64 шестнадцатеричных символов"
    );
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .context("Ошибка разбора шестнадцатеричного публичного ключа")?;
    }
    ensure!(
        out.iter().any(|&b| b != 0),
        "Публичный ключ состоит из одних нулей (заглушка)"
    );
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn format_rust_array(bytes: &[u8]) -> String {
    let mut out = String::from("[\n");
    for chunk in bytes.chunks(8) {
        out.push_str("    ");
        for (i, b) in chunk.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            use std::fmt::Write as _;
            let _ = write!(&mut out, "0x{b:02x}");
        }
        out.push_str(",\n");
    }
    out.push(']');
    out
}

fn parse_signature(text: &str) -> Result<[u8; 64]> {
    let mut non_empty = text
        .lines()
        .map(|l| l.trim_matches(|c: char| c == '\u{feff}' || c.is_whitespace()))
        .filter(|l| !l.is_empty());
    let line = non_empty
        .next()
        .ok_or_else(|| anyhow!("Файл подписи пуст"))?;
    ensure!(
        non_empty.next().is_none(),
        "Файл подписи содержит лишние строки"
    );
    let mut parts = line.split_whitespace();
    let prefix = parts.next().unwrap_or_default();
    let encoded = parts
        .next()
        .ok_or_else(|| anyhow!("В файле подписи отсутствует значение подписи"))?;
    if prefix != SIG_PREFIX || parts.next().is_some() {
        bail!("Некорректный формат файла подписи");
    }
    let decoded = STANDARD
        .decode(encoded)
        .context("Подпись не является корректной строкой Base64")?;
    let sig: [u8; 64] = decoded
        .try_into()
        .map_err(|_| anyhow!("Некорректная длина подписи Ed25519 (ожидалось 64 байта)"))?;
    Ok(sig)
}

fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Не удалось создать папку {}", parent.display()))?;
        }
    }
    Ok(())
}

fn cmd_keygen(pk8_path: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(pk8_path).is_err(),
        "Файл ключа {} уже существует. Перезапись запрещена.",
        pk8_path.display()
    );
    ensure_parent_dir(pk8_path)?;

    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| anyhow!("Не удалось сгенерировать ключевую пару Ed25519"))?;
    let key_pair = Ed25519KeyPair::from_pkcs8(doc.as_ref())
        .map_err(|_| anyhow!("Сгенерированный ключ PKCS#8 не прошёл проверку"))?;

    let mut file = File::create_new(pk8_path)
        .with_context(|| format!("Не удалось создать файл ключа {}", pk8_path.display()))?;
    file.write_all(doc.as_ref())
        .with_context(|| format!("Не удалось записать ключ в {}", pk8_path.display()))?;
    file.sync_all()
        .with_context(|| format!("Не удалось сохранить ключ {} на диск", pk8_path.display()))?;
    drop(file);

    let pubkey = key_pair.public_key().as_ref();
    let hex = encode_hex(pubkey);
    println!("PUBKEY_HEX={hex}");
    println!(
        "pub const UPDATE_SIGNING_PUBKEY: [u8; 32] = {};",
        format_rust_array(pubkey)
    );
    Ok(())
}

fn cmd_sign(pk8_path: &Path, tag: &str, exe_path: &Path, out_sig_path: &Path) -> Result<()> {
    validate_tag(tag)?;
    let pkcs8 = Zeroizing::new(
        fs::read(pk8_path)
            .with_context(|| format!("Не удалось прочитать ключ {}", pk8_path.display()))?,
    );
    let key_pair = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| anyhow!("Некорректный закрытый ключ Ed25519 (PKCS#8)"))?;

    let (size, sha256) = hash_file(exe_path)?;
    let payload = canonical_message(tag, size, &sha256);
    let sig = key_pair.sign(&payload);
    let content = format!("{SIG_PREFIX} {}\n", STANDARD.encode(sig.as_ref()));

    ensure_parent_dir(out_sig_path)?;
    let mut out = File::create(out_sig_path)
        .with_context(|| format!("Не удалось создать файл подписи {}", out_sig_path.display()))?;
    out.write_all(content.as_bytes())
        .with_context(|| format!("Не удалось записать подпись в {}", out_sig_path.display()))?;
    out.sync_all()
        .with_context(|| format!("Не удалось сохранить подпись {}", out_sig_path.display()))?;

    println!(
        "Подписан {} (tag={tag}, size={size}, sha256={sha256}) -> {}",
        exe_path.display(),
        out_sig_path.display()
    );
    Ok(())
}

fn cmd_verify(pubkey_hex: &str, tag: &str, exe_path: &Path, sig_path: &Path) -> Result<()> {
    validate_tag(tag)?;
    let pubkey = decode_pubkey_hex(pubkey_hex)?;
    let sig_text = fs::read_to_string(sig_path)
        .with_context(|| format!("Не удалось прочитать файл подписи {}", sig_path.display()))?;
    let sig = parse_signature(&sig_text)?;
    let (size, sha256) = hash_file(exe_path)?;
    let payload = canonical_message(tag, size, &sha256);

    UnparsedPublicKey::new(&ED25519, &pubkey)
        .verify(&payload, &sig)
        .map_err(|_| anyhow!("Цифровая подпись недействительна"))?;

    println!(
        "Подпись действительна: {} (tag={tag}, size={size}, sha256={sha256})",
        exe_path.display()
    );
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<std::ffi::OsString> = env::args_os().skip(1).collect();
    let usage = "Использование:\n  sign-release keygen <pk8-path>\n  sign-release sign <pk8-path> <tag> <exe-path> <out-sig-path>\n  sign-release verify <pubkey-hex> <tag> <exe-path> <sig-path>";
    let cmd = args
        .first()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow!("{usage}"))?;
    match cmd {
        "keygen" if args.len() == 2 => cmd_keygen(Path::new(&args[1])),
        "sign" if args.len() == 5 => {
            let tag = args[2]
                .to_str()
                .ok_or_else(|| anyhow!("Тег должен быть корректной строкой UTF-8"))?;
            cmd_sign(
                Path::new(&args[1]),
                tag,
                Path::new(&args[3]),
                Path::new(&args[4]),
            )
        }
        "verify" if args.len() == 5 => {
            let pubkey_hex = args[1]
                .to_str()
                .ok_or_else(|| anyhow!("Публичный ключ должен быть строкой UTF-8"))?;
            let tag = args[2]
                .to_str()
                .ok_or_else(|| anyhow!("Тег должен быть корректной строкой UTF-8"))?;
            cmd_verify(pubkey_hex, tag, Path::new(&args[3]), Path::new(&args[4]))
        }
        _ => bail!("{usage}"),
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Ошибка: {err:#}");
        std::process::exit(1);
    }
}
