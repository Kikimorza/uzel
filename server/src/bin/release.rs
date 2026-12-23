//! Offline release tool. The secret key never leaves the maintainer's machine.
//!   uzel-release keygen <secret-file>
//!   uzel-release sign <secret-file> <version> <min-version> <out-dir> <arch>=<binary>...
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::{fs, os::unix::fs::OpenOptionsExt, io::Write};

fn key(path: &str) -> Result<SigningKey, String> {
    let h = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let seed: [u8; 32] = hex::decode(h.trim()).ok().and_then(|v| v.try_into().ok()).ok_or("битый файл ключа")?;
    Ok(SigningKey::from_bytes(&seed))
}

fn run() -> Result<(), String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("keygen") => {
            let path = a.get(1).ok_or("keygen <файл>")?;
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
            let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
                .map_err(|e| format!("{path}: {e} (файл уже существует?)"))?;
            writeln!(f, "{}", hex::encode(seed)).map_err(|e| e.to_string())?;
            println!("{}", hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes()));
        }
        Some("pubkey") => println!("{}", hex::encode(key(a.get(1).ok_or("pubkey <файл>")?)?.verifying_key().to_bytes())),
        Some("sign") => {
            if a.len() < 6 { return Err("sign <ключ> <версия> <min> <папка> <arch>=<файл>...".into()); }
            let k = key(&a[1])?;
            let mut m = format!("product=uzel-server\nversion={}\nmin={}\n", a[2], a[3]);
            for spec in &a[5..] {
                let (arch, path) = spec.split_once('=').ok_or("arch=файл")?;
                let bin = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
                m += &format!("sha256-{arch}={}\n", hex::encode(Sha256::digest(bin)));
            }
            fs::write(format!("{}/manifest.txt", a[4]), &m).map_err(|e| e.to_string())?;
            fs::write(format!("{}/manifest.sig", a[4]), k.sign(m.as_bytes()).to_bytes()).map_err(|e| e.to_string())?;
        }
        _ => return Err("keygen | pubkey | sign".into()),
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() { eprintln!("ошибка: {e}"); std::process::exit(1); }
}
