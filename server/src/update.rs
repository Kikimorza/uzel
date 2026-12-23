//! Mandatory signed self-update from GitHub releases.
//! GitHub is only a mirror: nothing is installed unless the manifest carries a valid
//! signature of the release key that is compiled into this binary.
use crate::VERSION;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{fs, io::Read, os::unix::fs::PermissionsExt, process::Command, time::Duration};

const PUBKEY: Option<&str> = option_env!("UZEL_PUBKEY");
const REPO: Option<&str> = option_env!("UZEL_REPO");
const MAX_BINARY: u64 = 64 << 20;

fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.split('.').map(|p| p.parse::<u64>().ok());
    let r = (it.next()??, it.next()??, it.next()??);
    it.next().is_none().then_some(r)
}

/// Returns (version, sha256 of the binary for `arch`) if the signature is valid.
fn verify_manifest(manifest: &[u8], sig: &[u8], key: &[u8; 32], arch: &str) -> Result<(String, String, String), String> {
    let key = VerifyingKey::from_bytes(key).map_err(|e| e.to_string())?;
    let sig = Signature::from_slice(sig).map_err(|e| e.to_string())?;
    key.verify_strict(manifest, &sig).map_err(|_| "ПОДПИСЬ РЕЛИЗА НЕВЕРНА, обновление отклонено".to_string())?;
    let text = std::str::from_utf8(manifest).map_err(|e| e.to_string())?;
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
            .map(str::to_string)
            .ok_or_else(|| format!("в манифесте нет {k}"))
    };
    if field("product")? != "uzel-server" {
        return Err("манифест от другого продукта".into());
    }
    let version = field("version")?;
    let min = field("min").unwrap_or_else(|_| version.clone());
    Ok((version, field(&format!("sha256-{arch}"))?, min))
}

fn fetch(url: &str, max: u64) -> Result<Vec<u8>, String> {
    let resp = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(300))
        .https_only(!cfg!(feature = "test-base"))
        .build()
        .get(url)
        .call()
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    resp.into_reader().take(max + 1).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    if buf.len() as u64 > max {
        return Err("файл слишком большой".into());
    }
    Ok(buf)
}

fn ok(cmd: &mut Command) -> bool {
    cmd.status().is_ok_and(|s| s.success())
}

pub fn parse_ver(v: &str) -> Option<(u64, u64, u64)> {
    parse_version(v)
}

pub fn run(args: &[String]) -> Result<(), String> {
    let (Some(pubkey), Some(repo)) = (PUBKEY, REPO) else {
        return Err("бинарник собран без ключа релизов (UZEL_PUBKEY/UZEL_REPO)".into());
    };
    let key: [u8; 32] = hex::decode(pubkey)
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or("неверный UZEL_PUBKEY")?;
    let arch = std::env::consts::ARCH;
    let base = format!("https://raw.githubusercontent.com/{repo}/main/release");
    // Test builds only (never shipped): lets the integration test serve releases from localhost.
    #[cfg(feature = "test-base")]
    let base = std::env::var("UZEL_TEST_BASE").unwrap_or(base);
    let manifest = fetch(&format!("{base}/manifest.txt"), 4096)?;
    let sig = fetch(&format!("{base}/manifest.sig"), 64)?;
    let (version, sha, min) = verify_manifest(&manifest, &sig, &key, arch)?;
    let new = parse_version(&version).ok_or("неверная версия")?;
    // Remember the signed minimum: the server stops serving if it stays below it for too long.
    let state = args.windows(2).find(|w| w[0] == "--state").map(|w| w[1].as_str()).unwrap_or("/etc/uzel");
    if let Some(m) = parse_version(&min) {
        let _ = fs::create_dir_all(state);
        let p = std::path::Path::new(state).join("required");
        // Only ever raised: replaying an older signed manifest cannot lower it or reset the 48h clock.
        let cur = fs::read_to_string(&p).ok().and_then(|c| parse_version(c.trim()));
        if cur.is_none_or(|c| m > c) {
            let _ = fs::write(&p, &min);
        }
    }
    // Strictly newer only: an old signed release cannot be replayed to downgrade.
    if new <= parse_version(VERSION).ok_or("неверная версия")? {
        println!("актуальная версия {VERSION}");
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let bad = exe.with_file_name("bad-version");
    if fs::read_to_string(&bad).is_ok_and(|b| b.trim() == version) {
        return Err(format!("версия {version} уже не прошла проверку, ждём следующую"));
    }
    let bin = fetch(&format!("{base}/uzel-server-{arch}"), MAX_BINARY)?;
    if hex::encode(Sha256::digest(&bin)) != sha {
        return Err("контрольная сумма не совпала".into());
    }
    let (next, prev) = (exe.with_extension("new"), exe.with_extension("prev"));
    fs::write(&next, &bin).map_err(|e| e.to_string())?;
    fs::set_permissions(&next, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    let out = Command::new(&next).arg("--version").output().map_err(|e| e.to_string())?;
    if String::from_utf8_lossy(&out.stdout).trim() != version {
        let _ = fs::remove_file(&next);
        return Err("новый бинарник не запускается или версия не та".into());
    }
    fs::copy(&exe, &prev).map_err(|e| e.to_string())?;
    fs::rename(&next, &exe).map_err(|e| e.to_string())?;
    let restarted = ok(Command::new("systemctl").args(["restart", "uzel"]));
    std::thread::sleep(Duration::from_secs(5));
    let mut health = Command::new(&exe);
    health.arg("health").args(args);
    if !restarted || !ok(&mut health) {
        fs::rename(&prev, &exe).map_err(|e| e.to_string())?;
        let _ = fs::write(&bad, &version);
        ok(Command::new("systemctl").args(["restart", "uzel"]));
        return Err(format!("версия {version} не поднялась, откат на {VERSION}"));
    }
    println!("обновлено {VERSION} -> {version}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn only_correctly_signed_manifest_is_accepted() {
        let k = SigningKey::from_bytes(&[7; 32]);
        let m = b"product=uzel-server\nversion=2.0.0\nsha256-x86_64=ab\n";
        let sig = k.sign(m).to_bytes();
        let pk = k.verifying_key().to_bytes();
        assert_eq!(verify_manifest(m, &sig, &pk, "x86_64").unwrap(), ("2.0.0".into(), "ab".into(), "2.0.0".into()));
        let mut forged = m.to_vec();
        forged[30] ^= 1;
        assert!(verify_manifest(&forged, &sig, &pk, "x86_64").is_err());
        let other = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        assert!(verify_manifest(m, &sig, &other, "x86_64").is_err());
    }

    #[test]
    fn versions_compare_numerically() {
        assert!(parse_version("1.10.0") > parse_version("1.9.9"));
        assert!(parse_version("1.0").is_none());
    }
}
