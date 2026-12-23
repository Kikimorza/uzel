//! Disk queue of encrypted envelopes, delete tombstones, owners and blobs.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const MAX_DATA: usize = 96 * 1024;
pub const POW_BITS: u32 = 16;
pub const DAY: u64 = 86_400;
const BASIC_DAYS: u64 = 7;
const OWNER_DAYS: u64 = 90;
const BASIC_QUEUE: (u32, u64) = (600, 24 << 20);
const OWNER_QUEUE: (u32, u64) = (5000, 512 << 20);
const MAX_TOMBSTONES: usize = 200_000;
const MAX_OWNERS: usize = 32;
const MAX_MAILBOXES: usize = 100_000;
/// Each envelope costs a file and an index entry; charge for it so tiny floods hit the quota.
const OVERHEAD: u64 = 1024;
pub const MAX_BLOB: u64 = 101 << 20;
const MAX_BLOBS_TOTAL: u64 = 20 << 30;

#[derive(Serialize, Deserialize, Clone)]
pub struct Envelope {
    pub to: String,
    pub data: String,
    pub ts: u64,
    pub pow: u64,
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Every identifier that reaches the filesystem must pass this check.
pub fn is_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn verify_sig(id: &str, msg: &[u8], sig_b64: &str) -> bool {
    let Ok(pk) = hex::decode(id) else { return false };
    let Ok(pk) = <[u8; 32]>::try_from(pk) else { return false };
    let Ok(pk) = VerifyingKey::from_bytes(&pk) else { return false };
    let Ok(sig) = B64.decode(sig_b64) else { return false };
    let Ok(sig) = Signature::from_slice(&sig) else { return false };
    pk.verify_strict(msg, &sig).is_ok()
}

fn leading_zero_bits(h: &[u8]) -> u32 {
    let mut n = 0;
    for b in h {
        n += b.leading_zeros();
        if *b != 0 {
            break;
        }
    }
    n
}

impl Envelope {
    /// Returns the envelope id if the envelope is well formed and carries enough proof of work.
    pub fn check(&self) -> Result<String, &'static str> {
        if !is_id(&self.to) {
            return Err("bad recipient");
        }
        if self.data.len() > MAX_DATA * 4 / 3 + 4 {
            return Err("too large");
        }
        let data = B64.decode(&self.data).map_err(|_| "bad data")?;
        let t = now();
        if self.ts > t + 600 || self.ts + OWNER_DAYS * DAY < t {
            return Err("bad time");
        }
        let mut h = Sha256::new();
        h.update(hex::decode(&self.to).map_err(|_| "bad recipient")?);
        h.update(&data);
        h.update(self.ts.to_be_bytes());
        let id = h.finalize();
        let mut p = Sha256::new();
        p.update(id);
        p.update(self.pow.to_be_bytes());
        if leading_zero_bits(&p.finalize()) < POW_BITS {
            return Err("no proof of work");
        }
        Ok(hex::encode(id))
    }
}

pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(data)?;
    fs::rename(tmp, path)
}

pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).expect("system RNG");
    hex::encode(b)
}

pub fn owner_token(data: &Path) -> Result<String, String> {
    fs::create_dir_all(data).map_err(|e| e.to_string())?;
    let p = data.join("owner.token");
    if let Ok(s) = fs::read_to_string(&p) {
        if s.trim().len() >= 48 {
            return Ok(s.trim().to_string());
        }
    }
    let t = random_hex(24);
    write_private(&p, t.as_bytes()).map_err(|e| e.to_string())?;
    Ok(t)
}

pub struct Store {
    dir: PathBuf,
    max_store: u64,
    /// recipient -> id -> (timestamp, size)
    queue: HashMap<String, HashMap<String, (u64, u64)>>,
    total: u64,
    dead: HashMap<String, u64>,
    owners: HashSet<String>,
}

impl Store {
    pub fn open(dir: &Path, max_store: u64) -> std::io::Result<Self> {
        for sub in ["q", "dead", "blobs"] {
            fs::create_dir_all(dir.join(sub))?;
        }
        let mut s = Store {
            dir: dir.into(),
            max_store,
            queue: HashMap::new(),
            total: 0,
            dead: HashMap::new(),
            owners: fs::read_to_string(dir.join("owners"))
                .unwrap_or_default()
                .lines()
                .filter(|l| is_id(l))
                .map(String::from)
                .collect(),
        };
        for r in fs::read_dir(dir.join("q"))?.flatten() {
            let to = r.file_name().to_string_lossy().into_owned();
            for f in fs::read_dir(r.path())?.flatten() {
                let id = f.file_name().to_string_lossy().into_owned();
                let env = fs::read(f.path()).ok().and_then(|b| serde_json::from_slice::<Envelope>(&b).ok());
                match env {
                    Some(e) if is_id(&to) && is_id(&id) => {
                        let size = e.data.len() as u64 + OVERHEAD;
                        s.total += size;
                        s.queue.entry(to.clone()).or_default().insert(id, (e.ts, size));
                    }
                    _ => {
                        let _ = fs::remove_file(f.path());
                    }
                }
            }
        }
        for f in fs::read_dir(dir.join("dead"))?.flatten() {
            let t = f
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or_else(now);
            s.dead.insert(f.file_name().to_string_lossy().into_owned(), t);
        }
        Ok(s)
    }

    pub fn is_owner(&self, id: &str) -> bool {
        self.owners.contains(id)
    }

    pub fn add_owner(&mut self, id: &str) -> bool {
        if self.owners.contains(id) {
            return true;
        }
        if self.owners.len() >= MAX_OWNERS {
            return false;
        }
        self.owners.insert(id.into());
        let list: Vec<&str> = self.owners.iter().map(String::as_str).collect();
        write_private(&self.dir.join("owners"), list.join("\n").as_bytes()).is_ok()
    }

    /// Ok(true) if stored now, Ok(false) if already known or already delivered.
    pub fn put(&mut self, id: &str, env: &Envelope) -> Result<bool, &'static str> {
        if self.dead.contains_key(&format!("{}_{id}", env.to)) {
            return Ok(false);
        }
        let owner = self.owners.contains(&env.to);
        let days = if owner { OWNER_DAYS } else { BASIC_DAYS };
        if env.ts + days * DAY < now() {
            return Ok(false);
        }
        let (max_n, max_b) = if owner { OWNER_QUEUE } else { BASIC_QUEUE };
        let size = env.data.len() as u64 + OVERHEAD;
        let q = self.queue.get(&env.to);
        if q.is_none() && !owner && self.queue.len() >= MAX_MAILBOXES {
            return Err("server busy");
        }
        if q.is_some_and(|q| q.contains_key(id)) {
            return Ok(false);
        }
        let used: u64 = q.map(|q| q.values().map(|v| v.1).sum()).unwrap_or(0);
        if q.map(|q| q.len() as u32).unwrap_or(0) >= max_n || used + size > max_b {
            return Err("mailbox full");
        }
        if self.total + size > self.max_store {
            return Err("server full");
        }
        let dir = self.dir.join("q").join(&env.to);
        fs::create_dir_all(&dir).map_err(|_| "disk")?;
        let bytes = serde_json::to_vec(env).map_err(|_| "encode")?;
        write_private(&dir.join(id), &bytes).map_err(|_| "disk")?;
        self.total += size;
        self.queue.entry(env.to.clone()).or_default().insert(id.into(), (env.ts, size));
        Ok(true)
    }

    fn remove(&mut self, to: &str, id: &str) {
        if let Some(q) = self.queue.get_mut(to) {
            if let Some((_, size)) = q.remove(id) {
                self.total -= size;
                let _ = fs::remove_file(self.dir.join("q").join(to).join(id));
            }
            if q.is_empty() {
                self.queue.remove(to);
                let _ = fs::remove_dir(self.dir.join("q").join(to));
            }
        }
    }

    /// Caller must have verified the recipient's signature. Returns true if new.
    pub fn ack(&mut self, to: &str, id: &str) -> bool {
        let key = format!("{to}_{id}");
        if self.dead.contains_key(&key) {
            return false;
        }
        let known = self.queue.get(to).is_some_and(|q| q.contains_key(id));
        // Unknown ids are remembered too (the ack may outrun the envelope), up to a cap.
        if !known && self.dead.len() >= MAX_TOMBSTONES {
            return false;
        }
        self.remove(to, id);
        let _ = fs::write(self.dir.join("dead").join(&key), b"");
        self.dead.insert(key, now());
        true
    }

    fn load(&self, to: &str, id: &str) -> Option<Envelope> {
        serde_json::from_slice(&fs::read(self.dir.join("q").join(to).join(id)).ok()?).ok()
    }

    /// (recipient, id) of queued envelopes, oldest first.
    pub fn keys(&self, only: Option<&str>) -> Vec<(String, String)> {
        let pick = |to: &String, q: &HashMap<String, (u64, u64)>| -> Vec<(u64, String, String)> {
            q.iter().map(|(id, m)| (m.0, to.clone(), id.clone())).collect()
        };
        let mut v: Vec<(u64, String, String)> = match only {
            Some(o) => self.queue.get_key_value(o).map(|(to, q)| pick(to, q)).unwrap_or_default(),
            None => self.queue.iter().flat_map(|(to, q)| pick(to, q)).collect(),
        };
        v.sort();
        v.into_iter().map(|(_, to, id)| (to, id)).collect()
    }

    pub fn get(&self, to: &str, id: &str) -> Option<Envelope> {
        self.load(to, id)
    }

    pub fn expire(&mut self) {
        let t = now();
        let old: Vec<(String, String)> = self
            .queue
            .iter()
            .flat_map(|(to, q)| {
                let days = if self.owners.contains(to) { OWNER_DAYS } else { BASIC_DAYS };
                q.iter()
                    .filter(move |(_, m)| m.0 + days * DAY < t)
                    .map(move |(id, _)| (to.clone(), id.clone()))
            })
            .collect();
        for (to, id) in old {
            self.remove(&to, &id);
        }
        let dir = self.dir.join("dead");
        self.dead.retain(|k, at| {
            let keep = *at + (OWNER_DAYS + 1) * DAY > t;
            if !keep {
                let _ = fs::remove_file(dir.join(k));
            }
            keep
        });
        for f in fs::read_dir(self.dir.join("blobs")).into_iter().flatten().flatten() {
            let age = f.metadata().and_then(|m| m.modified()).ok().and_then(|m| m.elapsed().ok());
            if age.is_some_and(|a| a.as_secs() > OWNER_DAYS * DAY) {
                let _ = fs::remove_file(f.path());
            }
        }
    }

    fn blobs_total(&self) -> u64 {
        fs::read_dir(self.dir.join("blobs"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|f| f.metadata().ok())
            .map(|m| m.len())
            .sum()
    }

    pub fn blob_put(&mut self, id: &str, off: u64, data: &[u8]) -> Result<(), &'static str> {
        if !is_id(id) {
            return Err("bad blob id");
        }
        let p = self.dir.join("blobs").join(id);
        let len = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        if off != len {
            return Err("bad offset");
        }
        if len + data.len() as u64 > MAX_BLOB {
            return Err("too large");
        }
        // Full directory scan only when a new blob starts.
        if off == 0 && self.blobs_total() + MAX_BLOB > MAX_BLOBS_TOTAL {
            return Err("server full");
        }
        let mut f = fs::OpenOptions::new().create(true).append(true).open(p).map_err(|_| "disk")?;
        f.write_all(data).map_err(|_| "disk")
    }

    pub fn blob_get(&self, id: &str, off: u64) -> Result<(Vec<u8>, bool), &'static str> {
        if !is_id(id) {
            return Err("bad blob id");
        }
        let mut f = fs::File::open(self.dir.join("blobs").join(id)).map_err(|_| "no such blob")?;
        let len = f.metadata().map_err(|_| "disk")?.len();
        if off > len {
            return Err("bad offset");
        }
        f.seek(SeekFrom::Start(off)).map_err(|_| "disk")?;
        let mut buf = Vec::new();
        f.take(48 * 1024).read_to_end(&mut buf).map_err(|_| "disk")?;
        let eof = off + buf.len() as u64 >= len;
        Ok((buf, eof))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_like_ids() {
        assert!(!is_id("../../etc/passwd"));
        assert!(!is_id(&"A".repeat(64)));
        assert!(is_id(&"a0".repeat(32)));
    }

    #[test]
    fn rejects_missing_work() {
        let mut e = Envelope { to: "a".repeat(64), data: B64.encode(b"x"), ts: now(), pow: 0 };
        let mut bad = 0;
        for pow in 0..20 {
            e.pow = pow;
            bad += e.check().is_err() as u32;
        }
        assert!(bad >= 19);
    }
}
