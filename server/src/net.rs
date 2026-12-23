//! TLS listener, client protocol, server mesh and LAN discovery.
use crate::{
    store::{self, is_id, random_hex, verify_sig, Envelope, Store},
    Config, VERSION,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    DigitallySignedStruct, SignatureScheme,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const PROTO: u64 = 1;
const MAX_LINE: usize = 200 * 1024;
const MAX_CONNS: usize = 1000;
const MAX_CONNS_PER_IP: usize = 32;
const MAX_PEERS: usize = 64;
const MAX_HOPS: u64 = 6;
const RATE: f64 = 200.0;
const BURST: f64 = 2000.0;

type Tx = mpsc::Sender<String>;

#[derive(Default)]
struct Shared {
    subs: HashMap<String, Vec<(u64, Tx)>>,
    /// fingerprint -> (address, outbound queue)
    peers: HashMap<String, (String, Tx)>,
    conns: HashMap<IpAddr, usize>,
    buckets: HashMap<IpAddr, (f64, Instant)>,
}

struct Server {
    store: Mutex<Store>,
    shared: Mutex<Shared>,
    fp: String,
    port: u16,
    token: String,
    powerful: bool,
    next_conn: AtomicU64,
}

/// Rate limits treat a whole IPv6 /64 as one client.
fn bucket_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v) => {
            let mut s = v.segments();
            s[4..].fill(0);
            IpAddr::V6(s.into())
        }
        v4 => v4,
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[allow(deprecated)] // ring is deliberate: small and portable; TLS here protects metadata only
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

// ---------- identity ----------

pub fn identity(dir: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let (c, k) = (dir.join("cert.der"), dir.join("key.der"));
    match (std::fs::read(&c), std::fs::read(&k)) {
        (Ok(cert), Ok(key)) => return Ok((cert, key)),
        (Err(_), Err(_)) => {}
        _ => return Err("сертификат или ключ нечитаемы; удалять нужно оба файла вручную".into()),
    }
    let g = rcgen::generate_simple_self_signed(vec!["uzel".to_string()]).map_err(|e| e.to_string())?;
    let (cert, key) = (g.cert.der().to_vec(), g.key_pair.serialize_der());
    store::write_private(&k, &key).map_err(|e| e.to_string())?;
    store::write_private(&c, &cert).map_err(|e| e.to_string())?;
    Ok((cert, key))
}

pub fn fingerprint(cert: &[u8]) -> String {
    hex::encode(Sha256::digest(cert))
}

/// Trusts exactly one certificate, identified by its SHA-256.
#[derive(Debug)]
struct Pinned(String);

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if fingerprint(cert) == self.0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("fingerprint mismatch".into()))
        }
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &provider().signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &provider().signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider().signature_verification_algorithms.supported_schemes()
    }
}

async fn dial(addr: &str, fp: &str) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned(fp.into())))
        .with_no_client_auth();
    let fut = async {
        let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let name = ServerName::try_from("uzel").map_err(|e| e.to_string())?;
        TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.map_err(|e| e.to_string())
    };
    timeout(Duration::from_secs(10), fut).await.map_err(|_| "timeout".to_string())?
}

// ---------- framing ----------

async fn read_line<R: AsyncRead + Unpin>(r: &mut BufReader<R>) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let n = (&mut *r).take(MAX_LINE as u64).read_until(b'\n', &mut line).await.ok()?;
    (n > 0 && line.ends_with(b"\n")).then_some(line)
}

async fn writer<W: AsyncWrite + Unpin>(mut w: W, mut rx: mpsc::Receiver<String>) {
    while let Some(mut s) = rx.recv().await {
        s.push('\n');
        let io = async {
            w.write_all(s.as_bytes()).await?;
            if rx.is_empty() {
                w.flush().await?;
            }
            Ok::<_, std::io::Error>(())
        };
        if !matches!(timeout(Duration::from_secs(60), io).await, Ok(Ok(()))) {
            break;
        }
    }
    let _ = w.shutdown().await;
}

// ---------- delivery ----------

impl Server {
    fn allow(&self, ip: IpAddr) -> bool {
        let mut s = lock(&self.shared);
        let t = Instant::now();
        let b = s.buckets.entry(ip).or_insert((BURST, t));
        b.0 = (b.0 + t.duration_since(b.1).as_secs_f64() * RATE).min(BURST);
        b.1 = t;
        if b.0 < 1.0 {
            return false;
        }
        b.0 -= 1.0;
        true
    }

    fn accept_envelope(&self, env: Envelope, hops: u64) -> Result<String, &'static str> {
        let id = env.check()?;
        if lock(&self.store).put(&id, &env)? {
            let msg = json!({"t":"msg","env":env}).to_string();
            let mut s = lock(&self.shared);
            if let Some(v) = s.subs.get_mut(&env.to) {
                // A subscriber that cannot keep up is dropped; it refetches on reconnect.
                v.retain(|(_, tx)| tx.try_send(msg.clone()).is_ok());
            }
            if hops < MAX_HOPS {
                let fwd = json!({"t":"relay","env":env,"hops":hops + 1}).to_string();
                for (_, tx) in s.peers.values() {
                    let _ = tx.try_send(fwd.clone());
                }
            }
        }
        Ok(id)
    }

    fn accept_ack(&self, to: &str, id: &str, sig: &str) {
        if !is_id(to) || !is_id(id) || !verify_sig(to, format!("uzel-ack-v1{id}").as_bytes(), sig) {
            return;
        }
        if lock(&self.store).ack(to, id) {
            let fwd = json!({"t":"relay_ack","to":to,"id":id,"sig":sig}).to_string();
            for (_, tx) in lock(&self.shared).peers.values() {
                let _ = tx.try_send(fwd.clone());
            }
        }
    }

    fn peer_list(&self) -> Value {
        let s = lock(&self.shared);
        Value::Array(s.peers.iter().map(|(fp, (a, _))| json!({"addr":a,"fp":fp})).collect())
    }
}

// ---------- mesh ----------

fn add_peer(srv: &Arc<Server>, addr: String, fp: String, permanent: bool) {
    if fp == srv.fp || !is_id(&fp) || addr.len() > 255 {
        return;
    }
    let (tx, rx) = mpsc::channel(1024);
    {
        let mut s = lock(&srv.shared);
        if s.peers.contains_key(&fp) || (!permanent && s.peers.len() >= MAX_PEERS) {
            return;
        }
        s.peers.insert(fp.clone(), (addr.clone(), tx));
    }
    tokio::spawn(peer_link(srv.clone(), addr, fp, rx, permanent));
}

async fn peer_link(srv: Arc<Server>, addr: String, fp: String, mut rx: mpsc::Receiver<String>, permanent: bool) {
    let mut failures = 0u32;
    loop {
        if let Ok(tls) = dial(&addr, &fp).await {
            failures = 0;
            let _ = peer_session(&srv, tls, &mut rx, permanent).await;
        } else {
            failures += 1;
        }
        if !permanent && failures >= 10 {
            lock(&srv.shared).peers.remove(&fp);
            return;
        }
        tokio::time::sleep(Duration::from_secs(5 * u64::from(failures.clamp(1, 12)))).await;
    }
}

async fn peer_session(
    srv: &Arc<Server>,
    tls: tokio_rustls::client::TlsStream<TcpStream>,
    rx: &mut mpsc::Receiver<String>,
    permanent: bool,
) -> Option<()> {
    let (r, mut w) = tokio::io::split(tls);
    let mut r = BufReader::new(r);
    let hello: Value = serde_json::from_slice(&read_line(&mut r).await?).ok()?;
    if hello["proto"].as_u64()? != PROTO {
        return None;
    }
    async fn send<W: AsyncWrite + Unpin>(w: &mut W, v: &str) -> Option<()> {
        let io = async {
            w.write_all(v.as_bytes()).await?;
            w.write_all(b"\n").await?;
            w.flush().await
        };
        timeout(Duration::from_secs(30), io).await.ok()?.ok()
    }
    send(&mut w, &json!({"t":"announce","port":srv.port,"fp":srv.fp}).to_string()).await?;
    send(&mut w, r#"{"t":"peers"}"#).await?;

    // Replies are read on their own task so that writing the backlog can never deadlock.
    let reader_srv = srv.clone();
    let mut reader = tokio::spawn(async move {
        while let Some(line) = read_line(&mut r).await {
            let Ok(v) = serde_json::from_slice::<Value>(&line) else { break };
            if v["t"] == "peers" {
                for p in v["list"].as_array().into_iter().flatten().take(MAX_PEERS) {
                    let (Some(a), Some(f)) = (p["addr"].as_str(), p["fp"].as_str()) else { continue };
                    // Gossiped addresses must be public literal IPs.
                    if a.parse::<SocketAddr>().is_ok_and(|a| is_public(a.ip())) {
                        add_peer(&reader_srv, a.into(), f.into(), false);
                    }
                }
            }
        }
    });

    let session = async {
        // Paced below the receiver's rate limit.
        // Only servers the operator chose by hand get the stored backlog; self-announced peers get the live feed.
        let backlog = if permanent { lock(&srv.store).keys(None) } else { Vec::new() };
        for (to, id) in backlog {
            let env = lock(&srv.store).get(&to, &id);
            if let Some(env) = env {
                send(&mut w, &json!({"t":"relay","env":env,"hops":1}).to_string()).await?;
                tokio::time::sleep(Duration::from_millis(8)).await;
            }
        }
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                m = rx.recv() => send(&mut w, &m?).await?,
                _ = tick.tick() => send(&mut w, r#"{"t":"ping"}"#).await?,
            }
        }
        #[allow(unreachable_code)]
        Some(())
    };
    tokio::select! {
        _ = session => {}
        _ = &mut reader => {}
    }
    reader.abort();
    Some(())
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified()
                || v.is_broadcast() || v.is_multicast() || (v.octets()[0] == 100 && (v.octets()[1] & 0xc0) == 64))
        }
        IpAddr::V6(v) => (v.segments()[0] & 0xe000) == 0x2000,
    }
}

// ---------- connections ----------

async fn connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(srv: Arc<Server>, io: S, ip: IpAddr, real: IpAddr) {
    let conn = srv.next_conn.fetch_add(1, Ordering::Relaxed);
    let (r, w) = tokio::io::split(io);
    let mut r = BufReader::new(r);
    let (tx, rx) = mpsc::channel::<String>(256);
    let mut wt = tokio::spawn(writer(w, rx));
    let nonce = random_hex(32);
    let hello = json!({"t":"hello","proto":PROTO,"ver":VERSION,"nonce":nonce,"powerful":srv.powerful});
    let _ = tx.send(hello.to_string()).await;
    let mut user: Option<String> = None;
    let mut is_peer = false;

    loop {
        let idle = if user.is_some() || is_peer { 300 } else { 30 };
        let line = tokio::select! {
            l = timeout(Duration::from_secs(idle), read_line(&mut r)) => match l { Ok(Some(l)) => l, _ => break },
            _ = &mut wt => break,
        };
        while !srv.allow(ip) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&line) else { break };
        let reply = match v["t"].as_str().unwrap_or("") {
            "ping" => Some(json!({"t":"pong"})),
            "auth" if user.is_none() => {
                let id = v["id"].as_str().unwrap_or("");
                // The signature covers this server's certificate, so it cannot be replayed elsewhere.
                let msg = format!("uzel-auth-v1{nonce}{}", srv.fp);
                if !is_id(id) || !verify_sig(id, msg.as_bytes(), v["sig"].as_str().unwrap_or("")) {
                    break;
                }
                let premium = {
                    let mut st = lock(&srv.store);
                    if v["owner"].as_str().is_some_and(|t| ct_eq(t, &srv.token)) {
                        st.add_owner(id);
                    }
                    st.is_owner(id) && srv.powerful
                };
                user = Some(id.to_string());
                let _ = tx.send(json!({"t":"ok","premium":premium}).to_string()).await;
                lock(&srv.shared).subs.entry(id.into()).or_default().push((conn, tx.clone()));
                let keys = lock(&srv.store).keys(Some(id));
                for (to, mid) in keys {
                    let env = lock(&srv.store).get(&to, &mid);
                    if let Some(env) = env {
                        if tx.send(json!({"t":"msg","env":env}).to_string()).await.is_err() {
                            break;
                        }
                    }
                }
                None
            }
            "send" | "relay" => {
                let relay = v["t"] == "relay";
                let hops = if relay { v["hops"].as_u64().unwrap_or(MAX_HOPS).max(1) } else { 0 };
                let res = serde_json::from_value::<Envelope>(v["env"].clone())
                    .map_err(|_| "bad envelope")
                    .and_then(|e| srv.accept_envelope(e, hops));
                match (relay, res) {
                    (true, _) => None,
                    (false, Ok(id)) => Some(json!({"t":"sent","id":id})),
                    (false, Err(e)) => Some(json!({"t":"err","e":e})),
                }
            }
            "ack" => {
                if let Some(u) = &user {
                    srv.accept_ack(u, v["id"].as_str().unwrap_or(""), v["sig"].as_str().unwrap_or(""));
                }
                None
            }
            "relay_ack" => {
                let f = |k: &str| v[k].as_str().unwrap_or("").to_string();
                srv.accept_ack(&f("to"), &f("id"), &f("sig"));
                None
            }
            "announce" => {
                is_peer = true;
                if let (Some(p), Some(fp)) = (v["port"].as_u64(), v["fp"].as_str()) {
                    if let Ok(p) = u16::try_from(p) {
                        add_peer(&srv, SocketAddr::new(real.to_canonical(), p).to_string(), fp.into(), false);
                    }
                }
                None
            }
            "peers" => Some(json!({"t":"peers","list":srv.peer_list()})),
            "blob_put" => {
                let owner = user.as_deref().is_some_and(|u| lock(&srv.store).is_owner(u));
                let res = if !owner || !srv.powerful {
                    Err("premium only")
                } else {
                    B64.decode(v["data"].as_str().unwrap_or("")).map_err(|_| "bad data").and_then(|d| {
                        lock(&srv.store).blob_put(v["blob"].as_str().unwrap_or(""), v["off"].as_u64().unwrap_or(0), &d)
                    })
                };
                Some(match res {
                    Ok(()) => json!({"t":"blob_ok"}),
                    Err(e) => json!({"t":"err","e":e}),
                })
            }
            "blob_get" => {
                let blob = v["blob"].as_str().unwrap_or("");
                let off = v["off"].as_u64().unwrap_or(0);
                let res = lock(&srv.store).blob_get(blob, off);
                Some(match res {
                    Ok((d, eof)) => json!({"t":"blob","off":off,"data":B64.encode(d),"eof":eof}),
                    Err(e) => json!({"t":"err","e":e}),
                })
            }
            _ => break,
        };
        if let Some(reply) = reply {
            if tx.send(reply.to_string()).await.is_err() {
                break;
            }
        }
    }
    if let Some(u) = user {
        let mut s = lock(&srv.shared);
        if let Some(v) = s.subs.get_mut(&u) {
            v.retain(|(c, _)| *c != conn);
            if v.is_empty() {
                s.subs.remove(&u);
            }
        }
    }
    wt.abort();
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Premium needs a reasonably strong machine: 2+ cores and about 2 GB of RAM.
fn powerful() -> bool {
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let kb = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        })
        .unwrap_or(0);
    cores >= 2 && kb >= 1_800_000
}

/// Mandatory updates: once a signed release raised the minimum version, an outdated
/// server gets 48 hours to update and then stops serving until it does.
fn check_required(data: &Path) {
    let p = data.join("required");
    let (Ok(req), Ok(meta)) = (std::fs::read_to_string(&p), std::fs::metadata(&p)) else { return };
    let (Some(req), Some(cur)) = (crate::update::parse_ver(req.trim()), crate::update::parse_ver(VERSION)) else { return };
    let age = meta.modified().ok().and_then(|m| m.elapsed().ok()).unwrap_or_default();
    if cur < req && age > Duration::from_secs(48 * 3600) {
        eprintln!("версия {VERSION} устарела, обновление обязательно; сервер остановлен");
        std::process::exit(3);
    }
}

// ---------- LAN discovery ----------

/// Clients and servers broadcast "UZEL?1" padded to 128 bytes (no amplification);
/// servers answer "UZEL!1 <port> <fingerprint>".
async fn discovery(srv: Arc<Server>, port: u16) {
    let Ok(sock) = UdpSocket::bind(("0.0.0.0", port)).await else {
        eprintln!("обнаружение в локальной сети выключено: порт {port} занят");
        return;
    };
    let _ = sock.set_broadcast(true);
    let mut probe = b"UZEL?1".to_vec();
    probe.resize(128, b' ');
    let mut buf = [0u8; 256];
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            _ = tick.tick() => { let _ = sock.send_to(&probe, ("255.255.255.255", port)).await; }
            r = sock.recv_from(&mut buf) => {
                let Ok((n, from)) = r else { continue };
                let msg = String::from_utf8_lossy(&buf[..n]);
                if n >= 128 && msg.starts_with("UZEL?1") {
                    let a = format!("UZEL!1 {} {}", srv.port, srv.fp);
                    let _ = sock.send_to(a.as_bytes(), from).await;
                } else if let Some(rest) = msg.strip_prefix("UZEL!1 ") {
                    let mut it = rest.split_whitespace();
                    if let (Some(Ok(p)), Some(fp)) = (it.next().map(str::parse::<u16>), it.next()) {
                        add_peer(&srv, SocketAddr::new(from.ip(), p).to_string(), fp.into(), false);
                    }
                }
            }
        }
    }
}

// ---------- entry points ----------

pub async fn serve(cfg: Config) -> Result<(), String> {
    let (cert, key) = identity(&cfg.data)?;
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .map_err(|e| e.to_string())?;
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind(cfg.listen).await.map_err(|e| format!("{}: {e}", cfg.listen))?;
    let srv = Arc::new(Server {
        store: Mutex::new(Store::open(&cfg.data, cfg.max_store).map_err(|e| e.to_string())?),
        shared: Mutex::default(),
        fp: fingerprint(&cert),
        port: listener.local_addr().map_err(|e| e.to_string())?.port(),
        token: store::owner_token(&cfg.data)?,
        powerful: powerful(),
        next_conn: AtomicU64::new(0),
    });
    println!("uzel {VERSION} слушает порт {}, отпечаток {}", srv.port, srv.fp);
    for (addr, fp) in cfg.seeds {
        add_peer(&srv, addr, fp, true);
    }
    if cfg.discovery_port != 0 {
        tokio::spawn(discovery(srv.clone(), cfg.discovery_port));
    }
    let gc = srv.clone();
    let cfg_state = cfg.state.clone();
    check_required(&cfg_state);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(600));
        loop {
            tick.tick().await;
            lock(&gc.store).expire();
            check_required(&cfg_state);
            let started = Instant::now();
            lock(&gc.shared).buckets.retain(|_, b| started.duration_since(b.1) < Duration::from_secs(60));
        }
    });

    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let real = peer.ip();
        let ip = bucket_key(real);
        {
            let mut s = lock(&srv.shared);
            let total: usize = s.conns.values().sum();
            let n = s.conns.entry(ip).or_insert(0);
            if total >= MAX_CONNS || (*n >= MAX_CONNS_PER_IP && !ip.is_loopback()) {
                continue;
            }
            *n += 1;
        }
        let (srv, acceptor) = (srv.clone(), acceptor.clone());
        tokio::spawn(async move {
            if let Ok(Ok(tls)) = timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                connection(srv.clone(), tls, ip, real).await;
            }
            let mut s = lock(&srv.shared);
            if let Some(n) = s.conns.get_mut(&ip) {
                *n -= 1;
                if *n == 0 {
                    s.conns.remove(&ip);
                }
            }
        });
    }
}

/// Used by the updater: does the local server answer a TLS hello?
pub fn health(port: u16, data: &Path) -> Result<(), String> {
    // Runs as root inside a directory owned by the server user: read only, never create.
    let cert = std::fs::read(data.join("cert.der")).map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let tls = dial(&format!("127.0.0.1:{port}"), &fingerprint(&cert)).await?;
        let mut r = BufReader::new(tls);
        let line = timeout(Duration::from_secs(5), read_line(&mut r)).await.map_err(|_| "timeout")?;
        line.map(|_| ()).ok_or_else(|| "нет ответа".to_string())
    })
}
