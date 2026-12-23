//! Uzel relay: stores and forwards opaque end-to-end encrypted envelopes.
//! The server never holds any key that could open them.
mod net;
mod store;
mod update;

use std::{net::SocketAddr, path::PathBuf};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct Config {
    pub listen: SocketAddr,
    pub data: PathBuf,
    pub seeds: Vec<(String, String)>, // (host:port, cert fingerprint)
    pub discovery_port: u16,
    pub max_store: u64,
    /// Root-owned state (required version); the server user cannot tamper with it.
    pub state: PathBuf,
}

fn parse_args(args: &[String]) -> Result<Config, String> {
    let mut c = Config {
        listen: "0.0.0.0:7700".parse().unwrap(),
        data: "/var/lib/uzel".into(),
        seeds: vec![],
        discovery_port: 7701,
        max_store: 1 << 30,
        state: "/etc/uzel".into(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = it.next().ok_or_else(|| format!("{a}: нужно значение"))?;
        match a.as_str() {
            "--listen" => c.listen = v.parse().map_err(|e| format!("--listen: {e}"))?,
            "--data" => c.data = v.into(),
            "--state" => c.state = v.into(),
            "--discovery-port" => c.discovery_port = v.parse().map_err(|e| format!("{e}"))?,
            "--max-store-mb" => c.max_store = v.parse::<u64>().map_err(|e| format!("{e}"))? << 20,
            "--peer" => {
                let (addr, fp) = v.split_once('#').ok_or("--peer host:port#отпечаток")?;
                c.seeds.push((addr.into(), fp.to_lowercase()));
            }
            _ => return Err(format!("неизвестный параметр {a}")),
        }
    }
    Ok(c)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("run");
    let rest = if args.is_empty() { &args[..] } else { &args[1..] };
    match cmd {
        "--version" => println!("{VERSION}"),
        "run" => {
            let cfg = parse_args(rest)?;
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            rt.block_on(net::serve(cfg))?;
        }
        // Prints the owner pairing link: `uzel-server pair <public-host> [--data dir]`.
        "pair" => {
            let host = rest.first().ok_or("pair <адрес сервера>")?;
            let cfg = parse_args(&rest[1..])?;
            let (cert, _) = net::identity(&cfg.data)?;
            let token = store::owner_token(&cfg.data)?;
            println!(
                "uzel://pair?a={host}:{}&fp={}&t={token}",
                cfg.listen.port(),
                net::fingerprint(&cert)
            );
        }
        "health" => {
            let cfg = parse_args(rest)?;
            net::health(cfg.listen.port(), &cfg.data)?;
        }
        "update" => update::run(rest)?,
        _ => return Err("команды: run | pair <host> | health | update | --version".into()),
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("ошибка: {e}");
        std::process::exit(1);
    }
}
