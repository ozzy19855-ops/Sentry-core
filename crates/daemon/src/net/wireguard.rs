//! Userspace WireGuard data plane: boringtun's Noise state machine between a TUN device
//! and a UDP transport socket.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use platform_os::{RouteState, TunDevice, TunnelSpec, VpnTunnel};
use rand::Rng;

use super::wgconf::{decode_key, Profile};

pub const INTERFACE: &str = "sentry0";
pub const FWMARK: u32 = 0x5c0e;
const BUF: usize = 65_536 + 256;

#[derive(Default)]
pub struct TunnelStats {
    pub rx: AtomicU64,
    pub tx: AtomicU64,
    pub last_handshake: Mutex<Option<Instant>>,
}

pub struct TunnelHandle {
    pub profile: String,
    pub endpoint: SocketAddr,
    pub addresses: Vec<String>,
    pub interface: String,
    pub stats: Arc<TunnelStats>,
    pub fatal: Arc<Mutex<Option<String>>>,
    stop: Arc<AtomicBool>,
    device: Arc<dyn TunDevice>,
    routes: RouteState,
    tunnel: Arc<dyn VpnTunnel>,
    threads: Vec<JoinHandle<()>>,
}

impl TunnelHandle {
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.device.shutdown();
        self.tunnel.remove_routes(&self.routes);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

pub fn resolve_endpoint(endpoint: &str) -> anyhow::Result<SocketAddr> {
    let addrs: Vec<SocketAddr> = endpoint.to_socket_addrs().with_context(|| format!("resolve {endpoint}"))?.collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| anyhow!("{endpoint} did not resolve"))
}

pub fn start(tunnel: Arc<dyn VpnTunnel>, profile: &Profile, dns: Vec<IpAddr>) -> anyhow::Result<TunnelHandle> {
    let secret = StaticSecret::from(decode_key(&profile.private_key)?);
    let peer = PublicKey::from(decode_key(&profile.peer.public_key)?);
    let psk = profile.peer.preshared_key.as_deref().map(decode_key).transpose()?;
    let endpoint = resolve_endpoint(&profile.peer.endpoint)?;
    let addresses = profile.parsed_addresses()?;

    let bind: SocketAddr = if endpoint.is_ipv4() { "0.0.0.0:0".parse()? } else { "[::]:0".parse()? };
    let socket = UdpSocket::bind(bind).context("bind transport socket")?;
    tunnel.prepare_transport_socket(&socket, FWMARK)?;
    socket.connect(endpoint).context("connect transport socket")?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    let socket = Arc::new(socket);

    let device = tunnel.create(&TunnelSpec {
        name: INTERFACE.into(),
        addresses: addresses.clone(),
        mtu: profile.mtu.unwrap_or(1280),
        dns,
    })?;

    let index: u32 = rand::thread_rng().gen::<u32>() >> 8;
    let tunn = Arc::new(Mutex::new(Tunn::new(secret, peer, psk, profile.peer.keepalive.or(Some(25)), index, None)));

    let routes = match tunnel.install_routes(device.as_ref(), endpoint, FWMARK) {
        Ok(r) => r,
        Err(e) => {
            device.shutdown();
            return Err(e.into());
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(TunnelStats::default());
    let fatal = Arc::new(Mutex::new(None));

    {
        let mut out = vec![0u8; 512];
        if let Ok(mut t) = tunn.lock() {
            if let TunnResult::WriteToNetwork(p) = t.format_handshake_initiation(&mut out, false) {
                let _ = socket.send(p);
            }
        }
    }

    let mut threads = Vec::new();

    // TUN -> network
    {
        let (device, socket, tunn, stop, stats, fatal) =
            (device.clone(), socket.clone(), tunn.clone(), stop.clone(), stats.clone(), fatal.clone());
        threads.push(std::thread::Builder::new().name("wg-egress".into()).spawn(move || {
            let mut buf = vec![0u8; BUF];
            let mut out = vec![0u8; BUF];
            while !stop.load(Ordering::Relaxed) {
                let n = match device.recv(&mut buf) {
                    Ok(0) => continue,
                    Ok(n) => n,
                    Err(e) => {
                        if !stop.load(Ordering::Relaxed) {
                            set_fatal(&fatal, format!("tunnel device read failed: {e}"));
                        }
                        return;
                    }
                };
                let Ok(mut t) = tunn.lock() else { return };
                if let TunnResult::WriteToNetwork(p) = t.encapsulate(&buf[..n], &mut out) {
                    if socket.send(p).is_ok() {
                        stats.tx.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }
        })?);
    }

    // network -> TUN
    {
        let (device, socket, tunn, stop, stats) =
            (device.clone(), socket.clone(), tunn.clone(), stop.clone(), stats.clone());
        threads.push(std::thread::Builder::new().name("wg-ingress".into()).spawn(move || {
            let mut buf = vec![0u8; BUF];
            let mut out = vec![0u8; BUF];
            while !stop.load(Ordering::Relaxed) {
                let n = match socket.recv(&mut buf) {
                    Ok(n) => n,
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                        continue
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                };
                let Ok(mut t) = tunn.lock() else { return };
                match t.decapsulate(None, &buf[..n], &mut out) {
                    TunnResult::WriteToNetwork(p) => {
                        let _ = socket.send(p);
                        // Flush packets queued while the handshake was in flight.
                        while let TunnResult::WriteToNetwork(p) = t.decapsulate(None, &[], &mut out) {
                            let _ = socket.send(p);
                        }
                        if let Ok(mut hs) = stats.last_handshake.lock() {
                            *hs = Some(Instant::now());
                        }
                    }
                    TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                        stats.rx.fetch_add(p.len() as u64, Ordering::Relaxed);
                        let _ = device.send(p);
                    }
                    TunnResult::Done | TunnResult::Err(_) => {}
                }
            }
        })?);
    }

    // Timers: retransmits, keepalives, rekeys.
    {
        let (socket, tunn, stop, stats) = (socket.clone(), tunn.clone(), stop.clone(), stats.clone());
        threads.push(std::thread::Builder::new().name("wg-timers".into()).spawn(move || {
            let mut out = vec![0u8; BUF];
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
                let Ok(mut t) = tunn.lock() else { return };
                match t.update_timers(&mut out) {
                    TunnResult::WriteToNetwork(p) => {
                        let _ = socket.send(p);
                    }
                    TunnResult::Err(boringtun::noise::errors::WireGuardError::ConnectionExpired) => {
                        if let TunnResult::WriteToNetwork(p) = t.format_handshake_initiation(&mut out, false) {
                            let _ = socket.send(p);
                        }
                    }
                    _ => {}
                }
                let (since, _, _, _, _) = t.stats();
                if let (Some(since), Ok(mut hs)) = (since, stats.last_handshake.lock()) {
                    *hs = Instant::now().checked_sub(since);
                }
            }
        })?);
    }

    Ok(TunnelHandle {
        profile: profile.name.clone(),
        endpoint,
        addresses: profile.addresses.clone(),
        interface: device.name().to_string(),
        stats,
        fatal,
        stop,
        device,
        routes,
        tunnel,
        threads,
    })
}

fn set_fatal(slot: &Mutex<Option<String>>, msg: String) {
    tracing::error!("{msg}");
    if let Ok(mut s) = slot.lock() {
        *s = Some(msg);
    }
}
