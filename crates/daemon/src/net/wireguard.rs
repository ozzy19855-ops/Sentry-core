use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use awgtun::noise::errors::WireGuardError;
use awgtun::noise::{Tunn, TunnResult};
use awgtun::x25519::{PublicKey, StaticSecret};
use platform_os::{RouteState, TunDevice, TunnelSpec, VpnTunnel};
use rand::Rng;

use super::wgconf::{decode_key, Profile};
use super::{Link, FWMARK, INTERFACE};

const BUF: usize = 65_536 + 2048;
const HANDSHAKE_GRACE: Duration = Duration::from_secs(20);
const DEFAULT_REJECT_AFTER_SECS: u32 = 180;

#[derive(Default)]
struct Shared {
    rx: AtomicU64,
    tx: AtomicU64,
    last_handshake: Mutex<Option<Instant>>,
    fatal: Mutex<Option<String>>,
    stop: AtomicBool,
}

struct Transport {
    tunn: Mutex<Tunn>,
    socket: UdpSocket,
}

impl Transport {
    fn send(&self, tunn: &mut Tunn, packet: &[u8]) -> bool {
        while let Some(decoy) = tunn.poll_outgoing_packet() {
            let _ = self.socket.send(&decoy);
        }
        self.socket.send(packet).is_ok()
    }

    fn initiate(&self, tunn: &mut Tunn, out: &mut [u8]) {
        if let TunnResult::WriteToNetwork(p) = tunn.format_handshake_initiation(out, false) {
            self.send(tunn, p);
        }
    }
}

pub struct TunnelHandle {
    interface: String,
    started: Instant,
    stale_after: Duration,
    shared: Arc<Shared>,
    device: Arc<dyn TunDevice>,
    routes: RouteState,
    tunnel: Arc<dyn VpnTunnel>,
    threads: Vec<JoinHandle<()>>,
}

impl TunnelHandle {
    fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.device.shutdown();
        self.tunnel.remove_routes(&self.routes);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }

    fn handshake_age(&self) -> Option<Duration> {
        self.shared.last_handshake.lock().ok().and_then(|h| *h).map(|at| at.elapsed())
    }
}

impl Link for TunnelHandle {
    fn interface(&self) -> &str {
        &self.interface
    }

    fn traffic(&self) -> (u64, u64) {
        (self.shared.rx.load(Ordering::Relaxed), self.shared.tx.load(Ordering::Relaxed))
    }

    fn handshake_secs(&self) -> Option<u64> {
        self.handshake_age().map(|age| age.as_secs())
    }

    fn established(&self) -> bool {
        self.handshake_age().is_some()
    }

    fn fault(&self) -> Option<String> {
        self.shared.fatal.lock().ok().and_then(|f| f.clone())
    }

    fn stall(&self) -> Option<String> {
        match self.handshake_age() {
            None => (self.started.elapsed() > HANDSHAKE_GRACE)
                .then(|| "the server has not answered the handshake".to_string()),
            Some(age) => (age > self.stale_after).then(|| "the server stopped answering".to_string()),
        }
    }

    fn shutdown(mut self: Box<Self>) {
        self.stop();
    }
}

pub fn start(tunnel: Arc<dyn VpnTunnel>, profile: &Profile, endpoint: SocketAddr) -> anyhow::Result<TunnelHandle> {
    let secret = StaticSecret::from(decode_key(&profile.private_key)?);
    let peer = PublicKey::from(decode_key(&profile.peer.public_key)?);
    let psk = profile.peer.preshared_key.as_deref().map(decode_key).transpose()?;
    let addresses = profile.parsed_addresses()?;
    let obfuscation = profile.obfuscation()?;
    let reject_after = obfuscation.timing_ranges.reject_after_time.hi_or(DEFAULT_REJECT_AFTER_SECS);
    let stale_after = Duration::from_secs(u64::from(reject_after.max(DEFAULT_REJECT_AFTER_SECS)) + 15);

    let index: u32 = rand::thread_rng().gen::<u32>() >> 8;
    let keepalive = profile.peer.keepalive.or(Some(25));
    let tunn = Tunn::new_with_amnezia3(secret, peer, psk, keepalive, index, None, obfuscation)
        .map_err(|e| anyhow!("obfuscation parameters: {e}"))?;

    let bind: SocketAddr = if endpoint.is_ipv4() { "0.0.0.0:0".parse()? } else { "[::]:0".parse()? };
    let socket = UdpSocket::bind(bind).context("bind transport socket")?;
    tunnel.prepare_transport_socket(&socket, FWMARK)?;
    socket.connect(endpoint).context("connect transport socket")?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    let transport = Arc::new(Transport { tunn: Mutex::new(tunn), socket });

    let device = tunnel.create(&TunnelSpec { name: INTERFACE.into(), addresses, mtu: profile.tunnel_mtu() })?;
    let routes = match tunnel.install_routes(device.name(), endpoint, FWMARK) {
        Ok(r) => r,
        Err(e) => {
            device.shutdown();
            return Err(e.into());
        }
    };

    let mut handle = TunnelHandle {
        interface: device.name().to_string(),
        started: Instant::now(),
        stale_after,
        shared: Arc::new(Shared::default()),
        device,
        routes,
        tunnel,
        threads: Vec::new(),
    };
    match spawn_workers(&transport, &handle.device, &handle.shared, &mut handle.threads) {
        Ok(()) => Ok(handle),
        Err(e) => {
            handle.stop();
            Err(e)
        }
    }
}

fn spawn_workers(
    transport: &Arc<Transport>,
    device: &Arc<dyn TunDevice>,
    shared: &Arc<Shared>,
    threads: &mut Vec<JoinHandle<()>>,
) -> anyhow::Result<()> {
    if let Ok(mut t) = transport.tunn.lock() {
        let mut out = vec![0u8; BUF];
        transport.initiate(&mut t, &mut out);
    }

    // TUN -> network
    {
        let (transport, device, shared) = (transport.clone(), device.clone(), shared.clone());
        threads.push(std::thread::Builder::new().name("wg-egress".into()).spawn(move || {
            let mut buf = vec![0u8; BUF];
            let mut out = vec![0u8; BUF];
            while !shared.stop.load(Ordering::Relaxed) {
                let n = match device.recv(&mut buf) {
                    Ok(0) => continue,
                    Ok(n) => n,
                    Err(e) => {
                        if !shared.stop.load(Ordering::Relaxed) {
                            set_fatal(&shared.fatal, format!("tunnel device read failed: {e}"));
                        }
                        return;
                    }
                };
                let Ok(mut t) = transport.tunn.lock() else { return };
                if let TunnResult::WriteToNetwork(p) = t.encapsulate(&buf[..n], &mut out) {
                    if transport.send(&mut t, p) {
                        shared.tx.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
            }
        })?);
    }

    // network -> TUN
    {
        let (transport, device, shared) = (transport.clone(), device.clone(), shared.clone());
        threads.push(std::thread::Builder::new().name("wg-ingress".into()).spawn(move || {
            let mut buf = vec![0u8; BUF];
            let mut out = vec![0u8; BUF];
            while !shared.stop.load(Ordering::Relaxed) {
                let n = match transport.socket.recv(&mut buf) {
                    Ok(0) => continue,
                    Ok(n) => n,
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                        continue
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(100));
                        continue;
                    }
                };
                let Ok(mut t) = transport.tunn.lock() else { return };
                match t.decapsulate(None, &buf[..n], &mut out) {
                    TunnResult::WriteToNetwork(p) => {
                        transport.send(&mut t, p);
                        // Flush packets queued while the handshake was in flight.
                        while let TunnResult::WriteToNetwork(p) = t.decapsulate(None, &[], &mut out) {
                            transport.send(&mut t, p);
                        }
                    }
                    TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                        shared.rx.fetch_add(p.len() as u64, Ordering::Relaxed);
                        let _ = device.send(p);
                    }
                    TunnResult::Done | TunnResult::Err(_) => {}
                }
            }
        })?);
    }

    // Timers: retransmits, keepalives, rekeys.
    {
        let (transport, shared) = (transport.clone(), shared.clone());
        threads.push(std::thread::Builder::new().name("wg-timers".into()).spawn(move || {
            let mut out = vec![0u8; BUF];
            while !shared.stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
                let Ok(mut t) = transport.tunn.lock() else { return };
                match t.update_timers(&mut out) {
                    TunnResult::WriteToNetwork(p) => {
                        transport.send(&mut t, p);
                    }
                    TunnResult::Err(WireGuardError::ConnectionExpired) => transport.initiate(&mut t, &mut out),
                    _ => {}
                }
                let (since, _, _, _, _) = t.stats();
                if let (Some(since), Ok(mut last)) = (since, shared.last_handshake.lock()) {
                    *last = Instant::now().checked_sub(since);
                }
            }
        })?);
    }
    Ok(())
}

fn set_fatal(slot: &Mutex<Option<String>>, msg: String) {
    tracing::error!("{msg}");
    if let Ok(mut s) = slot.lock() {
        *s = Some(msg);
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::mpsc;

    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;

    use super::*;
    use crate::net::wgconf::Peer;

    struct PipeDevice {
        outbound: Mutex<mpsc::Receiver<Vec<u8>>>,
        inbound: Mutex<mpsc::Sender<Vec<u8>>>,
    }

    impl TunDevice for PipeDevice {
        fn name(&self) -> &str {
            INTERFACE
        }

        fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
            let queue = self.outbound.lock().unwrap();
            match queue.recv_timeout(Duration::from_millis(50)) {
                Ok(packet) => {
                    buf[..packet.len()].copy_from_slice(&packet);
                    Ok(packet.len())
                }
                Err(_) => Ok(0),
            }
        }

        fn send(&self, packet: &[u8]) -> std::io::Result<()> {
            let _ = self.inbound.lock().unwrap().send(packet.to_vec());
            Ok(())
        }

        fn shutdown(&self) {}
    }

    struct PipeTunnel(Arc<PipeDevice>);

    impl VpnTunnel for PipeTunnel {
        fn create(&self, _spec: &TunnelSpec) -> platform_os::Result<Arc<dyn TunDevice>> {
            Ok(self.0.clone())
        }

        fn set_dns(&self, _interface: &str, _servers: &[IpAddr]) -> platform_os::Result<()> {
            Ok(())
        }

        fn reset_dns(&self, _interface: &str) {}

        fn install_routes(&self, _i: &str, _e: SocketAddr, _m: u32) -> platform_os::Result<RouteState> {
            Ok(RouteState::default())
        }

        fn remove_routes(&self, _state: &RouteState) {}

        fn prepare_transport_socket(&self, _socket: &UdpSocket, _fwmark: u32) -> platform_os::Result<()> {
            Ok(())
        }

        fn interface_bytes(&self, _interface: &str) -> Option<(u64, u64)> {
            None
        }
    }

    fn ipv4_packet(source: [u8; 4], destination: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut packet = vec![0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0, 0, 64, 17, 0, 0];
        packet.extend_from_slice(&source);
        packet.extend_from_slice(&destination);
        packet.extend_from_slice(payload);
        packet
    }

    fn exchange(obfuscation: &str, decoys_expected: usize) {
        let client_secret = StaticSecret::random();
        let server_secret = StaticSecret::random();
        let server_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        server_socket.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let endpoint = server_socket.local_addr().unwrap();

        let profile = Profile {
            name: "test".into(),
            private_key: B64.encode(client_secret.to_bytes()),
            addresses: vec!["10.9.0.2/32".into()],
            dns: Vec::new(),
            mtu: None,
            peer: Peer {
                public_key: B64.encode(PublicKey::from(&server_secret).as_bytes()),
                preshared_key: None,
                endpoint: endpoint.to_string(),
                allowed_ips: vec!["0.0.0.0/0".into()],
                keepalive: None,
            },
            source: "test".into(),
            awg: (!obfuscation.is_empty()).then(|| obfuscation.to_string()),
            timezone: None,
        };

        let request = ipv4_packet([10, 9, 0, 2], [1, 1, 1, 1], b"request");
        let reply = ipv4_packet([1, 1, 1, 1], [10, 9, 0, 2], b"a longer reply payload");

        let mut server = Tunn::new_with_amnezia3(
            server_secret,
            PublicKey::from(&client_secret),
            None,
            None,
            7,
            None,
            profile.obfuscation().unwrap(),
        )
        .unwrap();

        let (to_tunnel, outbound) = mpsc::channel();
        let (inbound, from_tunnel) = mpsc::channel();
        let device = Arc::new(PipeDevice { outbound: Mutex::new(outbound), inbound: Mutex::new(inbound) });
        let link = Box::new(start(Arc::new(PipeTunnel(device)), &profile, endpoint).unwrap());
        to_tunnel.send(request.clone()).unwrap();

        let mut datagram = vec![0u8; BUF];
        let mut out = vec![0u8; BUF];
        let mut decoys = 0;
        let mut handshaken = false;
        let mut received = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while received.is_none() && Instant::now() < deadline {
            let Ok((n, client)) = server_socket.recv_from(&mut datagram) else { continue };
            match server.decapsulate(Some(client.ip()), &datagram[..n], &mut out) {
                TunnResult::WriteToNetwork(p) => {
                    handshaken = true;
                    server_socket.send_to(p, client).unwrap();
                }
                TunnResult::WriteToTunnelV4(p, _) => {
                    received = Some(p.to_vec());
                    let TunnResult::WriteToNetwork(p) = server.encapsulate(&reply, &mut out) else {
                        panic!("server session is not established");
                    };
                    server_socket.send_to(p, client).unwrap();
                }
                _ if !handshaken => decoys += 1,
                _ => {}
            }
        }

        assert_eq!(received.as_deref(), Some(request.as_slice()));
        assert_eq!(decoys, decoys_expected);
        assert_eq!(from_tunnel.recv_timeout(Duration::from_secs(5)).unwrap(), reply);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !link.established() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(link.established());
        assert_eq!(link.fault(), None);
        assert_eq!(link.stall(), None);
        assert_eq!(link.traffic(), (reply.len() as u64, link.traffic().1));
        link.shutdown();
    }

    #[test]
    fn carries_traffic_as_plain_wireguard() {
        exchange("", 0);
    }

    #[test]
    fn sends_decoys_before_an_amneziawg_2_handshake() {
        exchange(
            "jc=4\njmin=40\njmax=70\ns1=20\ns2=30\ns3=15\ns4=12\nh1=1234567-1234999\nh2=2234567\nh3=3234567\nh4=4234567\ni1=<b 0xc0ffee><r 16><t>",
            5,
        );
    }

    #[test]
    fn carries_traffic_with_amneziawg_31_protection() {
        let key = "07".repeat(32);
        exchange(
            &format!(
                "jc=2\njmin=40\njmax=70\ns1=20\ns2=24\ns3=16\ns4=16\nheader_protection_key={key}\ncontent_padding_addition=0-32\nrandom_trailers=on\ndisable_cookies=on"
            ),
            2,
        );
    }
}
