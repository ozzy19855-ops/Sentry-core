use std::net::UdpSocket;

use platform_os::{RouteState, TunDevice, TunnelSpec};
use shared_ipc::AppTarget;

use super::*;

#[derive(Default)]
struct World {
    applied: Mutex<Vec<Option<TunnelGuard>>>,
    dns: Mutex<Vec<Vec<IpAddr>>>,
    zone: Mutex<String>,
    device_broken: AtomicBool,
    create_fails: AtomicBool,
}

impl World {
    fn guard(&self) -> Option<TunnelGuard> {
        self.applied.lock().unwrap().last().cloned().flatten()
    }
}

struct Storage(PathBuf);

impl VaultStorage for Storage {
    fn data_dir(&self) -> PathBuf {
        self.0.clone()
    }

    fn config_dir(&self) -> PathBuf {
        self.0.clone()
    }

    fn secure_path(&self, _path: &Path) -> platform_os::Result<()> {
        Ok(())
    }

    fn lock_down(&self, _path: &Path) -> platform_os::Result<Option<u32>> {
        Ok(None)
    }

    fn restore_mode(&self, _path: &Path, _mode: Option<u32>) -> platform_os::Result<()> {
        Ok(())
    }

    fn default_watch_roots(&self) -> Vec<PathBuf> {
        Vec::new()
    }
}

struct Device(Arc<World>);

impl TunDevice for Device {
    fn name(&self) -> &str {
        INTERFACE
    }

    fn recv(&self, _buf: &mut [u8]) -> std::io::Result<usize> {
        if self.0.device_broken.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("adapter removed"));
        }
        std::thread::sleep(Duration::from_millis(20));
        Ok(0)
    }

    fn send(&self, _packet: &[u8]) -> std::io::Result<()> {
        Ok(())
    }

    fn shutdown(&self) {}
}

struct Tunnel(Arc<World>);

impl VpnTunnel for Tunnel {
    fn create(&self, _spec: &TunnelSpec) -> platform_os::Result<Arc<dyn TunDevice>> {
        if self.0.create_fails.load(Ordering::SeqCst) {
            return Err(platform_os::PlatformError::Os("no adapter".into()));
        }
        self.0.device_broken.store(false, Ordering::SeqCst);
        Ok(Arc::new(Device(self.0.clone())))
    }

    fn set_dns(&self, _interface: &str, servers: &[IpAddr]) -> platform_os::Result<()> {
        self.0.dns.lock().unwrap().push(servers.to_vec());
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

struct Wall(Arc<World>);

impl NetworkFirewall for Wall {
    fn apply(&mut self, state: &FirewallState) -> platform_os::Result<()> {
        self.0.applied.lock().unwrap().push(state.guard.clone());
        Ok(())
    }

    fn clear(&mut self) -> platform_os::Result<()> {
        self.0.applied.lock().unwrap().push(None);
        Ok(())
    }

    fn supports(&self, _target: &AppTarget) -> bool {
        true
    }
}

struct Clock(Arc<World>);

impl TimeZoneControl for Clock {
    fn current(&self) -> platform_os::Result<String> {
        Ok(self.0.zone.lock().unwrap().clone())
    }

    fn set(&self, zone: &str) -> platform_os::Result<()> {
        *self.0.zone.lock().unwrap() = zone.to_string();
        Ok(())
    }

    fn native_name(&self, iana: &str) -> Option<String> {
        Some(iana.to_string())
    }
}

struct Fixture {
    world: Arc<World>,
    dir: PathBuf,
    server: UdpSocket,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sentry-net-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let world = Arc::new(World::default());
        *world.zone.lock().unwrap() = "home".into();
        Self { world, dir, server: UdpSocket::bind("127.0.0.1:0").unwrap() }
    }

    fn manager(&self) -> NetManager {
        let world = self.world.clone();
        let manager = NetManager::with_firewall(
            Arc::new(Storage(self.dir.clone())),
            Arc::new(Tunnel(self.world.clone())),
            Arc::new(Clock(self.world.clone())),
            self.dir.clone(),
            Box::new(move || Ok(Box::new(Wall(world.clone())) as Box<dyn NetworkFirewall>)),
        );
        let conf = format!(
            "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.9.0.2/32\nDNS = 9.9.9.9\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = {}\n",
            self.server.local_addr().unwrap()
        );
        manager.import_conf("first", &conf).unwrap();
        manager.import_conf("second", &conf).unwrap();
        manager
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn wait_for_alert(manager: &NetManager, cfg: &EngineConfig) -> Alert {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(alert) = manager.poll_health(cfg) {
            return alert;
        }
        assert!(Instant::now() < deadline, "no alert");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn arms_before_the_tunnel_exists_and_releases_on_disconnect() {
    let fixture = Fixture::new("lifecycle");
    let manager = fixture.manager();
    let cfg = EngineConfig::default();

    manager.connect("first", &cfg, true).unwrap();
    let applied = fixture.world.applied.lock().unwrap().clone();
    let armed = applied[0].as_ref().unwrap();
    assert_eq!(armed.tunnel_interface, None);
    assert!(armed.kill_switch && armed.block_stun && armed.block_dns_leaks && !armed.allow_lan);
    assert_eq!(armed.endpoints[0].address, fixture.server.local_addr().unwrap());
    assert_eq!(armed.endpoints[0].transport, Transport::Udp);
    assert_eq!(fixture.world.guard().unwrap().tunnel_interface.as_deref(), Some(INTERFACE));
    assert_eq!(fixture.world.dns.lock().unwrap().last().unwrap(), &vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    let status = manager.status(&cfg);
    assert_eq!(status.state, VpnState::Connecting);
    assert!(status.kill_switch_engaged && status.webrtc_shield_engaged);
    assert_eq!(status.protocol.as_deref(), Some("WireGuard"));
    assert!(manager.delete_profile("first").is_err());

    manager.timezone.apply("Europe/Berlin").unwrap();
    manager.disconnect(&cfg).unwrap();
    assert_eq!(fixture.world.guard(), None);
    assert_eq!(*fixture.world.zone.lock().unwrap(), "home");
    assert_eq!(manager.status(&cfg).state, VpnState::Disconnected);
    manager.delete_profile("first").unwrap();
}

#[test]
fn a_dropped_tunnel_stays_blocked_until_disconnect() {
    let fixture = Fixture::new("drop");
    let manager = fixture.manager();
    let cfg = EngineConfig::default();
    manager.connect("first", &cfg, false).unwrap();
    assert_eq!(fixture.world.dns.lock().unwrap().last().unwrap(), &vec!["9.9.9.9".parse::<IpAddr>().unwrap()]);

    fixture.world.device_broken.store(true, Ordering::SeqCst);
    let alert = wait_for_alert(&manager, &cfg);
    assert_eq!(alert.reconnect.as_deref(), Some("first"));
    let guard = fixture.world.guard().unwrap();
    assert!(guard.kill_switch);
    assert_eq!(guard.tunnel_interface, None);
    assert_eq!(*manager.egress.read().unwrap(), Egress::Blocked);
    assert_eq!(manager.status(&cfg).state, VpnState::Dropped);
    assert!(manager.is_blocked_on("first"));
    assert!(manager.poll_health(&cfg).is_none());

    manager.disconnect(&cfg).unwrap();
    assert_eq!(fixture.world.guard(), None);
    assert_eq!(*manager.egress.read().unwrap(), Egress::Direct);
}

#[test]
fn a_drop_without_the_kill_switch_returns_to_direct() {
    let fixture = Fixture::new("open");
    let manager = fixture.manager();
    let cfg = EngineConfig { kill_switch: false, ..Default::default() };
    manager.connect("first", &cfg, false).unwrap();
    fixture.world.device_broken.store(true, Ordering::SeqCst);
    assert_eq!(wait_for_alert(&manager, &cfg).reconnect, None);
    assert_eq!(fixture.world.guard(), None);
    assert_eq!(manager.status(&cfg).state, VpnState::Disconnected);
}

#[test]
fn failed_connects_only_block_when_already_protected() {
    let fixture = Fixture::new("failure");
    let manager = fixture.manager();
    let cfg = EngineConfig::default();

    fixture.world.create_fails.store(true, Ordering::SeqCst);
    assert!(manager.connect("first", &cfg, false).is_err());
    assert_eq!(fixture.world.guard(), None);
    assert_eq!(manager.status(&cfg).state, VpnState::Disconnected);

    fixture.world.create_fails.store(false, Ordering::SeqCst);
    manager.connect("first", &cfg, false).unwrap();
    fixture.world.create_fails.store(true, Ordering::SeqCst);
    assert!(manager.connect("second", &cfg, false).is_err());
    let guard = fixture.world.guard().unwrap();
    assert!(guard.kill_switch);
    assert_eq!(guard.tunnel_interface, None);
    assert_eq!(manager.status(&cfg).state, VpnState::Dropped);
    manager.disconnect(&cfg).unwrap();
}

#[test]
fn an_interrupted_run_comes_back_blocked() {
    let fixture = Fixture::new("recover");
    let cfg = EngineConfig::default();
    fixture.manager().connect("first", &cfg, false).unwrap();

    let restarted = fixture.manager();
    assert_eq!(restarted.recover(&cfg).unwrap().as_deref(), Some("first"));
    let guard = fixture.world.guard().unwrap();
    assert!(guard.kill_switch);
    assert_eq!(guard.tunnel_interface, None);
    assert_eq!(restarted.status(&cfg).state, VpnState::Dropped);
    restarted.shutdown(&cfg);
    assert_eq!(fixture.world.guard(), None);
    assert!(restarted.connect("first", &cfg, false).is_err());
    assert_eq!(fixture.world.guard(), None);

    assert_eq!(fixture.manager().recover(&cfg).unwrap(), None);
}

#[test]
fn imports_both_profile_kinds_and_reloads_them() {
    let fixture = Fixture::new("import");
    let manager = fixture.manager();
    let link = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@203.0.113.7:443?security=reality&flow=xtls-rprx-vision&sni=example.com&pbk=Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw#stealth";
    manager.import_conf("", &format!("\u{feff}{link}\n")).unwrap();
    assert_eq!(manager.preferred_profile(VpnMode::Stealth).as_deref(), Some("stealth"));
    assert_eq!(manager.preferred_profile(VpnMode::Speed).as_deref(), Some("first"));

    let reloaded = NetManager::with_firewall(
        Arc::new(Storage(fixture.dir.clone())),
        Arc::new(Tunnel(fixture.world.clone())),
        Arc::new(Clock(fixture.world.clone())),
        fixture.dir.clone(),
        Box::new(|| Err(platform_os::PlatformError::Os("unused".into()))),
    );
    let modes: Vec<VpnMode> = reloaded.profiles().iter().map(|p| p.mode).collect();
    assert_eq!(modes, [VpnMode::Speed, VpnMode::Speed, VpnMode::Stealth]);
}
