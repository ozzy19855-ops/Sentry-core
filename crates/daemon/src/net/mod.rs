pub mod dns;
pub mod profile;
pub mod stealth;
pub mod timezone;
pub mod vless;
pub mod warp;
pub mod wgconf;
pub mod wireguard;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context};
use platform_os::{
    FirewallState, NetworkFirewall, TimeZoneControl, Transport, TunnelGuard, VaultStorage, VpnEndpoint, VpnTunnel,
};
use serde::{Deserialize, Serialize};
use shared_ipc::{DnsStats, EngineConfig, VpnMode, VpnProfileSummary, VpnState, VpnStatus};

use dns::{Blocklist, DnsSinkhole, Egress, SharedEgress};
use profile::StoredProfile;
use timezone::TimeZoneSync;

pub const INTERFACE: &str = "sentry0";
pub const FWMARK: u32 = 0x5c0e;

const MAX_IMPORT_BYTES: usize = 64 * 1024;
const TIMEZONE_WAIT: Duration = Duration::from_secs(30);
const TIMEZONE_ATTEMPTS: u32 = 3;

pub trait Link: Send {
    fn interface(&self) -> &str;
    fn traffic(&self) -> (u64, u64);
    fn handshake_secs(&self) -> Option<u64>;
    fn established(&self) -> bool;
    fn fault(&self) -> Option<String>;
    fn stall(&self) -> Option<String>;
    fn shutdown(self: Box<Self>);
}

pub type FirewallFactory = Box<dyn Fn() -> platform_os::Result<Box<dyn NetworkFirewall>> + Send + Sync>;

pub struct Alert {
    pub title: &'static str,
    pub detail: String,
    pub reconnect: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Session {
    profile: String,
    mode: VpnMode,
    server: SocketAddr,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Memory {
    session: Option<Session>,
    last_speed: Option<String>,
    last_stealth: Option<String>,
    resolved: BTreeMap<String, SocketAddr>,
}

struct Active {
    session: Session,
    protocol: &'static str,
    addresses: Vec<String>,
    dns: Vec<IpAddr>,
    link: Option<Box<dyn Link>>,
    connecting: bool,
}

impl Active {
    fn pending(session: Session, profile: Option<&StoredProfile>) -> Self {
        let dns = match profile {
            Some(StoredProfile::Tunnel(p)) => p.dns.iter().filter_map(|d| d.parse().ok()).collect(),
            _ => Vec::new(),
        };
        Self {
            session,
            protocol: profile.map_or("", StoredProfile::protocol),
            addresses: profile.map(|p| p.summary().addresses).unwrap_or_default(),
            dns,
            link: None,
            connecting: false,
        }
    }
}

enum Plan {
    Tunnel(Box<wgconf::Profile>),
    Reality { core: PathBuf, config: String },
}

pub struct NetManager {
    profiles_path: PathBuf,
    memory_path: PathBuf,
    blocklist_dir: PathBuf,
    storage: Arc<dyn VaultStorage>,
    tunnel_api: Arc<dyn VpnTunnel>,
    timezone: TimeZoneSync,
    new_firewall: FirewallFactory,
    profiles: Mutex<Vec<StoredProfile>>,
    memory: Mutex<Memory>,
    ops: Mutex<()>,
    active: Mutex<Option<Active>>,
    generation: AtomicU64,
    firewall: Mutex<Option<Box<dyn NetworkFirewall>>>,
    guard: Mutex<Option<TunnelGuard>>,
    egress: SharedEgress,
    dns: tokio::sync::Mutex<Option<DnsSinkhole>>,
    last_error: Mutex<Option<String>>,
    stall_reported: AtomicBool,
    closed: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> anyhow::Result<MutexGuard<'_, T>> {
    m.lock().map_err(|_| anyhow!("network state lock poisoned"))
}

fn load_json<T: serde::de::DeserializeOwned + Default>(path: &Path) -> T {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn tunnel_upstreams(profile_dns: &[IpAddr], cfg: &EngineConfig) -> Vec<SocketAddr> {
    let mut upstreams: Vec<SocketAddr> = profile_dns.iter().map(|ip| SocketAddr::new(*ip, 53)).collect();
    upstreams.extend(cfg.dns.upstreams.iter().filter_map(|u| u.parse::<SocketAddr>().ok()));
    upstreams.retain(|u| !u.ip().is_loopback());
    upstreams.dedup();
    upstreams
}

fn adapter_dns(cfg: &EngineConfig, sinkhole_running: bool, profile_dns: &[IpAddr]) -> Vec<IpAddr> {
    let sinkhole = cfg.dns.listen.parse::<SocketAddr>().ok().filter(|l| sinkhole_running && l.port() == 53);
    match sinkhole {
        Some(listen) if listen.ip().is_unspecified() => vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        Some(listen) => vec![listen.ip()],
        None if !profile_dns.is_empty() => profile_dns.to_vec(),
        None => tunnel_upstreams(&[], cfg).iter().map(SocketAddr::ip).collect(),
    }
}

fn tunnel_guard(active: &Active, cfg: &EngineConfig) -> Option<TunnelGuard> {
    let interface = active.link.as_ref().filter(|l| l.fault().is_none()).map(|l| l.interface().to_string());
    if interface.is_none() && !cfg.kill_switch {
        return None;
    }
    let transport = match active.session.mode {
        VpnMode::Speed => Transport::Udp,
        VpnMode::Stealth => Transport::Tcp,
    };
    Some(TunnelGuard {
        tunnel_interface: interface,
        endpoints: vec![VpnEndpoint { address: active.session.server, transport }],
        kill_switch: cfg.kill_switch,
        allow_lan: cfg.allow_lan,
        block_stun: cfg.vpn.webrtc_shield,
        block_dns_leaks: true,
    })
}

impl NetManager {
    pub fn new(
        storage: Arc<dyn VaultStorage>,
        tunnel_api: Arc<dyn VpnTunnel>,
        timezone: Arc<dyn TimeZoneControl>,
        blocklist_dir: PathBuf,
    ) -> Self {
        Self::with_firewall(storage, tunnel_api, timezone, blocklist_dir, Box::new(platform_os::new_firewall))
    }

    pub fn with_firewall(
        storage: Arc<dyn VaultStorage>,
        tunnel_api: Arc<dyn VpnTunnel>,
        timezone: Arc<dyn TimeZoneControl>,
        blocklist_dir: PathBuf,
        new_firewall: FirewallFactory,
    ) -> Self {
        let dir = storage.data_dir().join("vpn");
        let profiles_path = dir.join("profiles.json");
        let memory_path = dir.join("state.json");
        Self {
            profiles: Mutex::new(load_json(&profiles_path)),
            memory: Mutex::new(load_json(&memory_path)),
            timezone: TimeZoneSync::new(timezone, dir.join("timezone.json")),
            profiles_path,
            memory_path,
            blocklist_dir,
            storage,
            tunnel_api,
            new_firewall,
            ops: Mutex::new(()),
            active: Mutex::new(None),
            generation: AtomicU64::new(0),
            firewall: Mutex::new(None),
            guard: Mutex::new(None),
            egress: SharedEgress::default(),
            dns: tokio::sync::Mutex::new(None),
            last_error: Mutex::new(None),
            stall_reported: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        }
    }

    fn save_json<T: Serialize + ?Sized>(&self, path: &Path, value: &T) -> anyhow::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
            let _ = self.storage.secure_path(dir);
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
        let _ = self.storage.secure_path(&tmp);
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    fn update_memory(&self, change: impl FnOnce(&mut Memory)) {
        let result = lock(&self.memory).and_then(|mut memory| {
            change(&mut memory);
            self.save_json(&self.memory_path, &*memory)
        });
        if let Err(e) = result {
            tracing::warn!("save VPN state: {e:#}");
        }
    }

    pub fn profiles(&self) -> Vec<VpnProfileSummary> {
        lock(&self.profiles).map(|p| p.iter().map(StoredProfile::summary).collect()).unwrap_or_default()
    }

    fn find(&self, name: &str) -> anyhow::Result<StoredProfile> {
        lock(&self.profiles)?
            .iter()
            .find(|p| p.name() == name)
            .cloned()
            .ok_or_else(|| anyhow!("no profile named {name}"))
    }

    pub fn profile_mode(&self, name: &str) -> anyhow::Result<VpnMode> {
        Ok(self.find(name)?.mode())
    }

    pub fn preferred_profile(&self, mode: VpnMode) -> Option<String> {
        let last = lock(&self.memory).ok().and_then(|m| match mode {
            VpnMode::Speed => m.last_speed.clone(),
            VpnMode::Stealth => m.last_stealth.clone(),
        });
        let profiles = lock(&self.profiles).ok()?;
        let usable = |name: &String| profiles.iter().any(|p| p.name() == name && p.mode() == mode);
        last.filter(usable).or_else(|| profiles.iter().find(|p| p.mode() == mode).map(|p| p.name().to_string()))
    }

    pub fn add_profile(&self, profile: StoredProfile) -> anyhow::Result<()> {
        let mut profiles = lock(&self.profiles)?;
        profiles.retain(|p| p.name() != profile.name());
        profiles.push(profile);
        profiles.sort_by(|a, b| a.name().cmp(b.name()));
        self.save_json(&self.profiles_path, profiles.as_slice())
    }

    pub fn import_conf(&self, name: &str, text: &str) -> anyhow::Result<()> {
        if text.len() > MAX_IMPORT_BYTES {
            bail!("configuration file is too large");
        }
        let text = text.trim_start_matches('\u{feff}').trim();
        let profile = if text.starts_with("vless://") {
            StoredProfile::Reality(vless::parse_link(name, text)?)
        } else {
            StoredProfile::Tunnel(wgconf::parse_conf(name, text)?)
        };
        self.add_profile(profile)
    }

    pub fn delete_profile(&self, name: &str) -> anyhow::Result<()> {
        if lock(&self.active)?.as_ref().is_some_and(|a| a.session.profile == name) {
            bail!("disconnect before deleting the active profile");
        }
        let mut profiles = lock(&self.profiles)?;
        let before = profiles.len();
        profiles.retain(|p| p.name() != name);
        if profiles.len() == before {
            bail!("no profile named {name}");
        }
        self.save_json(&self.profiles_path, profiles.as_slice())
    }

    fn resolve(&self, endpoint: &str) -> anyhow::Result<SocketAddr> {
        let resolved = endpoint.to_socket_addrs().ok().and_then(|addrs| {
            let addrs: Vec<SocketAddr> = addrs.filter(|a| !a.ip().is_unspecified()).collect();
            addrs.iter().find(|a| a.is_ipv4()).or_else(|| addrs.first()).copied()
        });
        match resolved {
            Some(address) => {
                self.update_memory(|m| {
                    m.resolved.insert(endpoint.to_string(), address);
                });
                Ok(address)
            }
            None => {
                lock(&self.memory)?.resolved.get(endpoint).copied().ok_or_else(|| anyhow!("{endpoint} did not resolve"))
            }
        }
    }

    fn prepare(&self, profile: &StoredProfile) -> anyhow::Result<(SocketAddr, Plan)> {
        let server = self.resolve(&profile.endpoint())?;
        let plan = match profile {
            StoredProfile::Tunnel(p) => {
                p.parsed_addresses()?;
                p.obfuscation()?;
                Plan::Tunnel(Box::new(p.clone()))
            }
            StoredProfile::Reality(p) => {
                let core = stealth::locate_core().ok_or_else(|| {
                    anyhow!("Stealth mode needs xray-core; run the fetch-xray script that ships with SentryCore")
                })?;
                stealth::validate(&core, &vless::probe_config(p, server.ip()).to_string())?;
                Plan::Reality { core, config: vless::tunnel_config(p, server.ip()).to_string() }
            }
        };
        Ok((server, plan))
    }

    fn start_link(&self, plan: Plan, server: SocketAddr) -> anyhow::Result<Box<dyn Link>> {
        Ok(match plan {
            Plan::Tunnel(profile) => Box::new(wireguard::start(self.tunnel_api.clone(), &profile, server)?),
            Plan::Reality { core, config } => Box::new(stealth::start(self.tunnel_api.clone(), core, config, server)?),
        })
    }

    fn set_egress(&self, egress: Egress) {
        match self.egress.write() {
            Ok(mut slot) => *slot = egress,
            Err(poisoned) => *poisoned.into_inner() = egress,
        }
    }

    fn take_link(&self) -> Option<Box<dyn Link>> {
        let mut active = lock(&self.active).ok()?;
        let active = active.as_mut()?;
        active.connecting = false;
        active.link.take()
    }

    fn close_link(&self, link: Option<Box<dyn Link>>) {
        self.tunnel_api.reset_dns(INTERFACE);
        if let Some(link) = link {
            link.shutdown();
        }
    }

    /// Brings the tunnel up (blocking). DNS is pointed at the local sinkhole when it is running.
    pub fn connect(&self, name: &str, cfg: &EngineConfig, dns_running: bool) -> anyhow::Result<()> {
        let _ops = lock(&self.ops)?;
        if self.closed.load(Ordering::SeqCst) {
            bail!("the service is shutting down");
        }
        let profile = self.find(name)?;
        let (server, plan) = self.prepare(&profile)?;
        let session = Session { profile: name.to_string(), mode: profile.mode(), server };
        let mut pending = Active::pending(session.clone(), Some(&profile));
        pending.connecting = true;

        let previous = lock(&self.active)?.replace(pending);
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Err(e) = self.apply_firewall(cfg) {
            *lock(&self.active)? = previous;
            if let Err(restore) = self.apply_firewall(cfg) {
                tracing::warn!("restore firewall: {restore:#}");
            }
            return Err(e.context("arm the firewall"));
        }
        let was_protected = previous.is_some();
        if let Some(link) = previous.and_then(|p| p.link) {
            self.close_link(Some(link));
        }
        self.set_egress(if cfg.kill_switch { Egress::Blocked } else { Egress::Direct });
        *lock(&self.last_error)? = None;
        self.stall_reported.store(false, Ordering::SeqCst);
        if cfg.kill_switch {
            self.update_memory(|m| m.session = Some(session.clone()));
        }

        let result = self.start_link(plan, server).and_then(|link| self.engage(link, cfg, dns_running));
        match result {
            Ok(()) => {
                self.update_memory(|m| {
                    match session.mode {
                        VpnMode::Speed => m.last_speed = Some(session.profile.clone()),
                        VpnMode::Stealth => m.last_stealth = Some(session.profile.clone()),
                    }
                    m.session = Some(session.clone());
                });
                if !cfg.vpn.timezone_sync(session.mode) {
                    self.restore_timezone();
                }
                Ok(())
            }
            Err(e) => {
                let link = self.take_link();
                self.close_link(link);
                if was_protected && cfg.kill_switch {
                    self.set_egress(Egress::Blocked);
                    if let Err(block) = self.apply_firewall(cfg) {
                        tracing::error!("keep traffic blocked: {block:#}");
                    }
                } else if let Err(release) = self.release(cfg) {
                    tracing::warn!("clean up after failed connect: {release:#}");
                }
                *lock(&self.last_error)? = Some(format!("{e:#}"));
                Err(e.context("bring tunnel up"))
            }
        }
    }

    fn engage(&self, link: Box<dyn Link>, cfg: &EngineConfig, dns_running: bool) -> anyhow::Result<()> {
        if let Some(active) = lock(&self.active)?.as_mut() {
            active.link = Some(link);
            active.connecting = false;
        }
        self.apply_firewall(cfg).context("open the firewall for the tunnel")?;
        if let Err(e) = self.apply_tunnel_dns(cfg, dns_running) {
            tracing::warn!("{e:#}");
            *lock(&self.last_error)? = Some(format!("{e:#}"));
        }
        Ok(())
    }

    fn apply_tunnel_dns(&self, cfg: &EngineConfig, dns_running: bool) -> anyhow::Result<()> {
        let profile_dns = match lock(&self.active)?.as_ref() {
            Some(active) if active.link.is_some() => active.dns.clone(),
            _ => return Ok(()),
        };
        self.set_egress(Egress::Tunnel { interface: INTERFACE.into(), upstreams: tunnel_upstreams(&profile_dns, cfg) });
        let servers = adapter_dns(cfg, dns_running, &profile_dns);
        self.tunnel_api.set_dns(INTERFACE, &servers).context("set tunnel DNS")
    }

    pub fn refresh_dns(&self, cfg: &EngineConfig, dns_running: bool) -> anyhow::Result<()> {
        let _ops = lock(&self.ops)?;
        self.apply_tunnel_dns(cfg, dns_running)
    }

    pub fn disconnect(&self, cfg: &EngineConfig) -> anyhow::Result<()> {
        let _ops = lock(&self.ops)?;
        *lock(&self.last_error)? = None;
        self.release(cfg)
    }

    fn release(&self, cfg: &EngineConfig) -> anyhow::Result<()> {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let link = lock(&self.active)?.take().and_then(|a| a.link);
        self.close_link(link);
        self.set_egress(Egress::Direct);
        self.restore_timezone();
        self.update_memory(|m| m.session = None);
        self.apply_firewall(cfg)
    }

    pub fn poll_health(&self, cfg: &EngineConfig) -> Option<Alert> {
        let _ops = self.ops.try_lock().ok()?;
        let (fault, stall, profile) = {
            let active = lock(&self.active).ok()?;
            let active = active.as_ref()?;
            let link = active.link.as_ref()?;
            (link.fault(), link.stall(), active.session.profile.clone())
        };
        let Some(fault) = fault else {
            let Some(detail) = stall else {
                self.stall_reported.store(false, Ordering::SeqCst);
                return None;
            };
            let first = !self.stall_reported.swap(true, Ordering::SeqCst);
            return first.then_some(Alert { title: "VPN server is not responding", detail, reconnect: None });
        };

        let alert = if cfg.kill_switch {
            let link = self.take_link();
            self.close_link(link);
            self.set_egress(Egress::Blocked);
            if let Err(e) = self.apply_firewall(cfg) {
                tracing::error!("keep traffic blocked: {e:#}");
            }
            Alert { title: "VPN tunnel dropped; traffic is blocked", detail: fault.clone(), reconnect: Some(profile) }
        } else {
            if let Err(e) = self.release(cfg) {
                tracing::warn!("clean up after tunnel drop: {e:#}");
            }
            Alert { title: "VPN tunnel dropped", detail: fault.clone(), reconnect: None }
        };
        if let Ok(mut last) = lock(&self.last_error) {
            *last = Some(fault);
        }
        Some(alert)
    }

    pub fn recover(&self, cfg: &EngineConfig) -> anyhow::Result<Option<String>> {
        let _ops = lock(&self.ops)?;
        self.tunnel_api.reset_dns(INTERFACE);
        self.restore_timezone();
        let session = lock(&self.memory)?.session.clone();
        let Some(session) = session.filter(|_| cfg.kill_switch) else {
            self.update_memory(|m| m.session = None);
            if let Ok(mut slot) = lock(&self.firewall) {
                if slot.is_none() {
                    *slot = (self.new_firewall)().ok();
                }
            }
            return match self.apply_firewall(cfg) {
                Err(e) if !cfg.firewall_rules.is_empty() => Err(e),
                Err(e) => {
                    tracing::debug!("discard stale firewall rules: {e:#}");
                    Ok(None)
                }
                Ok(()) => Ok(None),
            };
        };
        let name = session.profile.clone();
        let profile = self.find(&name).ok();
        *lock(&self.active)? = Some(Active::pending(session, profile.as_ref()));
        self.set_egress(Egress::Blocked);
        self.apply_firewall(cfg)?;
        Ok(Some(name))
    }

    pub fn status(&self, cfg: &EngineConfig) -> VpnStatus {
        let mut status = VpnStatus {
            mode: cfg.vpn.mode,
            stealth_available: stealth::locate_core().is_some(),
            timezone: self.timezone.applied(),
            error: lock(&self.last_error).ok().and_then(|e| e.clone()),
            ..Default::default()
        };
        if let Ok(guard) = lock(&self.guard) {
            status.kill_switch_engaged = guard.as_ref().is_some_and(|g| g.kill_switch);
            status.webrtc_shield_engaged = guard.as_ref().is_some_and(|g| g.block_stun);
        }
        let Ok(active) = lock(&self.active) else { return status };
        let Some(active) = active.as_ref() else { return status };
        status.mode = active.session.mode;
        status.profile = Some(active.session.profile.clone());
        status.protocol = Some(active.protocol.to_string()).filter(|p| !p.is_empty());
        status.endpoint = Some(active.session.server.to_string());
        status.addresses = active.addresses.clone();
        match &active.link {
            None if active.connecting => status.state = VpnState::Connecting,
            None => status.state = VpnState::Dropped,
            Some(link) => {
                status.interface = Some(link.interface().to_string());
                (status.rx_bytes, status.tx_bytes) = link.traffic();
                status.last_handshake_secs = link.handshake_secs();
                let problem = link.fault().or_else(|| link.stall());
                status.state = match (&problem, link.established()) {
                    (Some(_), _) => VpnState::Dropped,
                    (None, true) => VpnState::Connected,
                    (None, false) => VpnState::Connecting,
                };
                if problem.is_some() {
                    status.error = problem;
                }
            }
        }
        status.connected = status.state == VpnState::Connected;
        status
    }

    pub fn engaged_mode(&self) -> Option<VpnMode> {
        lock(&self.active).ok()?.as_ref().map(|a| a.session.mode)
    }

    pub fn is_blocked(&self) -> bool {
        lock(&self.active).is_ok_and(|a| a.as_ref().is_some_and(|a| a.link.is_none() && !a.connecting))
    }

    pub fn is_blocked_on(&self, profile: &str) -> bool {
        lock(&self.active).is_ok_and(|a| {
            a.as_ref().is_some_and(|a| a.link.is_none() && !a.connecting && a.session.profile == profile)
        })
    }

    fn connected_profile(&self) -> Option<String> {
        let active = lock(&self.active).ok()?;
        let active = active.as_ref()?;
        let link = active.link.as_ref()?;
        (link.established() && link.fault().is_none()).then(|| active.session.profile.clone())
    }

    pub fn restore_timezone(&self) {
        if let Err(e) = self.timezone.restore() {
            tracing::warn!("restore time zone: {e:#}");
        }
    }

    pub fn sync_timezone(&self) -> anyhow::Result<Option<String>> {
        let generation = self.generation.load(Ordering::SeqCst);
        let current = || self.generation.load(Ordering::SeqCst) == generation;
        let deadline = Instant::now() + TIMEZONE_WAIT;
        let name = loop {
            if !current() {
                return Ok(None);
            }
            if let Some(name) = self.connected_profile() {
                break name;
            }
            if Instant::now() >= deadline {
                bail!("the tunnel did not become ready");
            }
            std::thread::sleep(Duration::from_millis(250));
        };
        let zone = match self.find(&name)?.timezone() {
            Some(zone) => zone.to_string(),
            None => {
                let mut attempt = 1;
                loop {
                    match timezone::lookup() {
                        Ok(zone) => break zone,
                        Err(e) if attempt >= TIMEZONE_ATTEMPTS || !current() => return Err(e),
                        Err(_) => std::thread::sleep(Duration::from_secs(2)),
                    }
                    attempt += 1;
                }
            }
        };
        let _ops = lock(&self.ops)?;
        if !current() || self.connected_profile().is_none() {
            return Ok(None);
        }
        self.timezone.apply(&zone).map(Some)
    }

    pub fn refresh_firewall(&self, cfg: &EngineConfig) -> anyhow::Result<()> {
        let _ops = lock(&self.ops)?;
        self.apply_firewall(cfg)
    }

    /// Rebuilds the full firewall state from configuration and tunnel state.
    /// The kill switch stays armed while a tunnel exists (even if it failed) and is lifted
    /// only on an explicit disconnect.
    fn apply_firewall(&self, cfg: &EngineConfig) -> anyhow::Result<()> {
        let guard = lock(&self.active)?.as_ref().and_then(|a| tunnel_guard(a, cfg));
        let mut slot = lock(&self.firewall)?;
        if slot.is_none() {
            if guard.is_none() && cfg.firewall_rules.is_empty() {
                *lock(&self.guard)? = None;
                return Ok(());
            }
            *slot = Some((self.new_firewall)()?);
        }
        let Some(firewall) = slot.as_mut() else { return Ok(()) };
        let app_rules = cfg.firewall_rules.iter().filter(|r| firewall.supports(&r.target)).cloned().collect();
        firewall.apply(&FirewallState { guard: guard.clone(), app_rules })?;
        *lock(&self.guard)? = guard;
        Ok(())
    }

    pub fn firewall_supports(&self, target: &shared_ipc::AppTarget) -> bool {
        match target {
            shared_ipc::AppTarget::Executable(_) => cfg!(windows),
            shared_ipc::AppTarget::Uid(_) | shared_ipc::AppTarget::Cgroup(_) => cfg!(target_os = "linux"),
        }
    }

    pub fn clear_firewall(&self) {
        if let Ok(mut fw) = self.firewall.lock() {
            if let Some(fw) = fw.as_mut() {
                if let Err(e) = fw.clear() {
                    tracing::warn!("firewall cleanup: {e}");
                }
            }
        }
        if let Ok(mut guard) = self.guard.lock() {
            *guard = None;
        }
    }

    pub async fn start_dns(&self, cfg: &EngineConfig) -> anyhow::Result<()> {
        let mut slot = self.dns.lock().await;
        if let Some(old) = slot.take() {
            old.stop();
        }
        if !cfg.dns.enabled {
            return Ok(());
        }
        let listen: SocketAddr = cfg.dns.listen.parse().context("invalid DNS listen address")?;
        let upstreams: Vec<SocketAddr> = cfg.dns.upstreams.iter().filter_map(|u| u.parse().ok()).collect();
        if upstreams.is_empty() {
            bail!("no valid DNS upstreams configured");
        }
        let dir = self.blocklist_dir.clone();
        let blocklist = tokio::task::spawn_blocking(move || Blocklist::load_dir(&dir)).await?;
        tracing::info!(domains = blocklist.len(), "DNS blocklist loaded");
        let egress = self.egress.clone();
        *slot = Some(DnsSinkhole::start(listen, upstreams, cfg.dns.block_mode, blocklist, egress).await?);
        Ok(())
    }

    pub async fn dns_running(&self) -> bool {
        self.dns.lock().await.is_some()
    }

    pub async fn dns_stats(&self) -> DnsStats {
        match self.dns.lock().await.as_ref() {
            Some(d) => d.stats(),
            None => DnsStats::default(),
        }
    }

    pub async fn reload_blocklists(&self) -> anyhow::Result<u64> {
        let dir = self.blocklist_dir.clone();
        let blocklist = tokio::task::spawn_blocking(move || Blocklist::load_dir(&dir)).await?;
        let n = blocklist.len() as u64;
        if let Some(d) = self.dns.lock().await.as_ref() {
            d.reload(blocklist);
        }
        Ok(n)
    }

    pub fn shutdown(&self, cfg: &EngineConfig) {
        let _ops = self.ops.lock();
        self.closed.store(true, Ordering::SeqCst);
        if let Err(e) = self.release(cfg) {
            tracing::warn!("network shutdown: {e:#}");
        }
        self.clear_firewall();
    }
}

#[cfg(test)]
mod tests;
