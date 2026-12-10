//! OS abstraction layer. Every platform-specific API lives behind the traits in this
//! crate; the engine only ever talks to `platform_os::current()` handles.

use std::fs::File;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::mpsc::SyncSender;
use std::sync::Arc;

pub use shared_ipc::{AppRule, AppTarget, InstalledPackage, MediaAccess, MediaKind, PersistenceEntry, SocketEntry};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as imp;

#[cfg(target_os = "windows")]
mod win;
#[cfg(target_os = "windows")]
use win as imp;

#[cfg(target_os = "windows")]
pub use win::PipeSecurity;

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
compile_error!("platform-os supports Windows and Linux targets only");

#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    #[error("not supported on this platform: {0}")]
    Unsupported(&'static str),
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    Os(String),
}

impl PlatformError {
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        PlatformError::Io { context: context.into(), source }
    }
}

pub type Result<T> = std::result::Result<T, PlatformError>;

// ---------------------------------------------------------------------------
// File system guard
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsEventKind {
    Written,
    Created,
    Renamed,
    Removed,
    CanaryTouched,
}

#[derive(Debug, Clone)]
pub struct FsEvent {
    pub kind: FsEventKind,
    pub path: PathBuf,
    /// Originating process, when the platform can attribute the event.
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecDecision {
    Allow,
    Deny,
}

/// Consulted synchronously for pre-execution permission events. Implementations must be
/// fast and must never block indefinitely: the requesting process is frozen until a
/// decision is returned.
pub trait ExecGate: Send + Sync {
    fn decide(&self, path: &Path, file: &File, pid: u32) -> ExecDecision;
}

#[derive(Debug, Clone, Default)]
pub struct WatchSpec {
    pub roots: Vec<PathBuf>,
    pub canaries: Vec<PathBuf>,
    pub exec_gate: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct GuardCapabilities {
    /// Executions can be blocked before the first instruction runs.
    pub pre_exec_blocking: bool,
    /// Canary modifications are attributed to an exact PID.
    pub canary_pid_attribution: bool,
}

pub trait FileGuard: Send {
    fn start(
        &mut self,
        spec: WatchSpec,
        sink: SyncSender<FsEvent>,
        gate: Option<Arc<dyn ExecGate>>,
    ) -> Result<GuardCapabilities>;
    fn stop(&mut self);
}

// ---------------------------------------------------------------------------
// Network firewall
// ---------------------------------------------------------------------------

pub const STUN_PORTS: [u16; 2] = [3478, 19302];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VpnEndpoint {
    pub address: SocketAddr,
    pub transport: Transport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelGuard {
    pub tunnel_interface: Option<String>,
    pub endpoints: Vec<VpnEndpoint>,
    pub kill_switch: bool,
    pub allow_lan: bool,
    pub block_stun: bool,
    pub block_dns_leaks: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallState {
    pub guard: Option<TunnelGuard>,
    pub app_rules: Vec<AppRule>,
}

pub trait NetworkFirewall: Send {
    /// Atomically replaces every rule owned by this suite with `state`.
    fn apply(&mut self, state: &FirewallState) -> Result<()>;
    /// Removes every rule owned by this suite.
    fn clear(&mut self) -> Result<()>;
    fn supports(&self, target: &AppTarget) -> bool;
}

// ---------------------------------------------------------------------------
// VPN tunnel
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct TunnelSpec {
    pub name: String,
    pub addresses: Vec<(IpAddr, u8)>,
    pub mtu: u16,
}

pub trait TunDevice: Send + Sync {
    fn name(&self) -> &str;
    /// Blocks for at most ~250 ms; returns `Ok(0)` on timeout so callers can poll a stop flag.
    fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize>;
    fn send(&self, packet: &[u8]) -> std::io::Result<()>;
    fn shutdown(&self);
}

/// Opaque routing state returned by `install_routes`; dropping it does not remove routes,
/// call `VpnTunnel::remove_routes` explicitly.
#[derive(Debug, Clone, Default)]
pub struct RouteState {
    pub commands_undo: Vec<Vec<String>>,
}

pub trait VpnTunnel: Send + Sync {
    fn create(&self, spec: &TunnelSpec) -> Result<Arc<dyn TunDevice>>;
    fn set_dns(&self, interface: &str, servers: &[IpAddr]) -> Result<()>;
    fn reset_dns(&self, interface: &str);
    fn install_routes(&self, interface: &str, endpoint: SocketAddr, fwmark: u32) -> Result<RouteState>;
    fn remove_routes(&self, state: &RouteState);
    /// Prepares the encrypted transport socket so it bypasses the tunnel routes.
    fn prepare_transport_socket(&self, socket: &std::net::UdpSocket, fwmark: u32) -> Result<()>;
    fn interface_bytes(&self, interface: &str) -> Option<(u64, u64)>;
}

#[cfg(unix)]
pub fn bind_to_interface(socket: &impl std::os::fd::AsFd, interface: &str, ipv6: bool) -> Result<()> {
    imp::bind_to_interface(socket, interface, ipv6)
}

#[cfg(windows)]
pub fn bind_to_interface(socket: &impl std::os::windows::io::AsRawSocket, interface: &str, ipv6: bool) -> Result<()> {
    imp::bind_to_interface(socket, interface, ipv6)
}

pub fn spawn_supervised(command: &mut Command) -> Result<Child> {
    imp::spawn_supervised(command)
}

pub trait TimeZoneControl: Send + Sync {
    fn current(&self) -> Result<String>;
    fn set(&self, zone: &str) -> Result<()>;
    fn native_name(&self, iana: &str) -> Option<String>;
}

pub fn is_iana_zone_name(zone: &str) -> bool {
    !zone.is_empty()
        && zone.len() <= 64
        && zone.split('/').all(|part| {
            part.starts_with(|c: char| c.is_ascii_alphabetic())
                && part.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+'))
        })
}

// ---------------------------------------------------------------------------
// Processes, sockets, persistence, packages
// ---------------------------------------------------------------------------

pub trait ProcessMonitor: Send + Sync {
    fn kill(&self, pid: u32) -> Result<()>;
    fn sockets(&self) -> Result<Vec<SocketEntry>>;
    fn persistence(&self) -> Result<Vec<PersistenceEntry>>;
    fn installed_packages(&self) -> Result<Vec<InstalledPackage>>;
    /// Processes currently holding `path` open, when the platform exposes it.
    fn file_holders(&self, path: &Path) -> Vec<u32>;
    fn flush_dns_cache(&self) -> Result<()>;
}

// ---------------------------------------------------------------------------
// Hardware guards
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum HardwareEvent {
    MediaAccess(MediaAccess),
    StorageMounted { device: String, mount_point: PathBuf },
    KeyboardAttached { device: String },
    UsbDevice { device: String, action: String },
}

pub trait HardwareGuard: Send {
    fn start(&mut self, sink: SyncSender<HardwareEvent>) -> Result<()>;
    fn media_users(&self) -> Result<Vec<MediaAccess>>;
    fn stop(&mut self);
}

// ---------------------------------------------------------------------------
// Protected storage
// ---------------------------------------------------------------------------

pub trait VaultStorage: Send + Sync {
    fn data_dir(&self) -> PathBuf;
    fn config_dir(&self) -> PathBuf;
    fn quarantine_dir(&self) -> PathBuf {
        self.data_dir().join("quarantine")
    }
    /// Makes `path` accessible to the service account only.
    fn secure_path(&self, path: &Path) -> Result<()>;
    /// Strips every permission from a suspicious file before it is touched further.
    fn lock_down(&self, path: &Path) -> Result<Option<u32>>;
    fn restore_mode(&self, path: &Path, mode: Option<u32>) -> Result<()>;
    /// User folders the real-time guard watches by default.
    fn default_watch_roots(&self) -> Vec<PathBuf>;
}

/// Bundle of handles for the current platform.
pub struct Platform {
    pub storage: Arc<dyn VaultStorage>,
    pub processes: Arc<dyn ProcessMonitor>,
    pub tunnel: Arc<dyn VpnTunnel>,
    pub timezone: Arc<dyn TimeZoneControl>,
}

pub fn current() -> Platform {
    Platform {
        storage: Arc::new(imp::Storage),
        processes: Arc::new(imp::Processes),
        tunnel: Arc::new(imp::Tunnel),
        timezone: Arc::new(imp::TimeZone),
    }
}

pub fn new_file_guard() -> Box<dyn FileGuard> {
    Box::new(imp::FsGuard::default())
}

pub fn new_firewall() -> Result<Box<dyn NetworkFirewall>> {
    Ok(Box::new(imp::Firewall::new()?))
}

pub fn new_hardware_guard(approved: Vec<String>) -> Box<dyn HardwareGuard> {
    Box::new(imp::Hardware::new(approved))
}

pub fn is_elevated() -> bool {
    imp::is_elevated()
}

pub fn os_label() -> String {
    imp::os_label()
}

/// Configures the allocator for a long-running service with bursty workloads: large
/// buffers are served by mmap and handed straight back to the OS when freed.
pub fn tune_allocator() {
    imp::tune_allocator()
}

/// Returns freed heap pages to the OS after bursty work (scans, audits) so the idle
/// footprint stays small.
pub fn trim_memory() {
    imp::trim_memory()
}

/// Resident set size of the current process in bytes.
pub fn current_rss() -> u64 {
    imp::current_rss()
}

pub(crate) fn run_command(program: &str, args: &[&str]) -> Result<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|e| PlatformError::io(format!("spawn {program}"), e))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let detail = if output.stderr.is_empty() { &output.stdout } else { &output.stderr };
        Err(PlatformError::Os(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(detail).trim())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_zone_names() {
        for zone in ["Europe/Berlin", "America/Argentina/Buenos_Aires", "Etc/GMT+5", "UTC"] {
            assert!(is_iana_zone_name(zone), "{zone}");
        }
        for zone in ["", "../etc/passwd", "/etc/localtime", "Europe/", "-f", "Europe/Berlin; reboot"] {
            assert!(!is_iana_zone_name(zone), "{zone}");
        }
    }
}
