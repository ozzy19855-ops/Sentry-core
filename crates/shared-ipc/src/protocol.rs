use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum Request {
    Ping,
    Status,
    GetConfig,
    SetConfig(EngineConfig),
    SetShadowMode { enabled: bool },
    ScanPath { path: String },
    Events { since: u64, limit: u32 },

    QuarantineList,
    QuarantineRestore { id: String, destination: Option<String> },
    QuarantineDelete { id: String },

    VpnStatus,
    VpnProfiles,
    VpnImportConf { name: String, conf: String },
    VpnRegisterWarp { name: String },
    VpnDeleteProfile { name: String },
    VpnConnect { name: String },
    VpnDisconnect,
    VpnSetMode { mode: VpnMode },

    DnsStats,
    DnsReloadBlocklists,

    FirewallRules,
    FirewallAddRule { rule: AppRule },
    FirewallRemoveRule { id: String },

    Processes,
    KillProcess { pid: u32 },
    Sockets,
    Persistence,
    PackageAudit,
    MediaUsers,

    CleanerTargets,
    CleanSystem { targets: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum Response {
    Ok,
    Error { message: String },
    Pong { version: String, protocol: u32 },
    Status(StatusReport),
    Config(EngineConfig),
    Scan(ScanReport),
    Events { events: Vec<Event>, latest: u64 },
    Quarantine(Vec<QuarantineEntry>),
    Vpn(VpnStatus),
    VpnProfiles(Vec<VpnProfileSummary>),
    Dns(DnsStats),
    FirewallRules(Vec<AppRule>),
    Processes(Vec<ProcessInfo>),
    Sockets(Vec<SocketEntry>),
    Persistence(Vec<PersistenceEntry>),
    Packages(Vec<PackageFinding>),
    MediaUsers(Vec<MediaAccess>),
    CleanerTargets(Vec<CleanerTarget>),
    Cleaned(CleanReport),
}

impl Response {
    pub fn error(message: impl Into<String>) -> Self {
        Response::Error { message: message.into() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct EngineConfig {
    pub shadow_mode: bool,
    pub realtime_enabled: bool,
    pub exec_gate_enabled: bool,
    pub exclusions: Vec<String>,
    pub extra_watch_paths: Vec<String>,
    pub canary_enabled: bool,
    pub bulk_rename_threshold: u32,
    pub bulk_rename_window_secs: u32,
    pub entropy_threshold: f64,
    pub max_scan_size_mb: u64,
    pub process_allowlist: Vec<String>,
    pub approved_media_apps: Vec<String>,
    pub usb_autoscan: bool,
    pub dns: DnsConfig,
    pub kill_switch: bool,
    pub allow_lan: bool,
    pub firewall_rules: Vec<AppRule>,
    pub vpn: VpnConfig,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            shadow_mode: false,
            realtime_enabled: true,
            exec_gate_enabled: true,
            exclusions: vec![
                "**/target/debug/**".into(),
                "**/target/release/**".into(),
                "**/node_modules/**".into(),
                "**/.git/objects/**".into(),
                "**/.cargo/registry/**".into(),
                "**/.rustup/**".into(),
            ],
            extra_watch_paths: Vec::new(),
            canary_enabled: true,
            bulk_rename_threshold: 40,
            bulk_rename_window_secs: 5,
            entropy_threshold: 7.2,
            max_scan_size_mb: 256,
            process_allowlist: Vec::new(),
            approved_media_apps: Vec::new(),
            usb_autoscan: true,
            dns: DnsConfig::default(),
            kill_switch: true,
            allow_lan: false,
            firewall_rules: Vec::new(),
            vpn: VpnConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VpnMode {
    #[default]
    Speed,
    Stealth,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VpnState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Dropped,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct VpnConfig {
    pub mode: VpnMode,
    pub webrtc_shield: bool,
    pub timezone_sync_speed: bool,
    pub timezone_sync_stealth: bool,
}

impl Default for VpnConfig {
    fn default() -> Self {
        Self { mode: VpnMode::Speed, webrtc_shield: true, timezone_sync_speed: false, timezone_sync_stealth: true }
    }
}

impl VpnConfig {
    pub fn timezone_sync(&self, mode: VpnMode) -> bool {
        match mode {
            VpnMode::Speed => self.timezone_sync_speed,
            VpnMode::Stealth => self.timezone_sync_stealth,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DnsConfig {
    pub enabled: bool,
    pub listen: String,
    pub upstreams: Vec<String>,
    pub block_mode: BlockMode,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "127.0.0.1:53".into(),
            upstreams: vec!["1.1.1.1:53".into(), "9.9.9.9:53".into()],
            block_mode: BlockMode::NxDomain,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BlockMode {
    NxDomain,
    ZeroIp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppRule {
    pub id: String,
    pub target: AppTarget,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AppTarget {
    Executable(String),
    Uid(u32),
    Cgroup(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StatusReport {
    pub version: String,
    pub os: String,
    pub uptime_secs: u64,
    pub shadow_mode: bool,
    pub realtime: ShieldState,
    pub exec_gate: ShieldState,
    pub canary: ShieldState,
    pub dns: ShieldState,
    pub vpn: ShieldState,
    pub kill_switch: ShieldState,
    pub hardware: ShieldState,
    pub signatures: u64,
    pub yara_rules: u64,
    pub quarantined: u64,
    pub threats_blocked: u64,
    pub rss_bytes: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShieldState {
    Active,
    Degraded,
    #[default]
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub skipped: u64,
    pub detections: Vec<Detection>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detection {
    pub path: String,
    pub sha256: String,
    pub findings: Vec<Finding>,
    pub score: u32,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Finding {
    KnownHash { source: String },
    Yara { rule: String, namespace: String },
    HighEntropy { section: String, entropy: f64 },
    AnomalousEntryPoint { detail: String },
    SuspiciousImport { name: String },
    SuspiciousString { value: String },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Malware,
    Ransomware,
    Network,
    Hardware,
    Usb,
    System,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub ts: u64,
    pub severity: Severity,
    pub category: EventCategory,
    pub title: String,
    pub detail: String,
    pub path: Option<String>,
    pub pid: Option<u32>,
    pub action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub size: u64,
    pub reason: String,
    pub quarantined_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VpnStatus {
    pub state: VpnState,
    pub connected: bool,
    pub mode: VpnMode,
    pub profile: Option<String>,
    pub protocol: Option<String>,
    pub interface: Option<String>,
    pub endpoint: Option<String>,
    pub addresses: Vec<String>,
    pub last_handshake_secs: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub kill_switch_engaged: bool,
    pub webrtc_shield_engaged: bool,
    pub timezone: Option<String>,
    pub stealth_available: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnProfileSummary {
    pub name: String,
    pub mode: VpnMode,
    pub protocol: String,
    pub endpoint: String,
    pub addresses: Vec<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsStats {
    pub running: bool,
    pub listen: String,
    pub queries: u64,
    pub blocked: u64,
    pub forwarded: u64,
    pub failures: u64,
    pub blocklist_size: u64,
    pub recent_blocked: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent: Option<u32>,
    pub name: String,
    pub exe: Option<String>,
    pub cpu: f32,
    pub memory: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SocketEntry {
    pub protocol: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pid: Option<u32>,
    pub process: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistenceEntry {
    pub kind: String,
    pub location: String,
    pub name: String,
    pub command: String,
    pub suspicious: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledPackage {
    pub name: String,
    pub version: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageFinding {
    pub package: InstalledPackage,
    pub advisory: String,
    pub severity: Severity,
    pub summary: String,
    pub fixed_in: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaAccess {
    pub device: String,
    pub kind: MediaKind,
    pub pid: Option<u32>,
    pub process: String,
    pub approved: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Camera,
    Microphone,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanerTarget {
    pub id: String,
    pub label: String,
    pub description: String,
    pub default_selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CleanReport {
    pub files_removed: u64,
    pub bytes_freed: u64,
    pub errors: Vec<String>,
}
