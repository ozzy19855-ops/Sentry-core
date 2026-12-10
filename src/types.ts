export type ShieldState = "active" | "degraded" | "off";
export type Severity = "info" | "warning" | "critical";
export type BlockMode = "nx_domain" | "zero_ip";

export type AppTarget =
  | { kind: "executable"; value: string }
  | { kind: "uid"; value: number }
  | { kind: "cgroup"; value: string };

export interface AppRule {
  id: string;
  target: AppTarget;
  label: string;
}

export interface DnsConfig {
  enabled: boolean;
  listen: string;
  upstreams: string[];
  block_mode: BlockMode;
}

export type VpnMode = "speed" | "stealth";
export type VpnState = "disconnected" | "connecting" | "connected" | "dropped";

export interface VpnConfig {
  mode: VpnMode;
  webrtc_shield: boolean;
  timezone_sync_speed: boolean;
  timezone_sync_stealth: boolean;
}

export interface EngineConfig {
  shadow_mode: boolean;
  realtime_enabled: boolean;
  exec_gate_enabled: boolean;
  exclusions: string[];
  extra_watch_paths: string[];
  canary_enabled: boolean;
  bulk_rename_threshold: number;
  bulk_rename_window_secs: number;
  entropy_threshold: number;
  max_scan_size_mb: number;
  process_allowlist: string[];
  approved_media_apps: string[];
  usb_autoscan: boolean;
  dns: DnsConfig;
  kill_switch: boolean;
  allow_lan: boolean;
  firewall_rules: AppRule[];
  vpn: VpnConfig;
}

export interface StatusReport {
  version: string;
  os: string;
  uptime_secs: number;
  shadow_mode: boolean;
  realtime: ShieldState;
  exec_gate: ShieldState;
  canary: ShieldState;
  dns: ShieldState;
  vpn: ShieldState;
  kill_switch: ShieldState;
  hardware: ShieldState;
  signatures: number;
  yara_rules: number;
  quarantined: number;
  threats_blocked: number;
  rss_bytes: number;
}

export type Finding =
  | { kind: "known_hash"; source: string }
  | { kind: "yara"; rule: string; namespace: string }
  | { kind: "high_entropy"; section: string; entropy: number }
  | { kind: "anomalous_entry_point"; detail: string }
  | { kind: "suspicious_import"; name: string }
  | { kind: "suspicious_string"; value: string };

export interface Detection {
  path: string;
  sha256: string;
  findings: Finding[];
  score: number;
  action: string;
}

export interface ScanReport {
  files_scanned: number;
  bytes_scanned: number;
  skipped: number;
  detections: Detection[];
  elapsed_ms: number;
}

export interface SecurityEvent {
  seq: number;
  ts: number;
  severity: Severity;
  category: "malware" | "ransomware" | "network" | "hardware" | "usb" | "system";
  title: string;
  detail: string;
  path: string | null;
  pid: number | null;
  action: string | null;
}

export interface QuarantineEntry {
  id: string;
  original_path: string;
  sha256: string;
  size: number;
  reason: string;
  quarantined_at: number;
}

export interface VpnStatus {
  state: VpnState;
  connected: boolean;
  mode: VpnMode;
  profile: string | null;
  protocol: string | null;
  interface: string | null;
  endpoint: string | null;
  addresses: string[];
  last_handshake_secs: number | null;
  rx_bytes: number;
  tx_bytes: number;
  kill_switch_engaged: boolean;
  webrtc_shield_engaged: boolean;
  timezone: string | null;
  stealth_available: boolean;
  error: string | null;
}

export interface VpnProfileSummary {
  name: string;
  mode: VpnMode;
  protocol: string;
  endpoint: string;
  addresses: string[];
  source: string;
}

export interface DnsStats {
  running: boolean;
  listen: string;
  queries: number;
  blocked: number;
  forwarded: number;
  failures: number;
  blocklist_size: number;
  recent_blocked: string[];
}

export interface ProcessInfo {
  pid: number;
  parent: number | null;
  name: string;
  exe: string | null;
  cpu: number;
  memory: number;
}

export interface SocketEntry {
  protocol: string;
  local: string;
  remote: string;
  state: string;
  pid: number | null;
  process: string | null;
}

export interface PersistenceEntry {
  kind: string;
  location: string;
  name: string;
  command: string;
  suspicious: boolean;
  note: string | null;
}

export interface PackageFinding {
  package: { name: string; version: string; source: string };
  advisory: string;
  severity: Severity;
  summary: string;
  fixed_in: string | null;
}

export interface MediaAccess {
  device: string;
  kind: "camera" | "microphone";
  pid: number | null;
  process: string;
  approved: boolean;
}

export interface CleanerTarget {
  id: string;
  label: string;
  description: string;
  default_selected: boolean;
}

export interface CleanReport {
  files_removed: number;
  bytes_freed: number;
  errors: string[];
}

export type Request =
  | { type: "Ping" }
  | { type: "Status" }
  | { type: "GetConfig" }
  | { type: "SetConfig"; data: EngineConfig }
  | { type: "SetShadowMode"; data: { enabled: boolean } }
  | { type: "ScanPath"; data: { path: string } }
  | { type: "Events"; data: { since: number; limit: number } }
  | { type: "QuarantineList" }
  | { type: "QuarantineRestore"; data: { id: string; destination: string | null } }
  | { type: "QuarantineDelete"; data: { id: string } }
  | { type: "VpnStatus" }
  | { type: "VpnProfiles" }
  | { type: "VpnImportConf"; data: { name: string; conf: string } }
  | { type: "VpnRegisterWarp"; data: { name: string } }
  | { type: "VpnDeleteProfile"; data: { name: string } }
  | { type: "VpnConnect"; data: { name: string } }
  | { type: "VpnDisconnect" }
  | { type: "VpnSetMode"; data: { mode: VpnMode } }
  | { type: "DnsStats" }
  | { type: "DnsReloadBlocklists" }
  | { type: "FirewallRules" }
  | { type: "FirewallAddRule"; data: { rule: AppRule } }
  | { type: "FirewallRemoveRule"; data: { id: string } }
  | { type: "Processes" }
  | { type: "KillProcess"; data: { pid: number } }
  | { type: "Sockets" }
  | { type: "Persistence" }
  | { type: "PackageAudit" }
  | { type: "MediaUsers" }
  | { type: "CleanerTargets" }
  | { type: "CleanSystem"; data: { targets: string[] } };

export interface ResponseMap {
  Ok: undefined;
  Pong: { version: string; protocol: number };
  Status: StatusReport;
  Config: EngineConfig;
  Scan: ScanReport;
  Events: { events: SecurityEvent[]; latest: number };
  Quarantine: QuarantineEntry[];
  Vpn: VpnStatus;
  VpnProfiles: VpnProfileSummary[];
  Dns: DnsStats;
  FirewallRules: AppRule[];
  Processes: ProcessInfo[];
  Sockets: SocketEntry[];
  Persistence: PersistenceEntry[];
  Packages: PackageFinding[];
  MediaUsers: MediaAccess[];
  CleanerTargets: CleanerTarget[];
  Cleaned: CleanReport;
}

export type Response =
  | { type: "Error"; data: { message: string } }
  | { [K in keyof ResponseMap]: { type: K; data: ResponseMap[K] } }[keyof ResponseMap];

export interface VaultStatus {
  initialized: boolean;
  unlocked: boolean;
}

export interface VaultEntry {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  totp: string;
  updated: number;
}

export interface VaultSummary {
  id: string;
  title: string;
  username: string;
  url: string;
  has_totp: boolean;
  updated: number;
}

export interface TotpCode {
  code: string;
  remaining: number;
}

export interface GeneratorOptions {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  avoid_ambiguous: boolean;
}

export interface ShredReport {
  files: number;
  bytes: number;
  errors: string[];
}
