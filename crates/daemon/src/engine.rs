use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use anyhow::{anyhow, bail, Context};
use platform_os::{HardwareGuard, Platform, ProcessMonitor, VaultStorage};
use shared_ipc::{
    Detection, EngineConfig, EventCategory, Finding, Request, Response, ScanReport, Severity, ShieldState,
    StatusReport, PROTOCOL_VERSION,
};

use crate::config::ConfigStore;
use crate::events::{EventLog, NewEvent};
use crate::exclusions::Exclusions;
use crate::guard::{self, GuardRuntime};
use crate::host::{self, audit, cleaner};
use crate::net::{warp, NetManager};
use crate::quarantine::Quarantine;
use crate::scanner::hashdb::HashDb;
use crate::scanner::yara::{self, YaraEngine};
use crate::scanner::{Scanner, ScannerConfig, Verdict};

/// Compiled YARA code is dropped after this long without a scan (`SENTRY_YARA_IDLE_SECS`).
fn yara_idle_release() -> std::time::Duration {
    let secs = std::env::var("SENTRY_YARA_IDLE_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(120u64);
    std::time::Duration::from_secs(secs.max(5))
}

pub struct Paths {
    pub config_file: PathBuf,
    pub rules_dir: PathBuf,
    pub signatures_dir: PathBuf,
    pub hashdb: PathBuf,
    pub blocklists: PathBuf,
    pub advisories: PathBuf,
}

impl Paths {
    pub fn new(storage: &dyn VaultStorage) -> Self {
        let cfg = storage.config_dir();
        let data = storage.data_dir();
        Self {
            config_file: cfg.join("config.toml"),
            rules_dir: cfg.join("rules"),
            signatures_dir: cfg.join("signatures"),
            hashdb: data.join("signatures.bin"),
            blocklists: cfg.join("blocklists"),
            advisories: cfg.join("advisories.json"),
        }
    }
}

pub struct Engine {
    pub started: Instant,
    pub storage: Arc<dyn VaultStorage>,
    pub processes: Arc<dyn ProcessMonitor>,
    pub config: ConfigStore,
    pub events: EventLog,
    pub paths: Paths,
    pub quarantine: Quarantine,
    pub guard: Mutex<GuardRuntime>,
    pub net: NetManager,
    scanner: RwLock<Arc<Scanner>>,
    exclusions: RwLock<Arc<Exclusions>>,
    shadow: AtomicBool,
    hardware: Mutex<Option<Box<dyn HardwareGuard>>>,
    blocked: AtomicU64,
}

pub fn load_scanner(paths: &Paths, cfg: &EngineConfig) -> Scanner {
    let hashes = HashDb::load(&paths.signatures_dir, &paths.hashdb).unwrap_or_else(|e| {
        tracing::error!("signature database unavailable: {e}");
        HashDb::empty()
    });
    let workers = std::thread::available_parallelism().map(|n| (n.get() / 2).max(1)).unwrap_or(1);
    let mode = match std::env::current_exe() {
        Ok(exe) => yara::Mode::Worker(exe),
        Err(_) => yara::Mode::InProcess,
    };
    let yara = YaraEngine::load(&paths.rules_dir, mode, workers);
    Scanner::new(
        hashes,
        yara,
        ScannerConfig { entropy_threshold: cfg.entropy_threshold, max_file_bytes: cfg.max_scan_size_mb * 1024 * 1024 },
    )
}

fn build_exclusions(cfg: &EngineConfig, storage: &dyn VaultStorage) -> Exclusions {
    Exclusions::new(&cfg.exclusions, &[storage.data_dir(), storage.config_dir()])
}

/// Copies the rules, blocklists and advisory manifest shipped with the package into the
/// live configuration folders the first time the service starts (empty folders only, so
/// user edits and deletions are respected afterwards).
fn seed_defaults(paths: &Paths) {
    let mut sources = vec![PathBuf::from("/usr/share/sentry-core"), PathBuf::from("/usr/local/share/sentry-core")];
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        sources.insert(0, dir.join("defaults"));
        sources.insert(1, dir.join("resources").join("defaults"));
    }
    let is_empty = |d: &Path| std::fs::read_dir(d).map(|mut it| it.next().is_none()).unwrap_or(true);
    let rules_empty = is_empty(&paths.rules_dir);
    let blocklists_empty = is_empty(&paths.blocklists);
    for src in sources.iter().filter(|p| p.is_dir()) {
        for (from, to, empty) in [
            (src.join("rules"), &paths.rules_dir, rules_empty),
            (src.join("blocklists"), &paths.blocklists, blocklists_empty),
        ] {
            if !empty {
                continue;
            }
            for entry in std::fs::read_dir(&from).into_iter().flatten().flatten() {
                let dest = to.join(entry.file_name());
                if entry.path().is_file() && !dest.exists() {
                    if let Err(e) = std::fs::copy(entry.path(), &dest) {
                        tracing::warn!("could not seed {}: {e}", dest.display());
                    }
                }
            }
        }
        if !paths.advisories.exists() && src.join("advisories.json").is_file() {
            let _ = std::fs::copy(src.join("advisories.json"), &paths.advisories);
        }
    }
}

pub fn verdict_from_detection(d: &Detection) -> Option<Verdict> {
    Some(Verdict { sha256: d.sha256.clone(), findings: d.findings.clone(), score: d.score })
}

impl Engine {
    pub fn new(platform: Platform) -> anyhow::Result<Arc<Self>> {
        let storage = platform.storage.clone();
        for dir in [storage.data_dir(), storage.config_dir()] {
            std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        }
        let _ = storage.secure_path(&storage.data_dir());
        let paths = Paths::new(storage.as_ref());
        for dir in [&paths.rules_dir, &paths.signatures_dir, &paths.blocklists] {
            std::fs::create_dir_all(dir)?;
        }
        seed_defaults(&paths);
        let config = ConfigStore::load(paths.config_file.clone());
        let cfg = config.get();
        let scanner = load_scanner(&paths, &cfg);
        let quarantine = Quarantine::open(storage.clone())?;
        let net = NetManager::new(storage.clone(), platform.tunnel.clone(), paths.blocklists.clone());
        Ok(Arc::new(Self {
            started: Instant::now(),
            exclusions: RwLock::new(Arc::new(build_exclusions(&cfg, storage.as_ref()))),
            shadow: AtomicBool::new(cfg.shadow_mode),
            storage,
            processes: platform.processes.clone(),
            config,
            events: EventLog::default(),
            paths,
            quarantine,
            guard: Mutex::new(GuardRuntime::default()),
            net,
            scanner: RwLock::new(Arc::new(scanner)),
            hardware: Mutex::new(None),
            blocked: AtomicU64::new(0),
        }))
    }

    /// Brings up every protection module. Failures are logged and reported as degraded
    /// shields rather than aborting the service.
    pub async fn start_services(self: &Arc<Self>) {
        let cfg = self.config.get();
        let engine = self.clone();
        match tokio::task::spawn_blocking(move || guard::start(&engine)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => self.events.warn(EventCategory::System, "Real-time protection unavailable", e.to_string()),
            Err(e) => tracing::error!("guard start task failed: {e}"),
        }
        self.restart_hardware();
        if let Err(e) = self.net.start_dns(&cfg).await {
            self.events.warn(EventCategory::Network, "DNS sinkhole unavailable", e.to_string());
        }
        if !cfg.firewall_rules.is_empty() {
            if let Err(e) = self.net.apply_firewall(&cfg) {
                self.events.warn(EventCategory::Network, "Firewall rules not applied", e.to_string());
            }
        }
        platform_os::trim_memory();
        let weak = Arc::downgrade(self);
        let idle = yara_idle_release();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval((idle / 4).max(std::time::Duration::from_secs(1)));
            loop {
                tick.tick().await;
                let Some(engine) = weak.upgrade() else { return };
                tracing::trace!("idle release check");
                if engine.scanner().release_idle(idle) {
                    platform_os::trim_memory();
                    tracing::debug!("released idle YARA code");
                }
            }
        });
        let scanner = self.scanner();
        self.events.info(
            EventCategory::System,
            "Protection service started",
            format!("{} signatures, {} YARA rules", scanner.signature_count(), scanner.rule_count()),
        );
    }

    fn restart_hardware(self: &Arc<Self>) {
        if let Ok(mut slot) = self.hardware.lock() {
            if let Some(mut old) = slot.take() {
                old.stop();
            }
            match host::start_hardware(self) {
                Ok(g) => *slot = Some(g),
                Err(e) => self.events.warn(EventCategory::Hardware, "Hardware guard unavailable", e.to_string()),
            }
        }
    }

    pub fn shutdown(&self) {
        if let Ok(mut g) = self.guard.lock() {
            g.stop();
        }
        if let Ok(mut h) = self.hardware.lock() {
            if let Some(mut g) = h.take() {
                g.stop();
            }
        }
        self.net.shutdown();
    }

    pub fn scanner(&self) -> Arc<Scanner> {
        match self.scanner.read() {
            Ok(s) => s.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub fn exclusions(&self) -> Arc<Exclusions> {
        match self.exclusions.read() {
            Ok(e) => e.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        self.exclusions().is_excluded(path)
    }

    pub fn shadow_mode(&self) -> bool {
        self.shadow.load(Ordering::Relaxed)
    }

    /// Quarantines (or, in shadow mode, only reports) a detection and journals the outcome.
    pub fn respond_to_detection(&self, path: &Path, verdict: &Verdict, origin: &str, pid: Option<u32>) -> String {
        let summary = verdict.summary();
        let malicious = verdict.is_malicious();
        let action = if !malicious {
            "alerted".to_string()
        } else if self.shadow_mode() {
            "shadow mode: would quarantine".to_string()
        } else {
            match self.quarantine.quarantine(path, &verdict.sha256, &summary) {
                Ok(outcome) => {
                    self.blocked.fetch_add(1, Ordering::Relaxed);
                    if outcome.original_left_locked {
                        "quarantined (original locked in place until reboot)".to_string()
                    } else {
                        "quarantined".to_string()
                    }
                }
                Err(e) => format!("quarantine failed: {e:#}"),
            }
        };
        let title = if malicious { format!("{origin}: threat detected") } else { format!("{origin}: suspicious file") };
        self.events.push(NewEvent {
            severity: if malicious { Severity::Critical } else { Severity::Warning },
            category: EventCategory::Malware,
            title: &title,
            detail: summary,
            path: Some(path.display().to_string()),
            pid,
            action: Some(action.clone()),
        });
        action
    }

    async fn status(&self) -> StatusReport {
        let cfg = self.config.get();
        let (realtime, exec_gate, canary) = match self.guard.lock() {
            Ok(g) => (
                if g.running { ShieldState::Active } else { ShieldState::Off },
                match (g.running && cfg.exec_gate_enabled, g.caps.pre_exec_blocking) {
                    (true, true) => ShieldState::Active,
                    (true, false) => ShieldState::Degraded,
                    _ => ShieldState::Off,
                },
                if g.running && !g.canaries.paths().is_empty() { ShieldState::Active } else { ShieldState::Off },
            ),
            Err(_) => (ShieldState::Degraded, ShieldState::Degraded, ShieldState::Degraded),
        };
        let vpn = self.net.status();
        let scanner = self.scanner();
        StatusReport {
            version: env!("CARGO_PKG_VERSION").into(),
            os: platform_os::os_label(),
            uptime_secs: self.started.elapsed().as_secs(),
            shadow_mode: self.shadow_mode(),
            realtime,
            exec_gate,
            canary,
            dns: if self.net.dns_running().await { ShieldState::Active } else { ShieldState::Off },
            vpn: match (vpn.connected, vpn.error.is_some(), vpn.profile.is_some()) {
                (true, _, _) => ShieldState::Active,
                (false, true, true) => ShieldState::Degraded,
                _ => ShieldState::Off,
            },
            kill_switch: if cfg.kill_switch && self.net.is_tunnel_up() {
                ShieldState::Active
            } else if cfg.kill_switch {
                ShieldState::Degraded
            } else {
                ShieldState::Off
            },
            hardware: if self.hardware.lock().map(|h| h.is_some()).unwrap_or(false) {
                ShieldState::Active
            } else {
                ShieldState::Off
            },
            signatures: scanner.signature_count(),
            yara_rules: scanner.rule_count(),
            quarantined: self.quarantine.count(),
            threats_blocked: self.blocked.load(Ordering::Relaxed),
            rss_bytes: platform_os::current_rss(),
        }
    }

    async fn apply_config(self: &Arc<Self>, previous: &EngineConfig, next: &EngineConfig) {
        self.shadow.store(next.shadow_mode, Ordering::Relaxed);
        if previous.exclusions != next.exclusions {
            if let Ok(mut e) = self.exclusions.write() {
                *e = Arc::new(build_exclusions(next, self.storage.as_ref()));
            }
        }
        self.scanner().set_limits(next.entropy_threshold, next.max_scan_size_mb * 1024 * 1024);

        let guard_changed = previous.realtime_enabled != next.realtime_enabled
            || previous.exec_gate_enabled != next.exec_gate_enabled
            || previous.canary_enabled != next.canary_enabled
            || previous.extra_watch_paths != next.extra_watch_paths;
        if guard_changed {
            let engine = self.clone();
            match tokio::task::spawn_blocking(move || guard::start(&engine)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    self.events.warn(EventCategory::System, "Real-time protection unavailable", e.to_string())
                }
                Err(e) => tracing::error!("guard restart failed: {e}"),
            }
        }
        if previous.approved_media_apps != next.approved_media_apps {
            self.restart_hardware();
        }
        if previous.dns != next.dns {
            if let Err(e) = self.net.start_dns(next).await {
                self.events.warn(EventCategory::Network, "DNS sinkhole unavailable", e.to_string());
            }
        }
        if previous.kill_switch != next.kill_switch
            || previous.allow_lan != next.allow_lan
            || previous.firewall_rules != next.firewall_rules
        {
            if let Err(e) = self.net.apply_firewall(next) {
                self.events.warn(EventCategory::Network, "Firewall update failed", e.to_string());
            }
        }
    }

    async fn set_config(self: &Arc<Self>, f: impl FnOnce(&mut EngineConfig)) -> anyhow::Result<EngineConfig> {
        let previous = self.config.get();
        let next = self.config.update(f)?;
        self.apply_config(&previous, &next).await;
        Ok(next)
    }

    pub async fn handle(self: &Arc<Self>, req: Request) -> Response {
        match self.dispatch(req).await {
            Ok(r) => r,
            Err(e) => Response::error(format!("{e:#}")),
        }
    }

    async fn blocking<T, F>(&self, f: F) -> anyhow::Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> anyhow::Result<T> + Send + 'static,
    {
        tokio::task::spawn_blocking(f).await.map_err(|e| anyhow!("worker task failed: {e}"))?
    }

    async fn dispatch(self: &Arc<Self>, req: Request) -> anyhow::Result<Response> {
        Ok(match req {
            Request::Ping => Response::Pong { version: env!("CARGO_PKG_VERSION").into(), protocol: PROTOCOL_VERSION },
            Request::Status => Response::Status(self.status().await),
            Request::GetConfig => Response::Config(self.config.get()),
            Request::SetConfig(cfg) => Response::Config(self.set_config(move |c| *c = cfg).await?),
            Request::SetShadowMode { enabled } => {
                let cfg = self.set_config(move |c| c.shadow_mode = enabled).await?;
                self.events.info(
                    EventCategory::System,
                    if enabled { "Shadow mode enabled" } else { "Shadow mode disabled" },
                    if enabled {
                        "Threats are logged but not quarantined or terminated"
                    } else {
                        "Active remediation restored"
                    },
                );
                Response::Config(cfg)
            }
            Request::ScanPath { path } => Response::Scan(self.scan_path(PathBuf::from(path)).await?),
            Request::Events { since, limit } => {
                let (events, latest) = self.events.since(since, limit);
                Response::Events { events, latest }
            }

            Request::QuarantineList => {
                let engine = self.clone();
                Response::Quarantine(self.blocking(move || engine.quarantine.list()).await?)
            }
            Request::QuarantineRestore { id, destination } => {
                let engine = self.clone();
                let restored = self
                    .blocking(move || engine.quarantine.restore(&id, destination.as_deref().map(Path::new)))
                    .await?;
                self.events.info(
                    EventCategory::Malware,
                    "Item restored from quarantine",
                    restored.display().to_string(),
                );
                Response::Ok
            }
            Request::QuarantineDelete { id } => {
                let engine = self.clone();
                self.blocking(move || engine.quarantine.delete(&id)).await?;
                Response::Ok
            }

            Request::VpnStatus => Response::Vpn(self.net.status()),
            Request::VpnProfiles => Response::VpnProfiles(self.net.profiles()),
            Request::VpnImportConf { name, conf } => {
                self.net.import_conf(&name, &conf)?;
                Response::VpnProfiles(self.net.profiles())
            }
            Request::VpnRegisterWarp { name } => {
                let profile = self.blocking(move || warp::register(&name)).await?;
                let label = profile.name.clone();
                self.net.add_profile(profile)?;
                self.events.info(EventCategory::Network, "Cloudflare WARP registered", format!("profile {label}"));
                Response::VpnProfiles(self.net.profiles())
            }
            Request::VpnDeleteProfile { name } => {
                self.net.delete_profile(&name)?;
                Response::VpnProfiles(self.net.profiles())
            }
            Request::VpnConnect { name } => {
                let engine = self.clone();
                let cfg = self.config.get();
                let dns_running = self.net.dns_running().await;
                let label = name.clone();
                self.blocking(move || engine.net.connect(&name, &cfg, dns_running)).await?;
                self.events.info(EventCategory::Network, "VPN connected", format!("profile {label}"));
                Response::Vpn(self.net.status())
            }
            Request::VpnDisconnect => {
                let engine = self.clone();
                let cfg = self.config.get();
                self.blocking(move || engine.net.disconnect(&cfg)).await?;
                self.events.info(EventCategory::Network, "VPN disconnected", "Tunnel closed by user");
                Response::Vpn(self.net.status())
            }

            Request::DnsStats => Response::Dns(self.net.dns_stats().await),
            Request::DnsReloadBlocklists => {
                let n = self.net.reload_blocklists().await?;
                self.events.info(EventCategory::Network, "Blocklists reloaded", format!("{n} domains"));
                Response::Dns(self.net.dns_stats().await)
            }

            Request::FirewallRules => Response::FirewallRules(self.config.get().firewall_rules),
            Request::FirewallAddRule { mut rule } => {
                if !self.net.firewall_supports(&rule.target) {
                    bail!("this rule type is not supported on this operating system");
                }
                if rule.id.is_empty() {
                    rule.id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
                }
                let cfg = self
                    .set_config(move |c| {
                        c.firewall_rules.retain(|r| r.id != rule.id && r.target != rule.target);
                        c.firewall_rules.push(rule);
                    })
                    .await?;
                Response::FirewallRules(cfg.firewall_rules)
            }
            Request::FirewallRemoveRule { id } => {
                let cfg = self.set_config(move |c| c.firewall_rules.retain(|r| r.id != id)).await?;
                Response::FirewallRules(cfg.firewall_rules)
            }

            Request::Processes => Response::Processes(
                self.blocking(|| {
                    let list = audit::processes();
                    platform_os::trim_memory();
                    Ok(list)
                })
                .await?,
            ),
            Request::KillProcess { pid } => {
                let engine = self.clone();
                self.blocking(move || Ok(engine.processes.kill(pid)?)).await?;
                self.events.info(EventCategory::System, "Process terminated by user", format!("pid {pid}"));
                Response::Ok
            }
            Request::Sockets => {
                let engine = self.clone();
                Response::Sockets(self.blocking(move || Ok(engine.processes.sockets()?)).await?)
            }
            Request::Persistence => {
                let engine = self.clone();
                Response::Persistence(self.blocking(move || Ok(engine.processes.persistence()?)).await?)
            }
            Request::PackageAudit => {
                let engine = self.clone();
                Response::Packages(
                    self.blocking(move || {
                        let packages = engine.processes.installed_packages()?;
                        let advisories = audit::load_advisories(&engine.paths.advisories);
                        Ok(audit::audit(&packages, &advisories))
                    })
                    .await?,
                )
            }
            Request::MediaUsers => {
                let users = match self.hardware.lock() {
                    Ok(h) => match h.as_ref() {
                        Some(g) => g.media_users()?,
                        None => Vec::new(),
                    },
                    Err(_) => Vec::new(),
                };
                Response::MediaUsers(users)
            }

            Request::CleanerTargets => Response::CleanerTargets(cleaner::targets()),
            Request::CleanSystem { targets } => {
                let engine = self.clone();
                let report = self.blocking(move || Ok(cleaner::clean(&targets, engine.processes.as_ref()))).await?;
                self.events.info(
                    EventCategory::System,
                    "System privacy clean-up",
                    format!("{} files removed, {} bytes freed", report.files_removed, report.bytes_freed),
                );
                Response::Cleaned(report)
            }
        })
    }

    async fn scan_path(self: &Arc<Self>, path: PathBuf) -> anyhow::Result<ScanReport> {
        if !path.exists() {
            bail!("{} does not exist", path.display());
        }
        let engine = self.clone();
        self.blocking(move || {
            let scanner = engine.scanner();
            let mut report = if path.is_dir() {
                let cancel = AtomicBool::new(false);
                scanner.scan_tree(&path, &engine.exclusions(), &cancel)
            } else {
                let started = Instant::now();
                let verdict = scanner.scan_path(&path)?;
                let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                ScanReport {
                    files_scanned: u64::from(verdict.is_some()),
                    bytes_scanned: size,
                    skipped: u64::from(verdict.is_none()),
                    detections: verdict
                        .filter(Verdict::is_suspicious)
                        .map(|v| Detection {
                            path: path.display().to_string(),
                            sha256: v.sha256,
                            score: v.score,
                            findings: v.findings,
                            action: String::new(),
                        })
                        .into_iter()
                        .collect(),
                    elapsed_ms: started.elapsed().as_millis() as u64,
                }
            };
            for d in &mut report.detections {
                if let Some(v) = verdict_from_detection(d) {
                    d.action = engine.respond_to_detection(Path::new(&d.path), &v, "On-demand scan", None);
                }
            }
            platform_os::trim_memory();
            Ok(report)
        })
        .await
    }
}

/// Human summary used by the CLI.
pub fn describe(findings: &[Finding]) -> String {
    Verdict { sha256: String::new(), findings: findings.to_vec(), score: 0 }.summary()
}
