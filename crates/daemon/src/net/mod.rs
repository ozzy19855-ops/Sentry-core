pub mod dns;
pub mod warp;
pub mod wgconf;
pub mod wireguard;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Context};
use platform_os::{FirewallState, KillSwitchSpec, NetworkFirewall, VaultStorage, VpnTunnel};
use shared_ipc::{DnsStats, EngineConfig, VpnProfileSummary, VpnStatus};

use dns::{Blocklist, DnsSinkhole};
use wgconf::Profile;
use wireguard::TunnelHandle;

pub struct NetManager {
    profiles_path: PathBuf,
    blocklist_dir: PathBuf,
    storage: Arc<dyn VaultStorage>,
    tunnel_api: Arc<dyn VpnTunnel>,
    profiles: Mutex<Vec<Profile>>,
    tunnel: Mutex<Option<TunnelHandle>>,
    firewall: Mutex<Option<Box<dyn NetworkFirewall>>>,
    dns: tokio::sync::Mutex<Option<DnsSinkhole>>,
    last_error: Mutex<Option<String>>,
}

fn lock<T>(m: &Mutex<T>) -> anyhow::Result<std::sync::MutexGuard<'_, T>> {
    m.lock().map_err(|_| anyhow!("network state lock poisoned"))
}

impl NetManager {
    pub fn new(storage: Arc<dyn VaultStorage>, tunnel_api: Arc<dyn VpnTunnel>, blocklist_dir: PathBuf) -> Self {
        let dir = storage.data_dir().join("vpn");
        let profiles_path = dir.join("profiles.json");
        let profiles = std::fs::read(&profiles_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Vec<Profile>>(&b).ok())
            .unwrap_or_default();
        Self {
            profiles_path,
            blocklist_dir,
            storage,
            tunnel_api,
            profiles: Mutex::new(profiles),
            tunnel: Mutex::new(None),
            firewall: Mutex::new(None),
            dns: tokio::sync::Mutex::new(None),
            last_error: Mutex::new(None),
        }
    }

    fn save_profiles(&self, profiles: &[Profile]) -> anyhow::Result<()> {
        if let Some(dir) = self.profiles_path.parent() {
            std::fs::create_dir_all(dir)?;
            let _ = self.storage.secure_path(dir);
        }
        let tmp = self.profiles_path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(profiles)?)?;
        let _ = self.storage.secure_path(&tmp);
        std::fs::rename(&tmp, &self.profiles_path)?;
        Ok(())
    }

    pub fn profiles(&self) -> Vec<VpnProfileSummary> {
        lock(&self.profiles)
            .map(|p| {
                p.iter()
                    .map(|p| VpnProfileSummary {
                        name: p.name.clone(),
                        endpoint: p.peer.endpoint.clone(),
                        addresses: p.addresses.clone(),
                        source: p.source.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn add_profile(&self, profile: Profile) -> anyhow::Result<()> {
        let mut profiles = lock(&self.profiles)?;
        profiles.retain(|p| p.name != profile.name);
        profiles.push(profile);
        profiles.sort_by(|a, b| a.name.cmp(&b.name));
        self.save_profiles(&profiles)
    }

    pub fn import_conf(&self, name: &str, text: &str) -> anyhow::Result<()> {
        if text.len() > 64 * 1024 {
            bail!("configuration file is too large");
        }
        self.add_profile(wgconf::parse_conf(name, text)?)
    }

    pub fn delete_profile(&self, name: &str) -> anyhow::Result<()> {
        if lock(&self.tunnel)?.as_ref().is_some_and(|t| t.profile == name) {
            bail!("disconnect before deleting the active profile");
        }
        let mut profiles = lock(&self.profiles)?;
        let before = profiles.len();
        profiles.retain(|p| p.name != name);
        if profiles.len() == before {
            bail!("no profile named {name}");
        }
        self.save_profiles(&profiles)
    }

    /// Brings the tunnel up (blocking). DNS is pointed at the local sinkhole when it is running.
    pub fn connect(&self, name: &str, cfg: &EngineConfig, dns_running: bool) -> anyhow::Result<()> {
        let profile = lock(&self.profiles)?
            .iter()
            .find(|p| p.name == name)
            .cloned()
            .ok_or_else(|| anyhow!("no profile named {name}"))?;
        self.take_tunnel()?;
        let dns: Vec<IpAddr> = if dns_running {
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        } else {
            profile.dns.iter().filter_map(|d| d.parse().ok()).collect()
        };
        let handle = wireguard::start(self.tunnel_api.clone(), &profile, dns).context("bring tunnel up")?;
        *lock(&self.tunnel)? = Some(handle);
        *lock(&self.last_error)? = None;
        if let Err(e) = self.apply_firewall(cfg) {
            *lock(&self.last_error)? = Some(format!("kill switch: {e}"));
            return Err(e);
        }
        Ok(())
    }

    pub fn disconnect(&self, cfg: &EngineConfig) -> anyhow::Result<()> {
        self.take_tunnel()?;
        self.apply_firewall(cfg)
    }

    fn take_tunnel(&self) -> anyhow::Result<()> {
        if let Some(handle) = lock(&self.tunnel)?.take() {
            handle.shutdown();
        }
        Ok(())
    }

    pub fn status(&self) -> VpnStatus {
        let tunnel = match lock(&self.tunnel) {
            Ok(t) => t,
            Err(e) => return VpnStatus { error: Some(e.to_string()), ..Default::default() },
        };
        let last_error = lock(&self.last_error).ok().and_then(|e| e.clone());
        match tunnel.as_ref() {
            None => VpnStatus { error: last_error, ..Default::default() },
            Some(t) => {
                let fatal = t.fatal.lock().ok().and_then(|f| f.clone());
                let handshake = t.stats.last_handshake.lock().ok().and_then(|h| *h);
                VpnStatus {
                    connected: fatal.is_none(),
                    profile: Some(t.profile.clone()),
                    interface: Some(t.interface.clone()),
                    endpoint: Some(t.endpoint.to_string()),
                    addresses: t.addresses.clone(),
                    last_handshake_secs: handshake.map(|h| h.elapsed().as_secs()),
                    rx_bytes: t.stats.rx.load(Ordering::Relaxed),
                    tx_bytes: t.stats.tx.load(Ordering::Relaxed),
                    error: fatal.or(last_error),
                }
            }
        }
    }

    pub fn is_tunnel_up(&self) -> bool {
        lock(&self.tunnel).map(|t| t.is_some()).unwrap_or(false)
    }

    /// Rebuilds the full firewall state from configuration and tunnel state.
    /// The kill switch stays armed while a tunnel exists (even if it failed) and is lifted
    /// only on an explicit disconnect.
    pub fn apply_firewall(&self, cfg: &EngineConfig) -> anyhow::Result<()> {
        let kill_switch = if cfg.kill_switch {
            lock(&self.tunnel)?.as_ref().map(|t| KillSwitchSpec {
                tunnel_interface: t.interface.clone(),
                endpoints: vec![t.endpoint],
                allow_lan: cfg.allow_lan,
            })
        } else {
            None
        };
        let mut fw_slot = lock(&self.firewall)?;
        if kill_switch.is_none() && cfg.firewall_rules.is_empty() {
            if let Some(fw) = fw_slot.as_mut() {
                fw.clear()?;
            }
            return Ok(());
        }
        if fw_slot.is_none() {
            *fw_slot = Some(platform_os::new_firewall()?);
        }
        let Some(fw) = fw_slot.as_mut() else { return Ok(()) };
        let app_rules = cfg.firewall_rules.iter().filter(|r| fw.supports(&r.target)).cloned().collect();
        fw.apply(&FirewallState { kill_switch, app_rules })?;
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
        *slot = Some(DnsSinkhole::start(listen, upstreams, cfg.dns.block_mode, blocklist).await?);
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

    pub fn shutdown(&self) {
        if let Ok(mut t) = self.tunnel.lock() {
            if let Some(h) = t.take() {
                h.shutdown();
            }
        }
        self.clear_firewall();
    }
}
