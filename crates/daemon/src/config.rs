use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use anyhow::Context;
use shared_ipc::EngineConfig;

pub struct ConfigStore {
    path: PathBuf,
    current: RwLock<EngineConfig>,
}

impl ConfigStore {
    pub fn load(path: PathBuf) -> Self {
        let current = match fs::read_to_string(&path) {
            Ok(text) => match toml::from_str::<EngineConfig>(&text) {
                Ok(cfg) => cfg,
                Err(e) => {
                    tracing::error!("invalid config {}: {e}; using defaults", path.display());
                    EngineConfig::default()
                }
            },
            Err(_) => EngineConfig::default(),
        };
        Self { path, current: RwLock::new(sanitize(current)) }
    }

    pub fn get(&self) -> EngineConfig {
        self.current.read().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn update(&self, f: impl FnOnce(&mut EngineConfig)) -> anyhow::Result<EngineConfig> {
        let mut guard = self.current.write().map_err(|_| anyhow::anyhow!("config lock poisoned"))?;
        let mut next = guard.clone();
        f(&mut next);
        let next = sanitize(next);
        persist(&self.path, &next)?;
        *guard = next.clone();
        Ok(next)
    }
}

fn sanitize(mut cfg: EngineConfig) -> EngineConfig {
    cfg.entropy_threshold = cfg.entropy_threshold.clamp(6.0, 7.99);
    cfg.max_scan_size_mb = cfg.max_scan_size_mb.clamp(1, 4096);
    cfg.bulk_rename_threshold = cfg.bulk_rename_threshold.clamp(5, 10_000);
    cfg.bulk_rename_window_secs = cfg.bulk_rename_window_secs.clamp(1, 120);
    cfg.exclusions.retain(|e| !e.trim().is_empty());
    cfg.exclusions.dedup();
    cfg
}

fn persist(path: &Path, cfg: &EngineConfig) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = toml::to_string_pretty(cfg).context("serialize config")?;
    let tmp = path.with_extension("toml.tmp");
    fs::write(&tmp, text).with_context(|| format!("write {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared_ipc::{AppRule, AppTarget};

    #[test]
    fn round_trips_through_toml() {
        let mut cfg = EngineConfig::default();
        cfg.firewall_rules.push(AppRule { id: "a".into(), target: AppTarget::Uid(1001), label: "x".into() });
        let text = toml::to_string_pretty(&cfg).unwrap();
        let back: EngineConfig = toml::from_str(&text).unwrap();
        assert_eq!(back, cfg);
        let partial: EngineConfig = toml::from_str("shadow_mode = true\n").unwrap();
        assert!(partial.shadow_mode);
        assert_eq!(partial.entropy_threshold, 7.2);
    }
}
