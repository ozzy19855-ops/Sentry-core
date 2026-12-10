use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context};
use platform_os::{is_iana_zone_name, TimeZoneControl};
use serde::{Deserialize, Serialize};

const PROVIDERS: [(&str, &str); 2] = [("https://ipwho.is/", "/timezone/id"), ("https://ipapi.co/json/", "/timezone")];

#[derive(Serialize, Deserialize)]
struct Saved {
    original: String,
    applied: String,
}

pub struct TimeZoneSync {
    control: Arc<dyn TimeZoneControl>,
    state_path: PathBuf,
    lock: Mutex<()>,
}

impl TimeZoneSync {
    pub fn new(control: Arc<dyn TimeZoneControl>, state_path: PathBuf) -> Self {
        Self { control, state_path, lock: Mutex::new(()) }
    }

    fn load(&self) -> Option<Saved> {
        std::fs::read(&self.state_path).ok().and_then(|b| serde_json::from_slice(&b).ok())
    }

    fn save(&self, saved: &Saved) -> anyhow::Result<()> {
        if let Some(dir) = self.state_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&self.state_path, serde_json::to_vec(saved)?).context("save the current time zone")
    }

    pub fn applied(&self) -> Option<String> {
        self.load().map(|s| s.applied)
    }

    pub fn apply(&self, iana: &str) -> anyhow::Result<String> {
        let _guard = self.lock.lock().map_err(|_| anyhow!("time zone lock poisoned"))?;
        let target = self.control.native_name(iana).ok_or_else(|| anyhow!("unknown time zone {iana}"))?;
        let current = self.control.current()?;
        let previous = self.load();
        if previous.is_none() && current == target {
            return Ok(target);
        }
        let original = previous.as_ref().map_or(current, |s| s.original.clone());
        self.save(&Saved { original, applied: target.clone() })?;
        if let Err(e) = self.control.set(&target) {
            match previous {
                Some(previous) => self.save(&previous)?,
                None => std::fs::remove_file(&self.state_path)?,
            }
            return Err(e.into());
        }
        Ok(target)
    }

    pub fn restore(&self) -> anyhow::Result<()> {
        let _guard = self.lock.lock().map_err(|_| anyhow!("time zone lock poisoned"))?;
        let Some(saved) = self.load() else { return Ok(()) };
        self.control.set(&saved.original)?;
        std::fs::remove_file(&self.state_path).context("clear the saved time zone")
    }
}

pub fn lookup() -> anyhow::Result<String> {
    let agent: ureq::Agent =
        ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(8))).proxy(None).build().into();
    let mut failure = anyhow!("no time zone provider configured");
    for (url, pointer) in PROVIDERS {
        let answer = agent
            .get(url)
            .call()
            .and_then(|mut response| response.body_mut().read_json::<serde_json::Value>())
            .with_context(|| format!("query {url}"));
        match answer {
            Ok(body) => match body.pointer(pointer).and_then(|v| v.as_str()).filter(|z| is_iana_zone_name(z)) {
                Some(zone) => return Ok(zone.to_string()),
                None => failure = anyhow!("{url} returned no time zone"),
            },
            Err(e) => failure = e,
        }
    }
    Err(failure)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Clock {
        zone: Mutex<String>,
        changes: Mutex<Vec<String>>,
    }

    impl TimeZoneControl for Clock {
        fn current(&self) -> platform_os::Result<String> {
            Ok(self.zone.lock().unwrap().clone())
        }

        fn set(&self, zone: &str) -> platform_os::Result<()> {
            *self.zone.lock().unwrap() = zone.to_string();
            self.changes.lock().unwrap().push(zone.to_string());
            Ok(())
        }

        fn native_name(&self, iana: &str) -> Option<String> {
            iana.contains('/').then(|| format!("native {iana}"))
        }
    }

    fn fixture(name: &str) -> (Arc<Clock>, TimeZoneSync, PathBuf) {
        let path = std::env::temp_dir().join(format!("sentry-tz-{name}-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let clock = Arc::new(Clock { zone: Mutex::new("home".into()), changes: Mutex::default() });
        let sync = TimeZoneSync::new(clock.clone(), path.clone());
        (clock, sync, path)
    }

    #[test]
    fn restores_the_first_zone_after_several_changes() {
        let (clock, sync, path) = fixture("restore");
        sync.apply("Europe/Berlin").unwrap();
        sync.apply("Asia/Tokyo").unwrap();
        assert_eq!(sync.applied().as_deref(), Some("native Asia/Tokyo"));
        let after_restart = TimeZoneSync::new(clock.clone(), path.clone());
        after_restart.restore().unwrap();
        assert_eq!(*clock.zone.lock().unwrap(), "home");
        assert_eq!(after_restart.applied(), None);
        after_restart.restore().unwrap();
        assert_eq!(clock.changes.lock().unwrap().len(), 3);
        assert!(!path.exists());
    }

    #[test]
    fn leaves_a_matching_or_unknown_zone_alone() {
        let (clock, sync, _) = fixture("noop");
        *clock.zone.lock().unwrap() = "native Europe/Berlin".into();
        sync.apply("Europe/Berlin").unwrap();
        assert!(sync.apply("bogus").is_err());
        sync.restore().unwrap();
        assert!(clock.changes.lock().unwrap().is_empty());
    }
}
