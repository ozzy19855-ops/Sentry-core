use std::path::Path;

use crate::{is_iana_zone_name, run_command, PlatformError, Result, TimeZoneControl};

pub struct TimeZone;

impl TimeZoneControl for TimeZone {
    fn current(&self) -> Result<String> {
        let zone = run_command("timedatectl", &["show", "--property=Timezone", "--value"])?.trim().to_string();
        if zone.is_empty() {
            return Err(PlatformError::Os("timedatectl reported no time zone".into()));
        }
        Ok(zone)
    }

    fn set(&self, zone: &str) -> Result<()> {
        run_command("timedatectl", &["set-timezone", zone]).map(|_| ())
    }

    fn native_name(&self, iana: &str) -> Option<String> {
        (is_iana_zone_name(iana) && Path::new("/usr/share/zoneinfo").join(iana).is_file()).then(|| iana.to_string())
    }
}
