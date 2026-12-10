use windows::Win32::Globalization::{ucal_getWindowsTimeZoneID, U_ZERO_ERROR};

use crate::{is_iana_zone_name, run_command, PlatformError, Result, TimeZoneControl};

pub struct TimeZone;

impl TimeZoneControl for TimeZone {
    fn current(&self) -> Result<String> {
        let zone = run_command("tzutil", &["/g"])?.trim().to_string();
        if zone.is_empty() {
            return Err(PlatformError::Os("tzutil reported no time zone".into()));
        }
        Ok(zone)
    }

    fn set(&self, zone: &str) -> Result<()> {
        run_command("tzutil", &["/s", zone]).map(|_| ())
    }

    fn native_name(&self, iana: &str) -> Option<String> {
        if !is_iana_zone_name(iana) {
            return None;
        }
        let id: Vec<u16> = iana.encode_utf16().collect();
        let mut out = [0u16; 128];
        let mut status = U_ZERO_ERROR;
        let len = unsafe {
            ucal_getWindowsTimeZoneID(id.as_ptr(), id.len() as i32, out.as_mut_ptr(), out.len() as i32, &mut status)
        };
        let len = usize::try_from(len).ok().filter(|&n| n > 0 && n <= out.len())?;
        (status.0 <= 0).then(|| String::from_utf16_lossy(&out[..len]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_iana_names_to_windows_ids() {
        assert_eq!(TimeZone.native_name("Europe/Berlin").as_deref(), Some("W. Europe Standard Time"));
        assert_eq!(TimeZone.native_name("America/Los_Angeles").as_deref(), Some("Pacific Standard Time"));
        assert_eq!(TimeZone.native_name("Nowhere/Invalid"), None);
        assert_eq!(TimeZone.native_name("../evil"), None);
    }
}
