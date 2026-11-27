//! One-click Cloudflare WARP registration (the same device-registration flow `wgcf` uses).
//! This is the only feature that contacts the network, and only when the user asks for it.

use std::time::Duration;

use anyhow::{anyhow, Context};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::Deserialize;
use serde_json::json;

use super::wgconf::{Peer, Profile};

const API: &str = "https://api.cloudflareclient.com/v0a1922";
const USER_AGENT: &str = "okhttp/3.12.1";
const CLIENT_VERSION: &str = "a-6.3-1922";
const FALLBACK_ENDPOINT: &str = "162.159.192.1:2408";

#[derive(Deserialize)]
struct RegResponse {
    id: String,
    token: String,
    config: RegConfig,
}

#[derive(Deserialize)]
struct RegConfig {
    peers: Vec<RegPeer>,
    interface: RegInterface,
}

#[derive(Deserialize)]
struct RegPeer {
    public_key: String,
    endpoint: RegEndpoint,
}

#[derive(Deserialize)]
struct RegEndpoint {
    host: Option<String>,
}

#[derive(Deserialize)]
struct RegInterface {
    addresses: RegAddresses,
}

#[derive(Deserialize)]
struct RegAddresses {
    v4: Option<String>,
    v6: Option<String>,
}

pub fn register(name: &str) -> anyhow::Result<Profile> {
    let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let public = PublicKey::from(&secret);

    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(20))).build().into();
    let tos = time_rfc3339();
    let body = json!({
        "key": B64.encode(public.as_bytes()),
        "install_id": "",
        "fcm_token": "",
        "tos": tos,
        "model": "PC",
        "type": "Android",
        "locale": "en_US",
    });
    let mut resp = agent
        .post(format!("{API}/reg"))
        .header("User-Agent", USER_AGENT)
        .header("CF-Client-Version", CLIENT_VERSION)
        .send_json(&body)
        .context("WARP registration request failed")?;
    let reg: RegResponse = resp.body_mut().read_json().context("unexpected WARP registration response")?;

    // Enabling WARP on the new device is best-effort; the tunnel works for fresh accounts either way.
    if let Err(e) = agent
        .patch(format!("{API}/reg/{}", reg.id))
        .header("User-Agent", USER_AGENT)
        .header("CF-Client-Version", CLIENT_VERSION)
        .header("Authorization", &format!("Bearer {}", reg.token))
        .send_json(json!({ "warp_enabled": true }))
    {
        tracing::debug!("WARP enable request failed: {e}");
    }

    let peer = reg.config.peers.into_iter().next().ok_or_else(|| anyhow!("WARP returned no peers"))?;
    let endpoint = peer.endpoint.host.filter(|h| !h.is_empty()).unwrap_or_else(|| FALLBACK_ENDPOINT.to_string());
    let mut addresses = Vec::new();
    if let Some(v4) = reg.config.interface.addresses.v4 {
        addresses.push(format!("{v4}/32"));
    }
    if let Some(v6) = reg.config.interface.addresses.v6 {
        addresses.push(format!("{v6}/128"));
    }
    if addresses.is_empty() {
        return Err(anyhow!("WARP returned no interface addresses"));
    }

    Ok(Profile {
        name: super::wgconf::sanitize_name(name)?,
        private_key: B64.encode(secret.to_bytes()),
        addresses,
        dns: vec!["1.1.1.1".into(), "1.0.0.1".into()],
        mtu: Some(1280),
        peer: Peer {
            public_key: peer.public_key,
            preshared_key: None,
            endpoint,
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            keepalive: Some(25),
        },
        source: "cloudflare-warp".into(),
    })
}

fn time_rfc3339() -> String {
    let secs = crate::now_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z", rem / 3600, (rem % 3600) / 60, rem % 60)
}

/// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_419), (2025, 11, 27));
    }
}
