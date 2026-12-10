use std::net::IpAddr;

use anyhow::{anyhow, bail, Context};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::wgconf::sanitize_name;
use super::{FWMARK, INTERFACE};

pub const TUN_ADDRESS_V4: &str = "198.18.64.1";
const TUN_CIDRS: [&str; 2] = ["198.18.64.1/30", "fdfe:dcba:9876::1/126"];
const TUN_MTU: u16 = 1500;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RealityProfile {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub uuid: String,
    pub encryption: String,
    pub flow: String,
    pub server_name: String,
    pub public_key: String,
    pub short_id: String,
    pub fingerprint: String,
    pub spider_x: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_verify: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    pub source: String,
}

impl RealityProfile {
    pub fn endpoint(&self) -> String {
        if self.address.contains(':') {
            format!("[{}]:{}", self.address, self.port)
        } else {
            format!("{}:{}", self.address, self.port)
        }
    }
}

fn percent_decode(text: &str) -> anyhow::Result<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let byte = bytes
                .get(i + 1..i + 3)
                .filter(|pair| pair.iter().all(u8::is_ascii_hexdigit))
                .and_then(|pair| std::str::from_utf8(pair).ok())
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| anyhow!("invalid percent-encoding in link"))?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).context("link is not valid UTF-8")
}

fn split_authority(authority: &str) -> anyhow::Result<(String, u16)> {
    let (host, port) = authority.rsplit_once(':').ok_or_else(|| anyhow!("link has no server port"))?;
    let host = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => v6.to_string(),
        None if host.contains(':') => bail!("IPv6 server addresses must be written in brackets"),
        None => host.to_string(),
    };
    if host.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':')) {
        bail!("invalid server address");
    }
    let port: u16 = port.parse().ok().filter(|&p| p != 0).ok_or_else(|| anyhow!("invalid server port"))?;
    Ok((host, port))
}

pub fn parse_link(name: &str, link: &str) -> anyhow::Result<RealityProfile> {
    let rest = link.trim().strip_prefix("vless://").ok_or_else(|| anyhow!("not a vless:// link"))?;
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (id, authority) = rest.rsplit_once('@').ok_or_else(|| anyhow!("link has no user id"))?;
    let uuid = percent_decode(id)?;
    uuid::Uuid::parse_str(&uuid).context("the VLESS user id must be a UUID")?;
    let (address, port) = split_authority(authority.trim_end_matches('/'))?;

    let mut encryption = "none".to_string();
    let mut flow = String::new();
    let mut security = String::new();
    let mut transport = "tcp".to_string();
    let mut server_name = String::new();
    let mut public_key = String::new();
    let mut short_id = String::new();
    let mut fingerprint = "chrome".to_string();
    let mut spider_x = "/".to_string();
    let mut mldsa65_verify = None;
    let mut timezone = None;

    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = percent_decode(value)?;
        if value.is_empty() {
            continue;
        }
        match key {
            "encryption" => encryption = value,
            "flow" => flow = value,
            "security" => security = value,
            "type" => transport = value,
            "sni" => server_name = value,
            "pbk" => public_key = value,
            "sid" => short_id = value,
            "fp" => fingerprint = value,
            "spx" => spider_x = value,
            "pqv" => mldsa65_verify = Some(value),
            "tz" => timezone = Some(value),
            _ => {}
        }
    }

    if security != "reality" {
        bail!("only security=reality links are supported");
    }
    if !matches!(transport.as_str(), "tcp" | "raw") {
        bail!("only the tcp (raw) transport is supported");
    }
    if !matches!(flow.as_str(), "xtls-rprx-vision" | "xtls-rprx-vision-udp443") {
        bail!("flow=xtls-rprx-vision is required");
    }
    if server_name.is_empty() {
        bail!("the link has no server name (sni)");
    }
    let key = B64URL.decode(public_key.trim_end_matches('=')).context("public key (pbk) is not valid base64url")?;
    if key.len() != 32 {
        bail!("public key (pbk) must be 32 bytes");
    }
    if short_id.len() > 16 || !short_id.len().is_multiple_of(2) || !short_id.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("short id (sid) must be up to 16 hex digits");
    }
    if let Some(zone) = &timezone {
        if !platform_os::is_iana_zone_name(zone) {
            bail!("tz must be an IANA name such as Europe/Berlin");
        }
    }

    let name = if name.trim().is_empty() {
        percent_decode(fragment)
            .ok()
            .and_then(|f| sanitize_name(&f).ok())
            .map_or_else(|| sanitize_name(&address), Ok)?
    } else {
        sanitize_name(name)?
    };
    Ok(RealityProfile {
        name,
        address,
        port,
        uuid,
        encryption,
        flow,
        server_name,
        public_key,
        short_id,
        fingerprint,
        spider_x,
        mldsa65_verify,
        timezone,
        source: "imported".into(),
    })
}

fn outbound(profile: &RealityProfile, server: IpAddr) -> Value {
    let mut reality = json!({
        "serverName": profile.server_name,
        "fingerprint": profile.fingerprint,
        "password": profile.public_key,
        "shortId": profile.short_id,
        "spiderX": profile.spider_x,
    });
    if let Some(verify) = &profile.mldsa65_verify {
        reality["mldsa65Verify"] = json!(verify);
    }
    let mut stream = json!({ "network": "tcp", "security": "reality", "realitySettings": reality });
    if cfg!(target_os = "linux") {
        stream["sockopt"] = json!({ "mark": FWMARK });
    }
    json!({
        "tag": "proxy",
        "protocol": "vless",
        "settings": {
            "address": server.to_string(),
            "port": profile.port,
            "id": profile.uuid,
            "encryption": profile.encryption,
            "flow": profile.flow,
        },
        "streamSettings": stream,
    })
}

pub fn probe_config(profile: &RealityProfile, server: IpAddr) -> Value {
    json!({ "log": { "loglevel": "warning" }, "outbounds": [outbound(profile, server)] })
}

pub fn tunnel_config(profile: &RealityProfile, server: IpAddr) -> Value {
    let mut config = probe_config(profile, server);
    config["inbounds"] = json!([{
        "tag": "tun",
        "protocol": "tun",
        "settings": { "name": INTERFACE, "desc": "SentryCore", "mtu": TUN_MTU, "gateway": TUN_CIDRS },
    }]);
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.org:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=firefox&pbk=Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw&sid=6ba85179e30d4fc2&spx=%2Fprobe&type=tcp&tz=Europe%2FAmsterdam#Amsterdam%20%F0%9F%87%B3";

    #[test]
    fn parses_a_reality_share_link() {
        let p = parse_link("", LINK).unwrap();
        assert_eq!(p.name, "Amsterdam");
        assert_eq!((p.address.as_str(), p.port), ("vpn.example.org", 443));
        assert_eq!(p.flow, "xtls-rprx-vision");
        assert_eq!(p.server_name, "www.microsoft.com");
        assert_eq!(p.fingerprint, "firefox");
        assert_eq!(p.spider_x, "/probe");
        assert_eq!(p.timezone.as_deref(), Some("Europe/Amsterdam"));
        assert_eq!(parse_link("Home", LINK).unwrap().name, "Home");
    }

    #[test]
    fn parses_ipv6_servers() {
        let link = LINK.replace("vpn.example.org:443", "[2001:db8::10]:8443");
        let p = parse_link("v6", &link).unwrap();
        assert_eq!((p.address.as_str(), p.port), ("2001:db8::10", 8443));
        assert_eq!(p.endpoint(), "[2001:db8::10]:8443");
    }

    #[test]
    fn rejects_unsupported_or_malformed_links() {
        for (from, to) in [
            ("security=reality", "security=tls"),
            ("type=tcp", "type=ws"),
            ("flow=xtls-rprx-vision", "flow="),
            ("sni=www.microsoft.com", "sni="),
            ("pbk=Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw", "pbk=short"),
            ("sid=6ba85179e30d4fc2", "sid=xyz"),
            ("b831381d-6324-4d53-ad4f-8cda48b30811", "not-a-uuid"),
            (":443", ""),
            ("spx=%2Fprobe", "spx=%+1"),
        ] {
            let link = LINK.replace(from, to);
            assert!(parse_link("x", &link).is_err(), "{to}");
        }
    }

    #[test]
    fn builds_the_sidecar_configuration() {
        let p = parse_link("x", LINK).unwrap();
        let config = tunnel_config(&p, "203.0.113.7".parse().unwrap());
        assert_eq!(config["inbounds"][0]["settings"]["name"], "sentry0");
        assert_eq!(config["outbounds"][0]["settings"]["address"], "203.0.113.7");
        assert_eq!(config["outbounds"][0]["settings"]["flow"], "xtls-rprx-vision");
        assert_eq!(config["outbounds"][0]["streamSettings"]["security"], "reality");
        assert_eq!(config["outbounds"][0]["streamSettings"]["realitySettings"]["password"], p.public_key);
        assert!(probe_config(&p, "203.0.113.7".parse().unwrap()).get("inbounds").is_none());
    }
}
