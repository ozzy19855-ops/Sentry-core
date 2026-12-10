use std::net::IpAddr;

use anyhow::{anyhow, bail, Context};
use awgtun::amnezia::Amnezia3Config;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

const OBFUSCATION_KEYS: [(&str, &str); 29] = [
    ("jc", "jc"),
    ("jmin", "jmin"),
    ("jmax", "jmax"),
    ("s1", "s1"),
    ("s2", "s2"),
    ("s3", "s3"),
    ("s4", "s4"),
    ("h1", "h1"),
    ("h2", "h2"),
    ("h3", "h3"),
    ("h4", "h4"),
    ("i1", "i1"),
    ("i2", "i2"),
    ("i3", "i3"),
    ("i4", "i4"),
    ("i5", "i5"),
    ("j1", "j1"),
    ("j2", "j2"),
    ("j3", "j3"),
    ("itime", "itime"),
    ("headerprotectionkey", "header_protection_key"),
    ("contentpaddingaddition", "content_padding_addition"),
    ("rekeyaftertime", "rekey_after_time"),
    ("rekeytimeout", "rekey_timeout"),
    ("rejectaftertime", "reject_after_time"),
    ("keepalivetimeout", "keepalive_timeout"),
    ("maxhandshakeattempts", "max_handshake_attempts"),
    ("randomtrailers", "random_trailers"),
    ("disablecookies", "disable_cookies"),
];

const VERSION_31_KEYS: [&str; 2] = ["random_trailers", "disable_cookies"];

const VERSION_30_KEYS: [&str; 8] = [
    "header_protection_key",
    "content_padding_addition",
    "rekey_after_time",
    "rekey_timeout",
    "reject_after_time",
    "keepalive_timeout",
    "max_handshake_attempts",
    "persistent_keepalive_interval",
];

const MAX_PADDING: u16 = 1500;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Peer {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
    pub keepalive: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Profile {
    pub name: String,
    pub private_key: String,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub peer: Peer,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
}

impl Profile {
    pub fn parsed_addresses(&self) -> anyhow::Result<Vec<(IpAddr, u8)>> {
        self.addresses.iter().map(|a| parse_cidr(a)).collect()
    }

    pub fn tunnel_mtu(&self) -> u16 {
        self.mtu.unwrap_or(1280).clamp(576, 9000)
    }

    pub fn obfuscation(&self) -> anyhow::Result<Amnezia3Config> {
        let mut config = Amnezia3Config::parse(self.awg.as_deref().unwrap_or_default())
            .map_err(|e| anyhow!("obfuscation parameters: {e}"))?;
        let paddings = &config.paddings;
        if [paddings.s1, paddings.s2, paddings.s3, paddings.s4].iter().any(|&s| s > MAX_PADDING) {
            bail!("S1-S4 padding must not exceed {MAX_PADDING} bytes");
        }
        config.mtu = u32::from(self.tunnel_mtu());
        Ok(config)
    }

    pub fn protocol(&self) -> &'static str {
        let Some(block) = &self.awg else { return "WireGuard" };
        let uses =
            |keys: &[&str]| block.lines().filter_map(|line| line.split_once('=')).any(|(key, _)| keys.contains(&key));
        if uses(&VERSION_31_KEYS) {
            "AmneziaWG 3.1"
        } else if uses(&VERSION_30_KEYS) {
            "AmneziaWG 3.0"
        } else {
            "AmneziaWG 2.0"
        }
    }
}

pub fn decode_key(b64: &str) -> anyhow::Result<[u8; 32]> {
    let raw = B64.decode(b64.trim()).context("key is not valid base64")?;
    raw.try_into().map_err(|_| anyhow!("key must decode to 32 bytes"))
}

pub fn parse_cidr(s: &str) -> anyhow::Result<(IpAddr, u8)> {
    let s = s.trim();
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let ip: IpAddr = addr.parse().with_context(|| format!("invalid address {addr}"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) => p.parse::<u8>().with_context(|| format!("invalid prefix in {s}"))?,
        None => max,
    };
    if prefix > max {
        bail!("prefix /{prefix} too long for {ip}");
    }
    Ok((ip, prefix))
}

fn split_list(v: &str) -> Vec<String> {
    v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

fn obfuscation_line(key: &str, value: &str) -> anyhow::Result<Option<String>> {
    let Some(&(_, uapi)) = OBFUSCATION_KEYS.iter().find(|(conf, _)| *conf == key) else { return Ok(None) };
    if value.is_empty() {
        return Ok(None);
    }
    let value = if uapi == "header_protection_key" {
        hex::encode(decode_key(value).context("HeaderProtectionKey")?)
    } else {
        value.to_string()
    };
    Ok(Some(format!("{uapi}={value}")))
}

pub fn parse_conf(name: &str, text: &str) -> anyhow::Result<Profile> {
    let mut section = "";
    let mut private_key = None;
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let mut mtu = None;
    let mut timezone = None;
    let mut obfuscation = Vec::new();
    let mut peers: Vec<Peer> = Vec::new();

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = if line.eq_ignore_ascii_case("[interface]") {
                "interface"
            } else if line.eq_ignore_ascii_case("[peer]") {
                peers.push(Peer {
                    public_key: String::new(),
                    preshared_key: None,
                    endpoint: String::new(),
                    allowed_ips: Vec::new(),
                    keepalive: None,
                });
                "peer"
            } else {
                "other"
            };
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        match (section, key.as_str()) {
            ("interface", "privatekey") => private_key = Some(value.to_string()),
            ("interface", "address") => addresses.extend(split_list(value)),
            ("interface", "dns") => dns.extend(split_list(value)),
            ("interface", "mtu") => mtu = value.parse().ok(),
            ("interface", "timezone") => timezone = Some(value.to_string()).filter(|v| !v.is_empty()),
            ("peer", "publickey" | "presharedkey" | "endpoint" | "allowedips" | "persistentkeepalive") => {
                let Some(peer) = peers.last_mut() else { continue };
                match key.as_str() {
                    "publickey" => peer.public_key = value.to_string(),
                    "presharedkey" => peer.preshared_key = Some(value.to_string()),
                    "endpoint" => peer.endpoint = value.to_string(),
                    "allowedips" => peer.allowed_ips.extend(split_list(value)),
                    _ => match value.split_once('-') {
                        Some((low, _)) => {
                            peer.keepalive = low.trim().parse().ok();
                            obfuscation.push(format!("persistent_keepalive_interval={value}"));
                        }
                        None => peer.keepalive = value.parse().ok(),
                    },
                }
            }
            ("interface" | "peer", other) => obfuscation.extend(obfuscation_line(other, value)?),
            _ => {}
        }
    }

    let private_key = private_key.ok_or_else(|| anyhow!("[Interface] PrivateKey is missing"))?;
    decode_key(&private_key).context("PrivateKey")?;
    if addresses.is_empty() {
        bail!("[Interface] Address is missing");
    }
    for a in &addresses {
        parse_cidr(a)?;
    }
    if peers.len() != 1 {
        bail!("exactly one [Peer] section is supported (found {})", peers.len());
    }
    let peer = peers.remove(0);
    decode_key(&peer.public_key).context("PublicKey")?;
    if let Some(psk) = &peer.preshared_key {
        decode_key(psk).context("PresharedKey")?;
    }
    if peer.endpoint.is_empty() {
        bail!("[Peer] Endpoint is missing");
    }
    if let Some(zone) = &timezone {
        if !platform_os::is_iana_zone_name(zone) {
            bail!("Timezone must be an IANA name such as Europe/Berlin");
        }
    }
    let name = sanitize_name(name)?;
    let awg = (!obfuscation.is_empty()).then(|| obfuscation.join("\n"));
    let profile = Profile { name, private_key, addresses, dns, mtu, peer, source: "imported".into(), awg, timezone };
    profile.obfuscation()?;
    Ok(profile)
}

pub fn sanitize_name(name: &str) -> anyhow::Result<String> {
    let clean: String = name
        .trim()
        .trim_end_matches(".conf")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ' | '.'))
        .take(48)
        .collect();
    if clean.trim().is_empty() {
        bail!("profile name is empty");
    }
    Ok(clean.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 172.16.0.2/32, 2606:4700:110:8a36::2/128\nDNS = 1.1.1.1\nMTU = 1280\n\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = engage.cloudflareclient.com:2408 # warp\n";

    fn with_interface_lines(lines: &str) -> String {
        SAMPLE.replace("MTU = 1280\n", &format!("MTU = 1280\n{lines}\n"))
    }

    #[test]
    fn parses_standard_conf() {
        let p = parse_conf("warp.conf", SAMPLE).unwrap();
        assert_eq!(p.name, "warp");
        assert_eq!(p.addresses.len(), 2);
        assert_eq!(p.mtu, Some(1280));
        assert_eq!(p.peer.endpoint, "engage.cloudflareclient.com:2408");
        assert_eq!(p.parsed_addresses().unwrap()[1].1, 128);
        assert_eq!(p.awg, None);
        assert_eq!(p.protocol(), "WireGuard");
        assert_eq!(p.obfuscation().unwrap().junk.count, 0);
    }

    #[test]
    fn parses_amneziawg_2() {
        let conf = with_interface_lines(
            "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 20\nS2 = 30\nS3 = 15\nS4 = 12\nH1 = 1234567-1234999\nH2 = 2234567\nH3 = 3234567\nH4 = 4234567\nI1 = <b 0xc0ffee><r 16><t>\nTimezone = Europe/Berlin",
        );
        let p = parse_conf("awg", &conf).unwrap();
        assert_eq!(p.protocol(), "AmneziaWG 2.0");
        assert_eq!(p.timezone.as_deref(), Some("Europe/Berlin"));
        let config = p.obfuscation().unwrap();
        assert_eq!((config.junk.count, config.junk.min_size, config.junk.max_size), (4, 40, 70));
        assert_eq!((config.paddings.s1, config.paddings.s4), (20, 12));
        assert!(config.init_packets.i1.is_some());
        assert_eq!(config.mtu, 1280);
    }

    #[test]
    fn parses_amneziawg_3_and_31() {
        let key = B64.encode([7u8; 32]);
        let base = format!(
            "S1 = 16\nS2 = 16\nS3 = 16\nS4 = 16\nHeaderProtectionKey = {key}\nContentPaddingAddition = 0-32\nRekeyAfterTime = 100-140"
        );
        let p = parse_conf("v3", &with_interface_lines(&base)).unwrap();
        assert_eq!(p.protocol(), "AmneziaWG 3.0");
        assert_eq!(p.obfuscation().unwrap().header_protection_key, Some([7u8; 32]));

        let p = parse_conf("v31", &with_interface_lines(&format!("{base}\nRandomTrailers = on\nDisableCookies = on")))
            .unwrap();
        assert_eq!(p.protocol(), "AmneziaWG 3.1");
        let config = p.obfuscation().unwrap();
        assert!(config.random_trailers && config.disable_cookies);
    }

    #[test]
    fn accepts_a_keepalive_range() {
        let conf = format!("{SAMPLE}PersistentKeepalive = 20-30\n");
        let p = parse_conf("range", &conf).unwrap();
        assert_eq!(p.peer.keepalive, Some(20));
        assert_eq!(p.protocol(), "AmneziaWG 3.0");
    }

    #[test]
    fn rejects_bad_obfuscation() {
        for lines in [
            "Jc = 4\nJmin = 80\nJmax = 40",
            "H1 = 100\nH2 = 100\nH3 = 101\nH4 = 102",
            "J1 = <b 0x00>",
            "S1 = 4000",
            "Timezone = ../../etc",
        ] {
            assert!(parse_conf("x", &with_interface_lines(lines)).is_err(), "{lines}");
        }
    }

    #[test]
    fn loads_profiles_saved_before_obfuscation_support() {
        let stored = r#"{"name":"old","private_key":"k","addresses":[],"dns":[],"mtu":null,"peer":{"public_key":"p","preshared_key":null,"endpoint":"e:1","allowed_ips":[],"keepalive":null},"source":"imported"}"#;
        let p: Profile = serde_json::from_str(stored).unwrap();
        assert_eq!(p.awg, None);
    }

    #[test]
    fn rejects_bad_keys() {
        let bad = SAMPLE.replace("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "short");
        assert!(parse_conf("x", &bad).is_err());
    }
}
