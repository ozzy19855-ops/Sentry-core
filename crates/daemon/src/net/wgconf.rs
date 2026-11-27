//! WireGuard profile model and `.conf` parser.

use std::net::IpAddr;

use anyhow::{anyhow, bail, Context};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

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
}

impl Profile {
    pub fn parsed_addresses(&self) -> anyhow::Result<Vec<(IpAddr, u8)>> {
        self.addresses.iter().map(|a| parse_cidr(a)).collect()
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

pub fn parse_conf(name: &str, text: &str) -> anyhow::Result<Profile> {
    let mut section = "";
    let mut private_key = None;
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let mut mtu = None;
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
            ("peer", k) => {
                let Some(peer) = peers.last_mut() else { continue };
                match k {
                    "publickey" => peer.public_key = value.to_string(),
                    "presharedkey" => peer.preshared_key = Some(value.to_string()),
                    "endpoint" => peer.endpoint = value.to_string(),
                    "allowedips" => peer.allowed_ips.extend(split_list(value)),
                    "persistentkeepalive" => peer.keepalive = value.parse().ok(),
                    _ => {}
                }
            }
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
    let name = sanitize_name(name)?;
    Ok(Profile { name, private_key, addresses, dns, mtu, peer, source: "imported".into() })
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

    #[test]
    fn parses_standard_conf() {
        let p = parse_conf("warp.conf", SAMPLE).unwrap();
        assert_eq!(p.name, "warp");
        assert_eq!(p.addresses.len(), 2);
        assert_eq!(p.mtu, Some(1280));
        assert_eq!(p.peer.endpoint, "engage.cloudflareclient.com:2408");
        assert_eq!(p.parsed_addresses().unwrap()[1].1, 128);
    }

    #[test]
    fn rejects_bad_keys() {
        let bad = SAMPLE.replace("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "short");
        assert!(parse_conf("x", &bad).is_err());
    }
}
