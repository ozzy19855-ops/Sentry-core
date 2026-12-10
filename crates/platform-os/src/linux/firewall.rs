//! nftables backend. Every rule lives in a dedicated `inet sentry_core` table that is
//! replaced atomically with a single `nft -f -` transaction, so the suite never touches
//! ufw / firewalld state and behaves identically on every distribution.

use std::fmt::Write as _;
use std::io::Write as _;
use std::process::{Command, Stdio};

use crate::{AppTarget, FirewallState, NetworkFirewall, PlatformError, Result, Transport, TunnelGuard, STUN_PORTS};

const TABLE: &str = "sentry_core";

pub struct Firewall {
    nft: String,
}

impl Firewall {
    pub fn new() -> Result<Self> {
        let nft = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
            .unwrap_or("nft")
            .to_string();
        Ok(Self { nft })
    }

    fn submit(&self, script: &str) -> Result<()> {
        let mut child = Command::new(&self.nft)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| PlatformError::io("spawn nft (is nftables installed?)", e))?;
        if let Some(stdin) = child.stdin.as_mut() {
            stdin.write_all(script.as_bytes()).map_err(|e| PlatformError::io("write nft script", e))?;
        }
        let out = child.wait_with_output().map_err(|e| PlatformError::io("wait nft", e))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(PlatformError::Os(format!("nft rejected ruleset: {}", String::from_utf8_lossy(&out.stderr).trim())))
        }
    }
}

impl NetworkFirewall for Firewall {
    fn apply(&mut self, state: &FirewallState) -> Result<()> {
        if state.guard.is_none() && state.app_rules.is_empty() {
            return self.clear();
        }
        self.submit(&render(state, cgroup_exists)?)
    }

    fn clear(&mut self) -> Result<()> {
        self.submit(&format!("table inet {TABLE}\ndelete table inet {TABLE}\n"))
    }

    fn supports(&self, target: &AppTarget) -> bool {
        matches!(target, AppTarget::Uid(_) | AppTarget::Cgroup(_))
    }
}

/// nft resolves cgroupv2 paths when the ruleset is loaded, so a scope that does not exist
/// yet (application not running) would make the whole transaction fail.
fn cgroup_exists(path: &str) -> bool {
    std::path::Path::new("/sys/fs/cgroup").join(path.trim_matches('/')).is_dir()
}

pub(crate) fn render(state: &FirewallState, cgroup_present: impl Fn(&str) -> bool) -> Result<String> {
    let mut s = String::new();
    // Declaring then deleting the table makes the replacement idempotent and atomic.
    let _ = writeln!(s, "table inet {TABLE}\ndelete table inet {TABLE}");
    let _ = writeln!(s, "table inet {TABLE} {{");
    let _ = writeln!(s, "  chain output {{\n    type filter hook output priority 0; policy accept;");

    for rule in &state.app_rules {
        match &rule.target {
            AppTarget::Uid(uid) => {
                let _ = writeln!(s, "    meta skuid {uid} counter reject comment \"{}\"", sanitize_comment(&rule.id));
            }
            AppTarget::Cgroup(path) => {
                let path = match validate_cgroup(path) {
                    Err(e) if state.guard.is_some() => {
                        tracing::warn!("rule {} skipped: {e}", rule.id);
                        continue;
                    }
                    outcome => outcome?,
                };
                if !cgroup_present(path) {
                    tracing::info!("cgroup {path} not present yet; rule {} deferred", rule.id);
                    continue;
                }
                let level = path.split('/').filter(|c| !c.is_empty()).count();
                let _ = writeln!(
                    s,
                    "    socket cgroupv2 level {level} \"{path}\" counter reject comment \"{}\"",
                    sanitize_comment(&rule.id)
                );
            }
            AppTarget::Executable(_) => {}
        }
    }

    if let Some(guard) = &state.guard {
        render_guard(&mut s, guard)?;
    }
    let _ = writeln!(s, "  }}\n}}");
    Ok(s)
}

fn render_guard(s: &mut String, guard: &TunnelGuard) -> Result<()> {
    let _ = writeln!(s, "    oifname \"lo\" accept");
    if let Some(interface) = &guard.tunnel_interface {
        let _ = writeln!(s, "    oifname \"{}\" accept", validate_iface(interface)?);
    }
    for endpoint in &guard.endpoints {
        let family = if endpoint.address.is_ipv4() { "ip" } else { "ip6" };
        let protocol = match endpoint.transport {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
        };
        let _ = writeln!(
            s,
            "    {family} daddr {} {protocol} dport {} accept",
            endpoint.address.ip(),
            endpoint.address.port()
        );
    }
    if guard.block_stun {
        let [first, second] = STUN_PORTS;
        let _ = writeln!(s, "    udp dport {{ {first}, {second} }} counter reject comment \"webrtc-shield\"");
    }
    if guard.block_dns_leaks {
        let _ = writeln!(s, "    meta l4proto {{ tcp, udp }} th dport 53 counter reject comment \"dns-leak-shield\"");
    }
    if !guard.kill_switch {
        return Ok(());
    }
    let _ = writeln!(s, "    udp sport 68 udp dport 67 accept");
    let _ = writeln!(s, "    udp sport 546 udp dport 547 accept");
    let _ = writeln!(s, "    icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept");
    if guard.allow_lan {
        let _ = writeln!(
            s,
            "    ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }} accept"
        );
        let _ = writeln!(s, "    ip6 daddr {{ fe80::/10, fc00::/7, ff00::/8 }} accept");
    }
    let _ = writeln!(s, "    counter drop comment \"kill-switch\"");
    Ok(())
}

fn validate_iface(name: &str) -> Result<&str> {
    let ok = !name.is_empty()
        && name.len() <= 15
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if ok {
        Ok(name)
    } else {
        Err(PlatformError::Os(format!("invalid interface name {name:?}")))
    }
}

fn validate_cgroup(path: &str) -> Result<&str> {
    let trimmed = path.trim_matches('/');
    let ok = !trimmed.is_empty()
        && trimmed.len() < 512
        && trimmed.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@' | '/' | ':' | '\\'));
    if ok {
        Ok(trimmed)
    } else {
        Err(PlatformError::Os(format!("invalid cgroup path {path:?}")))
    }
}

fn sanitize_comment(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')).take(64).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AppRule, VpnEndpoint};

    fn guard(kill_switch: bool) -> TunnelGuard {
        TunnelGuard {
            tunnel_interface: Some("sentry0".into()),
            endpoints: vec![VpnEndpoint { address: "162.159.192.1:2408".parse().unwrap(), transport: Transport::Udp }],
            kill_switch,
            allow_lan: true,
            block_stun: true,
            block_dns_leaks: true,
        }
    }

    #[test]
    fn renders_kill_switch_and_rules() {
        let state = FirewallState {
            guard: Some(guard(true)),
            app_rules: vec![
                AppRule { id: "r1".into(), target: AppTarget::Uid(1001), label: "guest".into() },
                AppRule {
                    id: "r2".into(),
                    target: AppTarget::Cgroup("user.slice/user-1000.slice/app-firefox.scope".into()),
                    label: "firefox".into(),
                },
            ],
        };
        let out = render(&state, |_| true).unwrap();
        assert!(out.contains("meta skuid 1001 counter reject"));
        assert!(out.contains("socket cgroupv2 level 3 \"user.slice/user-1000.slice/app-firefox.scope\""));
        assert!(out.contains("oifname \"sentry0\" accept"));
        assert!(out.contains("ip daddr 162.159.192.1 udp dport 2408 accept"));
        assert!(out.trim_end().ends_with('}'));
        let drop_pos = out.find("counter drop").unwrap();
        assert!(out.find("meta skuid").unwrap() < drop_pos);
        assert!(out.find("oifname \"sentry0\"").unwrap() < out.find("webrtc-shield").unwrap());
        assert!(out.find("webrtc-shield").unwrap() < out.find("ip daddr { 10.0.0.0/8").unwrap());

        // When nftables is available, validate the ruleset in check mode (nothing is applied).
        if nix::unistd::geteuid().is_root() && std::path::Path::new("/usr/sbin/nft").exists() {
            let mut child = Command::new("/usr/sbin/nft")
                .args(["-c", "-f", "-"])
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let checked = render(&state, cgroup_exists).unwrap();
            child.stdin.as_mut().unwrap().write_all(checked.as_bytes()).unwrap();
            let res = child.wait_with_output().unwrap();
            assert!(res.status.success(), "nft -c rejected ruleset: {}", String::from_utf8_lossy(&res.stderr));
        }
    }

    #[test]
    fn shields_without_kill_switch_do_not_drop_everything() {
        let state = FirewallState { guard: Some(guard(false)), app_rules: Vec::new() };
        let out = render(&state, |_| true).unwrap();
        assert!(out.contains("udp dport { 3478, 19302 } counter reject comment \"webrtc-shield\""));
        assert!(out.contains("th dport 53 counter reject"));
        assert!(!out.contains("counter drop"));
    }

    #[test]
    fn blocked_state_permits_only_loopback_and_the_endpoint() {
        let mut blocked = guard(true);
        blocked.tunnel_interface = None;
        blocked.allow_lan = false;
        blocked.endpoints[0].transport = Transport::Tcp;
        let out = render(&FirewallState { guard: Some(blocked), app_rules: Vec::new() }, |_| true).unwrap();
        assert!(out.contains("oifname \"lo\" accept"));
        assert!(out.contains("ip daddr 162.159.192.1 tcp dport 2408 accept"));
        assert!(!out.contains("sentry0"));
        assert!(!out.contains("10.0.0.0/8"));
        assert!(out.contains("counter drop comment \"kill-switch\""));
    }

    #[test]
    fn rejects_injection() {
        assert!(validate_iface("eth0\"; flush ruleset").is_err());
        assert!(validate_cgroup("a\" drop }").is_err());
    }
}
