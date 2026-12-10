use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nix::sys::socket::{setsockopt, sockopt};

use super::Storage;
use crate::{run_command, PlatformError, Result, RouteState, TunDevice, TunnelSpec, VaultStorage, VpnTunnel};

const RESOLV_CONF: &str = "/etc/resolv.conf";

pub struct Tunnel;

struct LinuxTun {
    device: tun::Device,
    name: String,
    closed: AtomicBool,
}

impl TunDevice for LinuxTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "tunnel closed"));
        }
        match self.device.recv_timeout(buf, Duration::from_millis(250)) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => Ok(0),
            Err(e) => Err(e),
        }
    }

    fn send(&self, packet: &[u8]) -> std::io::Result<()> {
        self.device.send(packet).map(|_| ())
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

pub fn bind_to_interface(socket: &impl AsFd, interface: &str, _ipv6: bool) -> Result<()> {
    setsockopt(socket, sockopt::BindToDevice, &OsString::from(interface))
        .map_err(|e| PlatformError::Os(format!("pin socket to {interface}: {e}")))
}

fn interface_path(interface: &str) -> PathBuf {
    Path::new("/sys/class/net").join(interface)
}

fn resolv_backup() -> PathBuf {
    Storage.data_dir().join("resolv.conf.backup")
}

fn set_resolved_dns(interface: &str, servers: &[IpAddr]) -> Result<()> {
    let servers: Vec<String> = servers.iter().map(IpAddr::to_string).collect();
    let mut args = vec!["dns", interface];
    args.extend(servers.iter().map(String::as_str));
    run_command("resolvectl", &args)?;
    run_command("resolvectl", &["domain", interface, "~."])?;
    if let Err(e) = run_command("resolvectl", &["default-route", interface, "true"]) {
        tracing::debug!("resolvectl default-route: {e}");
    }
    if let Err(e) = run_command("resolvectl", &["flush-caches"]) {
        tracing::debug!("resolvectl flush-caches: {e}");
    }
    Ok(())
}

fn replace_resolv_conf(servers: &[IpAddr]) -> Result<()> {
    let backup = resolv_backup();
    if !backup.exists() {
        let current = std::fs::read(RESOLV_CONF).map_err(|e| PlatformError::io(format!("read {RESOLV_CONF}"), e))?;
        if let Some(parent) = backup.parent() {
            std::fs::create_dir_all(parent).map_err(|e| PlatformError::io("create data directory", e))?;
        }
        std::fs::write(&backup, current).map_err(|e| PlatformError::io("back up resolver configuration", e))?;
    }
    let body: String = servers.iter().map(|server| format!("nameserver {server}\n")).collect();
    std::fs::write(RESOLV_CONF, body).map_err(|e| PlatformError::io(format!("write {RESOLV_CONF}"), e))
}

fn clear_stale_policy(family: &str, mark: &str) {
    for _ in 0..4 {
        if run_command("ip", &[family, "rule", "del", "not", "fwmark", mark, "table", mark]).is_err() {
            break;
        }
        let _ = run_command("ip", &[family, "rule", "del", "table", "main", "suppress_prefixlength", "0"]);
    }
}

fn add_policy(family: &str, route: &[&str], mark: &str, undo: &mut Vec<Vec<String>>) -> Result<()> {
    let mut args = vec![family, "route", "replace"];
    args.extend_from_slice(route);
    args.extend_from_slice(&["table", mark]);
    run_command("ip", &args)?;
    undo.push(svec(&["ip", family, "route", "flush", "table", mark]));
    run_command("ip", &[family, "rule", "add", "not", "fwmark", mark, "table", mark])?;
    undo.push(svec(&["ip", family, "rule", "del", "not", "fwmark", mark, "table", mark]));
    run_command("ip", &[family, "rule", "add", "table", "main", "suppress_prefixlength", "0"])?;
    undo.push(svec(&["ip", family, "rule", "del", "table", "main", "suppress_prefixlength", "0"]));
    Ok(())
}

fn route_through(interface: &str, mark: &str, undo: &mut Vec<Vec<String>>) -> Result<()> {
    for family in ["-4", "-6"] {
        clear_stale_policy(family, mark);
    }
    add_policy("-4", &["default", "dev", interface], mark, undo)?;
    let tunnel_has_v6 = run_command("ip", &["-6", "address", "show", "dev", interface])
        .map(|o| o.contains("inet6") && o.contains("scope global"))
        .unwrap_or(false);
    if tunnel_has_v6 {
        add_policy("-6", &["default", "dev", interface], mark, undo)?;
    } else if let Err(e) = add_policy("-6", &["unreachable", "default"], mark, undo) {
        tracing::debug!("IPv6 is not routable on this host: {e}");
    }
    Ok(())
}

fn read_counter(path: PathBuf) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

impl VpnTunnel for Tunnel {
    fn create(&self, spec: &TunnelSpec) -> Result<Arc<dyn TunDevice>> {
        let mut config = tun::Configuration::default();
        config.tun_name(&spec.name).mtu(spec.mtu).up();
        let device = tun::create(&config).map_err(|e| PlatformError::Os(format!("create tun {}: {e}", spec.name)))?;

        for (addr, prefix) in &spec.addresses {
            let family = if addr.is_ipv4() { "-4" } else { "-6" };
            let cidr = format!("{addr}/{prefix}");
            run_command("ip", &[family, "address", "add", &cidr, "dev", &spec.name])?;
        }
        run_command("ip", &["link", "set", "dev", &spec.name, "up"])?;

        Ok(Arc::new(LinuxTun { device, name: spec.name.clone(), closed: AtomicBool::new(false) }))
    }

    fn set_dns(&self, interface: &str, servers: &[IpAddr]) -> Result<()> {
        if servers.is_empty() {
            return Ok(());
        }
        if which("resolvectl") {
            match set_resolved_dns(interface, servers) {
                Ok(()) => return Ok(()),
                Err(e) => tracing::warn!("systemd-resolved unavailable: {e}"),
            }
        }
        replace_resolv_conf(servers)
    }

    fn reset_dns(&self, interface: &str) {
        if interface_path(interface).exists() && which("resolvectl") {
            if let Err(e) = run_command("resolvectl", &["revert", interface]) {
                tracing::debug!("resolvectl revert: {e}");
            }
        }
        let backup = resolv_backup();
        if let Ok(saved) = std::fs::read(&backup) {
            match std::fs::write(RESOLV_CONF, saved) {
                Ok(()) => {
                    let _ = std::fs::remove_file(backup);
                }
                Err(e) => tracing::warn!("restore {RESOLV_CONF}: {e}"),
            }
        }
    }

    /// Mirrors wg-quick: every packet without our fwmark goes through a dedicated table
    /// whose default route is the tunnel; the encrypted transport socket carries the mark.
    fn install_routes(&self, interface: &str, _endpoint: SocketAddr, fwmark: u32) -> Result<RouteState> {
        let mark = fwmark.to_string();
        let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/src_valid_mark", "1");
        let mut undo = Vec::new();
        let result = route_through(interface, &mark, &mut undo);
        undo.reverse();
        let state = RouteState { commands_undo: undo };
        match result {
            Ok(()) => Ok(state),
            Err(e) => {
                self.remove_routes(&state);
                Err(e)
            }
        }
    }

    fn remove_routes(&self, state: &RouteState) {
        for cmd in &state.commands_undo {
            if let Some((program, args)) = cmd.split_first() {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                if let Err(e) = run_command(program, &args) {
                    tracing::debug!("route cleanup: {e}");
                }
            }
        }
    }

    fn prepare_transport_socket(&self, socket: &UdpSocket, fwmark: u32) -> Result<()> {
        setsockopt(socket, sockopt::Mark, &fwmark).map_err(|e| PlatformError::Os(format!("SO_MARK: {e}")))
    }

    fn interface_bytes(&self, interface: &str) -> Option<(u64, u64)> {
        let statistics = interface_path(interface).join("statistics");
        Some((read_counter(statistics.join("rx_bytes"))?, read_counter(statistics.join("tx_bytes"))?))
    }
}

fn svec(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

fn which(program: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|p| p.join(program).is_file()))
        .unwrap_or(false)
}
