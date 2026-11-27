use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::{run_command, PlatformError, Result, RouteState, TunDevice, TunnelSpec, VpnTunnel};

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

        if !spec.dns.is_empty() && which("resolvectl") {
            let servers: Vec<String> = spec.dns.iter().map(IpAddr::to_string).collect();
            let mut args = vec!["dns", spec.name.as_str()];
            args.extend(servers.iter().map(String::as_str));
            if let Err(e) = run_command("resolvectl", &args) {
                tracing::warn!("could not assign tunnel DNS: {e}");
            } else if let Err(e) = run_command("resolvectl", &["domain", &spec.name, "~."]) {
                tracing::warn!("could not route DNS through tunnel: {e}");
            }
        }

        Ok(Arc::new(LinuxTun { device, name: spec.name.clone(), closed: AtomicBool::new(false) }))
    }

    /// Mirrors wg-quick: every packet without our fwmark goes through a dedicated table
    /// whose default route is the tunnel; the encrypted transport socket carries the mark.
    fn install_routes(&self, device: &dyn TunDevice, _endpoint: SocketAddr, fwmark: u32) -> Result<RouteState> {
        let dev = device.name().to_string();
        let mark = fwmark.to_string();
        let mut undo = Vec::new();
        let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/src_valid_mark", "1");

        let has_v6 = run_command("ip", &["-6", "address", "show", "dev", &dev])
            .map(|o| o.contains("inet6") && o.contains("scope global"))
            .unwrap_or(false);
        let families: &[&str] = if has_v6 { &["-4", "-6"] } else { &["-4"] };

        for fam in families {
            run_command("ip", &[fam, "route", "add", "default", "dev", &dev, "table", &mark])?;
            undo.push(svec(&["ip", fam, "route", "flush", "table", &mark]));
            run_command("ip", &[fam, "rule", "add", "not", "fwmark", &mark, "table", &mark])?;
            undo.push(svec(&["ip", fam, "rule", "del", "not", "fwmark", &mark, "table", &mark]));
            run_command("ip", &[fam, "rule", "add", "table", "main", "suppress_prefixlength", "0"])?;
            undo.push(svec(&["ip", fam, "rule", "del", "table", "main", "suppress_prefixlength", "0"]));
        }
        undo.reverse();
        Ok(RouteState { commands_undo: undo })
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
        nix::sys::socket::setsockopt(socket, nix::sys::socket::sockopt::Mark, &fwmark)
            .map_err(|e| PlatformError::Os(format!("SO_MARK: {e}")))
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
