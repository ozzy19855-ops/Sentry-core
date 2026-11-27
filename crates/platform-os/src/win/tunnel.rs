use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;

use windows::Win32::NetworkManagement::IpHelper::{GetBestRoute, MIB_IPFORWARDROW};

use crate::{run_command, PlatformError, Result, RouteState, TunDevice, TunnelSpec, VpnTunnel};

/// 4 MiB ring: plenty for a desktop link while keeping the driver's locked memory small.
const RING_CAPACITY: u32 = 0x40_0000;

pub struct Tunnel;

struct WinTun {
    session: Arc<wintun::Session>,
    _adapter: Arc<wintun::Adapter>,
    name: String,
}

impl TunDevice for WinTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        // Unblocked by `shutdown`, which makes the session return an error.
        let packet = self
            .session
            .receive_blocking()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))?;
        let bytes = packet.bytes();
        let n = bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn send(&self, packet: &[u8]) -> std::io::Result<()> {
        let len = u16::try_from(packet.len()).map_err(|_| std::io::Error::other("packet too large"))?;
        let mut out = self.session.allocate_send_packet(len).map_err(|e| std::io::Error::other(e.to_string()))?;
        out.bytes_mut().copy_from_slice(packet);
        self.session.send_packet(out);
        Ok(())
    }

    fn shutdown(&self) {
        let _ = self.session.shutdown();
    }
}

fn prefix_to_mask(prefix: u8) -> Ipv4Addr {
    let bits = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
    Ipv4Addr::from(bits)
}

impl VpnTunnel for Tunnel {
    fn create(&self, spec: &TunnelSpec) -> Result<Arc<dyn TunDevice>> {
        // SAFETY: loads wintun.dll shipped next to the service binary.
        let wintun = unsafe { wintun::load() }.map_err(|e| PlatformError::Os(format!("load wintun.dll: {e}")))?;
        let adapter = match wintun::Adapter::open(&wintun, &spec.name) {
            Ok(a) => a,
            Err(_) => wintun::Adapter::create(&wintun, &spec.name, "SentryCore", None)
                .map_err(|e| PlatformError::Os(format!("create wintun adapter: {e}")))?,
        };

        for (addr, prefix) in &spec.addresses {
            match addr {
                IpAddr::V4(v4) => adapter
                    .set_network_addresses_tuple(IpAddr::V4(*v4), IpAddr::V4(prefix_to_mask(*prefix)), None)
                    .map_err(|e| PlatformError::Os(format!("assign {v4}: {e}")))?,
                IpAddr::V6(v6) => {
                    let cidr = format!("{v6}/{prefix}");
                    run_command("netsh", &["interface", "ipv6", "add", "address", &spec.name, &cidr])?;
                }
            }
        }
        if let Err(e) = adapter.set_mtu(spec.mtu as usize) {
            tracing::warn!("set tunnel MTU: {e}");
        }
        if !spec.dns.is_empty() {
            if let Err(e) = adapter.set_dns_servers(&spec.dns) {
                tracing::warn!("set tunnel DNS: {e}");
            }
        }

        let session = Arc::new(
            adapter
                .start_session(RING_CAPACITY)
                .map_err(|e| PlatformError::Os(format!("start wintun session: {e}")))?,
        );
        Ok(Arc::new(WinTun { session, _adapter: adapter, name: spec.name.clone() }))
    }

    fn install_routes(&self, device: &dyn TunDevice, endpoint: SocketAddr, _fwmark: u32) -> Result<RouteState> {
        let name = device.name().to_string();
        let mut undo: Vec<Vec<String>> = Vec::new();

        if let IpAddr::V4(ep) = endpoint.ip() {
            let mut row = MIB_IPFORWARDROW::default();
            // SAFETY: row is a valid output structure.
            let rc = unsafe { GetBestRoute(u32::from(ep).to_be(), None, &mut row) };
            if rc == 0 {
                let gateway = Ipv4Addr::from(u32::from_be(row.dwForwardNextHop));
                let ep_s = ep.to_string();
                let gw_s = gateway.to_string();
                let idx_s = row.dwForwardIfIndex.to_string();
                run_command("route", &["add", &ep_s, "mask", "255.255.255.255", &gw_s, "metric", "1", "if", &idx_s])?;
                undo.push(svec(&["route", "delete", &ep_s, "mask", "255.255.255.255", &gw_s]));
            } else {
                tracing::warn!("no route to VPN endpoint {ep} (error {rc})");
            }
        }

        for half in ["0.0.0.0/1", "128.0.0.0/1"] {
            run_command("netsh", &["interface", "ipv4", "add", "route", half, &name, "metric=1", "store=active"])?;
            undo.push(svec(&["netsh", "interface", "ipv4", "delete", "route", half, &name]));
        }
        for half in ["::/1", "8000::/1"] {
            if run_command("netsh", &["interface", "ipv6", "add", "route", half, &name, "metric=1", "store=active"])
                .is_ok()
            {
                undo.push(svec(&["netsh", "interface", "ipv6", "delete", "route", half, &name]));
            }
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

    fn prepare_transport_socket(&self, _socket: &UdpSocket, _fwmark: u32) -> Result<()> {
        // The endpoint host route installed above keeps transport traffic off the tunnel.
        Ok(())
    }
}

fn svec(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}
