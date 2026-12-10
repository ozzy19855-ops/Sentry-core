use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::sync::Arc;

use windows::core::PCWSTR;
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, GetBestRoute2, GetIfEntry2, MIB_IF_ROW2,
    MIB_IPFORWARD_ROW2,
};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    setsockopt, AF_INET, AF_INET6, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKADDR_INET, SOCKET,
};

use super::wide;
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

fn interface_luid(interface: &str) -> Result<NET_LUID_LH> {
    let alias = wide(interface);
    let mut luid = NET_LUID_LH::default();
    let rc = unsafe { ConvertInterfaceAliasToLuid(PCWSTR(alias.as_ptr()), &mut luid) };
    if rc.0 == 0 {
        Ok(luid)
    } else {
        Err(PlatformError::Os(format!("interface {interface} not found")))
    }
}

pub fn bind_to_interface(socket: &impl AsRawSocket, interface: &str, ipv6: bool) -> Result<()> {
    let luid = interface_luid(interface)?;
    let mut index = 0u32;
    let rc = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
    if rc.0 != 0 {
        return Err(PlatformError::Os(format!("interface {interface} has no index")));
    }
    let (level, option, value) = if ipv6 {
        (IPPROTO_IPV6.0, IPV6_UNICAST_IF, index.to_ne_bytes())
    } else {
        (IPPROTO_IP.0, IP_UNICAST_IF, index.to_be_bytes())
    };
    let rc = unsafe { setsockopt(SOCKET(socket.as_raw_socket() as usize), level, option, Some(&value)) };
    if rc == 0 {
        Ok(())
    } else {
        Err(PlatformError::io(format!("pin socket to {interface}"), std::io::Error::last_os_error()))
    }
}

fn to_sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut out = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(v4) => {
            out.Ipv4.sin_family = AF_INET;
            out.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            out.Ipv6.sin6_family = AF_INET6;
            out.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    out
}

fn next_hop(row: &MIB_IPFORWARD_ROW2, ipv6: bool) -> IpAddr {
    unsafe {
        if ipv6 {
            IpAddr::V6(Ipv6Addr::from(row.NextHop.Ipv6.sin6_addr.u.Byte))
        } else {
            IpAddr::V4(Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))
        }
    }
}

fn pin_endpoint_route(endpoint: IpAddr, undo: &mut Vec<Vec<String>>) -> Result<()> {
    if endpoint.is_loopback() {
        return Ok(());
    }
    let destination = to_sockaddr(endpoint);
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let rc = unsafe { GetBestRoute2(None, 0, None, &destination, 0, &mut row, &mut source) };
    if rc.0 != 0 {
        return Err(PlatformError::Os(format!("no route to VPN endpoint {endpoint} (error {})", rc.0)));
    }
    let (family, bits) = if endpoint.is_ipv6() { ("ipv6", 128) } else { ("ipv4", 32) };
    let prefix = format!("prefix={endpoint}/{bits}");
    let interface = format!("interface={}", row.InterfaceIndex);
    let gateway = format!("nexthop={}", next_hop(&row, endpoint.is_ipv6()));
    let delete = ["interface", family, "delete", "route", &prefix, &interface, &gateway];
    let _ = run_command("netsh", &delete);
    run_command(
        "netsh",
        &["interface", family, "add", "route", &prefix, &interface, &gateway, "metric=1", "store=active"],
    )?;
    undo.push(std::iter::once("netsh").chain(delete).map(str::to_string).collect());
    Ok(())
}

fn route_through(name: &str, endpoint: IpAddr, undo: &mut Vec<Vec<String>>) -> Result<()> {
    pin_endpoint_route(endpoint, undo)?;
    for half in ["0.0.0.0/1", "128.0.0.0/1"] {
        run_command("netsh", &["interface", "ipv4", "add", "route", half, name, "metric=1", "store=active"])?;
        undo.push(svec(&["netsh", "interface", "ipv4", "delete", "route", half, name]));
    }
    for half in ["::/1", "8000::/1"] {
        if run_command("netsh", &["interface", "ipv6", "add", "route", half, name, "metric=1", "store=active"]).is_ok()
        {
            undo.push(svec(&["netsh", "interface", "ipv6", "delete", "route", half, name]));
        }
    }
    Ok(())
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

        let session = Arc::new(
            adapter
                .start_session(RING_CAPACITY)
                .map_err(|e| PlatformError::Os(format!("start wintun session: {e}")))?,
        );
        Ok(Arc::new(WinTun { session, _adapter: adapter, name: spec.name.clone() }))
    }

    fn set_dns(&self, interface: &str, servers: &[IpAddr]) -> Result<()> {
        let name = format!("name={interface}");
        let (mut v4, mut v6) = (0, 0);
        for server in servers {
            let (family, position) = if server.is_ipv4() {
                v4 += 1;
                ("ipv4", v4)
            } else {
                v6 += 1;
                ("ipv6", v6)
            };
            let address = format!("address={server}");
            if position == 1 {
                run_command(
                    "netsh",
                    &[
                        "interface",
                        family,
                        "set",
                        "dnsservers",
                        &name,
                        "source=static",
                        &address,
                        "register=none",
                        "validate=no",
                    ],
                )?;
            } else {
                let index = format!("index={position}");
                run_command(
                    "netsh",
                    &["interface", family, "add", "dnsservers", &name, &address, &index, "validate=no"],
                )?;
            }
        }
        if let Err(e) = run_command("netsh", &["interface", "ipv4", "set", "interface", interface, "metric=1"]) {
            tracing::warn!("set tunnel metric: {e}");
        }
        flush_resolver_cache();
        Ok(())
    }

    fn reset_dns(&self, interface: &str) {
        if interface_luid(interface).is_err() {
            return;
        }
        let name = format!("name={interface}");
        for family in ["ipv4", "ipv6"] {
            if let Err(e) = run_command("netsh", &["interface", family, "set", "dnsservers", &name, "source=dhcp"]) {
                tracing::debug!("reset tunnel DNS: {e}");
            }
        }
        flush_resolver_cache();
    }

    fn install_routes(&self, interface: &str, endpoint: SocketAddr, _fwmark: u32) -> Result<RouteState> {
        let mut undo = Vec::new();
        let result = route_through(interface, endpoint.ip(), &mut undo);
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

    fn prepare_transport_socket(&self, _socket: &UdpSocket, _fwmark: u32) -> Result<()> {
        // The endpoint host route installed above keeps transport traffic off the tunnel.
        Ok(())
    }

    fn interface_bytes(&self, interface: &str) -> Option<(u64, u64)> {
        let mut row = MIB_IF_ROW2 { InterfaceLuid: interface_luid(interface).ok()?, ..Default::default() };
        let rc = unsafe { GetIfEntry2(&mut row) };
        (rc.0 == 0).then_some((row.InOctets, row.OutOctets))
    }
}

fn flush_resolver_cache() {
    if let Err(e) = run_command("ipconfig", &["/flushdns"]) {
        tracing::debug!("flush resolver cache: {e}");
    }
}

fn svec(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}
