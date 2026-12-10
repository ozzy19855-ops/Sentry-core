//! Windows Filtering Platform backend.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

use super::wide;
use crate::{
    AppTarget, FirewallState, NetworkFirewall, PlatformError, Result, Transport, TunnelGuard, VpnEndpoint, STUN_PORTS,
};

const SUBLAYER_KEY: GUID = GUID::from_u128(0x6f1b2c1e_4b7a_4d0e_9a51_5e9c2d7a1b30);

const WEIGHT_APP_BLOCK: u8 = 15;
const WEIGHT_PERMIT_TUNNEL: u8 = 14;
const WEIGHT_SHIELD_BLOCK: u8 = 13;
const WEIGHT_PERMIT_LOCAL: u8 = 12;
const WEIGHT_BLOCK_ALL: u8 = 1;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

const LAYERS: [GUID; 2] = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6];

pub struct Firewall {
    engine: HANDLE,
    filter_ids: Vec<u64>,
}

// SAFETY: the engine handle is only used through &mut self.
unsafe impl Send for Firewall {}

fn check(rc: u32, what: &str) -> Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(PlatformError::Os(format!("{what} failed: 0x{rc:08x}")))
    }
}

impl Firewall {
    pub fn new() -> Result<Self> {
        let mut name = wide("SentryCore");
        let mut session = FWPM_SESSION0::default();
        session.displayData.name = PWSTR(name.as_mut_ptr());
        let mut engine = HANDLE::default();
        // SAFETY: `session` and `name` outlive the call; `engine` receives the handle.
        let rc =
            unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_DEFAULT as u32, None, Some(&session), &mut engine) };
        check(rc, "FwpmEngineOpen0")?;
        let mut firewall = Self { engine, filter_ids: Vec::new() };

        let mut sub_name = wide("SentryCore filters");
        let mut sublayer = FWPM_SUBLAYER0::default();
        sublayer.subLayerKey = SUBLAYER_KEY;
        sublayer.displayData.name = PWSTR(sub_name.as_mut_ptr());
        sublayer.weight = 0x0F00;
        // SAFETY: valid engine handle and sublayer description.
        let rc = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };
        if rc != FWP_E_ALREADY_EXISTS {
            check(rc, "FwpmSubLayerAdd0")?;
        }
        firewall.filter_ids = firewall.owned_filters()?;
        Ok(firewall)
    }

    fn owned_filters(&self) -> Result<Vec<u64>> {
        let mut handle = HANDLE::default();
        let rc = unsafe { FwpmFilterCreateEnumHandle0(self.engine, None, &mut handle) };
        check(rc, "FwpmFilterCreateEnumHandle0")?;
        let mut ids = Vec::new();
        let result = loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut count = 0u32;
            let rc = unsafe { FwpmFilterEnum0(self.engine, handle, 256, &mut entries, &mut count) };
            if rc != 0 {
                break check(rc, "FwpmFilterEnum0");
            }
            if !entries.is_null() {
                unsafe {
                    for &filter in std::slice::from_raw_parts(entries, count as usize) {
                        if (*filter).subLayerKey == SUBLAYER_KEY {
                            ids.push((*filter).filterId);
                        }
                    }
                    let mut raw = entries.cast::<c_void>();
                    FwpmFreeMemory0(&mut raw);
                }
            }
            if count == 0 {
                break Ok(());
            }
        };
        unsafe { FwpmFilterDestroyEnumHandle0(self.engine, handle) };
        result.map(|()| ids)
    }

    fn add_filter(
        &mut self,
        name: &str,
        layer: GUID,
        action: FWP_ACTION_TYPE,
        weight: u8,
        conds: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<()> {
        let mut name_w = wide(name);
        let mut filter = FWPM_FILTER0::default();
        filter.displayData.name = PWSTR(name_w.as_mut_ptr());
        filter.layerKey = layer;
        filter.subLayerKey = SUBLAYER_KEY;
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = weight;
        filter.numFilterConditions = conds.len() as u32;
        filter.filterCondition = if conds.is_empty() { std::ptr::null_mut() } else { conds.as_mut_ptr() };
        filter.action.r#type = action;
        let mut id = 0u64;
        // SAFETY: every pointer inside `filter` and `conds` is alive for the duration of the call.
        let rc = unsafe { FwpmFilterAdd0(self.engine, &filter, None, Some(&mut id)) };
        check(rc, "FwpmFilterAdd0")?;
        self.filter_ids.push(id);
        Ok(())
    }

    fn delete(&self, ids: &[u64]) {
        for &id in ids {
            unsafe {
                FwpmFilterDeleteById0(self.engine, id);
            }
        }
    }

    fn build(&mut self, state: &FirewallState) -> Result<()> {
        for rule in &state.app_rules {
            if let AppTarget::Executable(path) = &rule.target {
                match self.block_app(path, &rule.id) {
                    Err(e) if state.guard.is_some() => tracing::warn!("rule {} for {path} skipped: {e}", rule.id),
                    outcome => outcome?,
                }
            }
        }
        match &state.guard {
            Some(guard) => self.build_guard(guard),
            None => Ok(()),
        }
    }

    fn build_guard(&mut self, guard: &TunnelGuard) -> Result<()> {
        for layer in LAYERS {
            let mut c = [cond_u32(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_CONDITION_FLAG_IS_LOOPBACK)];
            self.add_filter("SentryCore permit loopback", layer, FWP_ACTION_PERMIT, WEIGHT_PERMIT_TUNNEL, &mut c)?;
        }
        if let Some(interface) = &guard.tunnel_interface {
            self.permit_interface(interface)?;
        }
        for endpoint in &guard.endpoints {
            self.permit_endpoint(*endpoint)?;
        }
        if guard.block_stun {
            self.block_ports("SentryCore WebRTC shield", &[IPPROTO_UDP], &STUN_PORTS)?;
        }
        if guard.block_dns_leaks {
            self.block_ports("SentryCore DNS leak shield", &[IPPROTO_UDP, IPPROTO_TCP], &[53])?;
        }
        if !guard.kill_switch {
            return Ok(());
        }
        self.permit_dhcp()?;
        if guard.allow_lan {
            self.permit_lan()?;
        }
        for layer in LAYERS {
            self.add_filter("SentryCore kill switch", layer, FWP_ACTION_BLOCK, WEIGHT_BLOCK_ALL, &mut [])?;
        }
        Ok(())
    }

    fn permit_interface(&mut self, interface: &str) -> Result<()> {
        let alias = wide(interface);
        let mut luid = NET_LUID_LH::default();
        // SAFETY: alias is NUL-terminated; luid is a valid output.
        let rc = unsafe { ConvertInterfaceAliasToLuid(PCWSTR(alias.as_ptr()), &mut luid) };
        if rc.0 != 0 {
            return Err(PlatformError::Os(format!("tunnel interface {interface} not found")));
        }
        // SAFETY: NET_LUID_LH is a union over a single u64.
        let mut luid_value: u64 = unsafe { luid.Value };
        for layer in LAYERS {
            let mut c = [cond_u64(FWPM_CONDITION_IP_LOCAL_INTERFACE, &mut luid_value)];
            self.add_filter("SentryCore permit tunnel", layer, FWP_ACTION_PERMIT, WEIGHT_PERMIT_TUNNEL, &mut c)?;
        }
        Ok(())
    }

    fn permit_endpoint(&mut self, endpoint: VpnEndpoint) -> Result<()> {
        let protocol = match endpoint.transport {
            Transport::Udp => IPPROTO_UDP,
            Transport::Tcp => IPPROTO_TCP,
        };
        let mut v6_bytes = FWP_BYTE_ARRAY16::default();
        let (layer, address) = match endpoint.address.ip() {
            IpAddr::V4(v4) => (
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                cond_u32(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, u32::from(v4)),
            ),
            IpAddr::V6(v6) => {
                v6_bytes.byteArray16 = v6.octets();
                let mut c = FWPM_FILTER_CONDITION0::default();
                c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                c.matchType = FWP_MATCH_EQUAL;
                c.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
                c.conditionValue.Anonymous.byteArray16 = &mut v6_bytes;
                (FWPM_LAYER_ALE_AUTH_CONNECT_V6, c)
            }
        };
        let mut c = [
            address,
            cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, endpoint.address.port()),
            cond_u8(FWPM_CONDITION_IP_PROTOCOL, protocol),
        ];
        self.add_filter("SentryCore permit VPN endpoint", layer, FWP_ACTION_PERMIT, WEIGHT_PERMIT_TUNNEL, &mut c)
    }

    fn block_ports(&mut self, name: &str, protocols: &[u8], ports: &[u16]) -> Result<()> {
        let mut conds: Vec<FWPM_FILTER_CONDITION0> = protocols
            .iter()
            .map(|&p| cond_u8(FWPM_CONDITION_IP_PROTOCOL, p))
            .chain(ports.iter().map(|&p| cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, p)))
            .collect();
        for layer in LAYERS {
            self.add_filter(name, layer, FWP_ACTION_BLOCK, WEIGHT_SHIELD_BLOCK, &mut conds)?;
        }
        Ok(())
    }

    fn permit_dhcp(&mut self) -> Result<()> {
        for (layer, port) in LAYERS.into_iter().zip([67, 547]) {
            let mut c =
                [cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, port), cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP)];
            self.add_filter("SentryCore permit DHCP", layer, FWP_ACTION_PERMIT, WEIGHT_PERMIT_LOCAL, &mut c)?;
        }
        Ok(())
    }

    fn permit_lan(&mut self) -> Result<()> {
        for (net, mask) in [
            (Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(255, 0, 0, 0)),
            (Ipv4Addr::new(172, 16, 0, 0), Ipv4Addr::new(255, 240, 0, 0)),
            (Ipv4Addr::new(192, 168, 0, 0), Ipv4Addr::new(255, 255, 0, 0)),
            (Ipv4Addr::new(169, 254, 0, 0), Ipv4Addr::new(255, 255, 0, 0)),
            (Ipv4Addr::new(224, 0, 0, 0), Ipv4Addr::new(240, 0, 0, 0)),
        ] {
            let mut am = FWP_V4_ADDR_AND_MASK { addr: u32::from(net), mask: u32::from(mask) };
            let mut c = FWPM_FILTER_CONDITION0::default();
            c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_V4_ADDR_MASK;
            c.conditionValue.Anonymous.v4AddrMask = &mut am;
            self.add_filter(
                "SentryCore permit LAN",
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWP_ACTION_PERMIT,
                WEIGHT_PERMIT_LOCAL,
                &mut [c],
            )?;
        }
        for (net, prefix) in [
            (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
            (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
            (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
        ] {
            let mut am = FWP_V6_ADDR_AND_MASK { addr: net.octets(), prefixLength: prefix };
            let mut c = FWPM_FILTER_CONDITION0::default();
            c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_V6_ADDR_MASK;
            c.conditionValue.Anonymous.v6AddrMask = &mut am;
            self.add_filter(
                "SentryCore permit LAN",
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWP_ACTION_PERMIT,
                WEIGHT_PERMIT_LOCAL,
                &mut [c],
            )?;
        }
        Ok(())
    }

    fn block_app(&mut self, path: &str, id: &str) -> Result<()> {
        let path_w = wide(path);
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: path is NUL-terminated; blob is freed with FwpmFreeMemory0 below.
        let rc = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(path_w.as_ptr()), &mut blob) };
        check(rc, "FwpmGetAppIdFromFileName0")?;
        let mut result = Ok(());
        for layer in LAYERS {
            let mut c = FWPM_FILTER_CONDITION0::default();
            c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            c.matchType = FWP_MATCH_EQUAL;
            c.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            c.conditionValue.Anonymous.byteBlob = blob;
            let mut conds = [c];
            if let Err(e) = self.add_filter(
                &format!("SentryCore block {id}"),
                layer,
                FWP_ACTION_BLOCK,
                WEIGHT_APP_BLOCK,
                &mut conds,
            ) {
                result = Err(e);
                break;
            }
        }
        let mut raw = blob as *mut c_void;
        // SAFETY: blob was allocated by FwpmGetAppIdFromFileName0.
        unsafe { FwpmFreeMemory0(&mut raw) };
        result
    }
}

impl NetworkFirewall for Firewall {
    fn apply(&mut self, state: &FirewallState) -> Result<()> {
        // SAFETY: valid engine handle; the transaction is committed or aborted below.
        check(unsafe { FwpmTransactionBegin0(self.engine, 0) }, "FwpmTransactionBegin0")?;
        let previous = std::mem::take(&mut self.filter_ids);
        self.delete(&previous);
        let result = self
            .build(state)
            .and_then(|()| check(unsafe { FwpmTransactionCommit0(self.engine) }, "FwpmTransactionCommit0"));
        if result.is_err() {
            // Abort restores the previous filter set.
            unsafe { FwpmTransactionAbort0(self.engine) };
            self.filter_ids = previous;
        }
        result
    }

    fn clear(&mut self) -> Result<()> {
        let ids = std::mem::take(&mut self.filter_ids);
        self.delete(&ids);
        Ok(())
    }

    fn supports(&self, target: &AppTarget) -> bool {
        matches!(target, AppTarget::Executable(_))
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.engine);
        }
    }
}

fn cond_u8(field: GUID, value: u8) -> FWPM_FILTER_CONDITION0 {
    let mut c = FWPM_FILTER_CONDITION0::default();
    c.fieldKey = field;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.r#type = FWP_UINT8;
    c.conditionValue.Anonymous.uint8 = value;
    c
}

fn cond_u16(field: GUID, value: u16) -> FWPM_FILTER_CONDITION0 {
    let mut c = FWPM_FILTER_CONDITION0::default();
    c.fieldKey = field;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.r#type = FWP_UINT16;
    c.conditionValue.Anonymous.uint16 = value;
    c
}

fn cond_u32(field: GUID, match_type: FWP_MATCH_TYPE, value: u32) -> FWPM_FILTER_CONDITION0 {
    let mut c = FWPM_FILTER_CONDITION0::default();
    c.fieldKey = field;
    c.matchType = match_type;
    c.conditionValue.r#type = FWP_UINT32;
    c.conditionValue.Anonymous.uint32 = value;
    c
}

fn cond_u64(field: GUID, value: &mut u64) -> FWPM_FILTER_CONDITION0 {
    let mut c = FWPM_FILTER_CONDITION0::default();
    c.fieldKey = field;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.r#type = FWP_UINT64;
    c.conditionValue.Anonymous.uint64 = value;
    c
}
