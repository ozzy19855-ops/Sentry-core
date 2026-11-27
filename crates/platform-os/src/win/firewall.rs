//! Windows Filtering Platform backend.
//!
//! All filters live in a private sublayer inside a *dynamic* WFP session: if the service
//! exits or crashes, the base filtering engine removes every filter automatically, so a
//! failure can never strand the machine offline.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

use super::wide;
use crate::{AppTarget, FirewallState, NetworkFirewall, PlatformError, Result};

const SUBLAYER_KEY: GUID = GUID::from_u128(0x6f1b2c1e_4b7a_4d0e_9a51_5e9c2d7a1b30);

const WEIGHT_APP_BLOCK: u8 = 15;
const WEIGHT_PERMIT: u8 = 12;
const WEIGHT_BLOCK_ALL: u8 = 1;

const IPPROTO_UDP: u8 = 17;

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
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.displayData.name = PWSTR(name.as_mut_ptr());
        let mut engine = HANDLE::default();
        // SAFETY: `session` and `name` outlive the call; `engine` receives the handle.
        let rc =
            unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_DEFAULT as u32, None, Some(&session), &mut engine) };
        check(rc, "FwpmEngineOpen0")?;

        let mut sub_name = wide("SentryCore filters");
        let mut sublayer = FWPM_SUBLAYER0::default();
        sublayer.subLayerKey = SUBLAYER_KEY;
        sublayer.displayData.name = PWSTR(sub_name.as_mut_ptr());
        sublayer.weight = 0x0F00;
        // SAFETY: valid engine handle and sublayer description.
        let rc = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };
        if rc != 0 && rc != 0x8032_0009 {
            // FWP_E_ALREADY_EXISTS is fine; anything else is fatal.
            unsafe { FwpmEngineClose0(engine) };
            return Err(PlatformError::Os(format!("FwpmSubLayerAdd0 failed: 0x{rc:08x}")));
        }
        Ok(Self { engine, filter_ids: Vec::new() })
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

    fn remove_all(&mut self) {
        for id in self.filter_ids.drain(..) {
            // SAFETY: ids were returned by FwpmFilterAdd0 on this engine.
            unsafe {
                FwpmFilterDeleteById0(self.engine, id);
            }
        }
    }

    fn build(&mut self, state: &FirewallState) -> Result<()> {
        for rule in &state.app_rules {
            if let AppTarget::Executable(path) = &rule.target {
                self.block_app(path, &rule.id)?;
            }
        }
        let Some(ks) = &state.kill_switch else { return Ok(()) };

        let layers = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6];
        for layer in layers {
            let mut c = [cond_u32(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_CONDITION_FLAG_IS_LOOPBACK)];
            self.add_filter("SentryCore permit loopback", layer, FWP_ACTION_PERMIT, WEIGHT_PERMIT, &mut c)?;
        }

        let alias = wide(&ks.tunnel_interface);
        let mut luid = NET_LUID_LH::default();
        // SAFETY: alias is NUL-terminated; luid is a valid output.
        let rc = unsafe { ConvertInterfaceAliasToLuid(PCWSTR(alias.as_ptr()), &mut luid) };
        if rc.0 != 0 {
            return Err(PlatformError::Os(format!("tunnel interface {} not found", ks.tunnel_interface)));
        }
        // SAFETY: NET_LUID_LH is a union over a single u64.
        let mut luid_value: u64 = unsafe { luid.Value };
        for layer in layers {
            let mut c = [cond_u64(FWPM_CONDITION_IP_LOCAL_INTERFACE, &mut luid_value)];
            self.add_filter("SentryCore permit tunnel", layer, FWP_ACTION_PERMIT, WEIGHT_PERMIT, &mut c)?;
        }

        for ep in &ks.endpoints {
            self.permit_remote(*ep, "SentryCore permit VPN endpoint")?;
        }
        for layer in layers {
            let mut c = [cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 67), cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP)];
            if layer == FWPM_LAYER_ALE_AUTH_CONNECT_V6 {
                c[0] = cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 547);
            }
            self.add_filter("SentryCore permit DHCP", layer, FWP_ACTION_PERMIT, WEIGHT_PERMIT, &mut c)?;
        }

        if ks.allow_lan {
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
                let mut conds = [c];
                self.add_filter(
                    "SentryCore permit LAN",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWP_ACTION_PERMIT,
                    WEIGHT_PERMIT,
                    &mut conds,
                )?;
            }
        }

        for layer in layers {
            self.add_filter("SentryCore kill switch", layer, FWP_ACTION_BLOCK, WEIGHT_BLOCK_ALL, &mut [])?;
        }
        Ok(())
    }

    fn permit_remote(&mut self, ep: SocketAddr, name: &str) -> Result<()> {
        match ep.ip() {
            IpAddr::V4(v4) => {
                let mut c = [
                    cond_u32(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, u32::from(v4)),
                    cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, ep.port()),
                    cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                ];
                self.add_filter(name, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, WEIGHT_PERMIT, &mut c)
            }
            IpAddr::V6(v6) => {
                let mut bytes = FWP_BYTE_ARRAY16 { byteArray16: v6.octets() };
                let mut addr = FWPM_FILTER_CONDITION0::default();
                addr.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                addr.matchType = FWP_MATCH_EQUAL;
                addr.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
                addr.conditionValue.Anonymous.byteArray16 = &mut bytes;
                let mut c = [
                    addr,
                    cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, ep.port()),
                    cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP),
                ];
                self.add_filter(name, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWP_ACTION_PERMIT, WEIGHT_PERMIT, &mut c)
            }
        }
    }

    fn block_app(&mut self, path: &str, id: &str) -> Result<()> {
        let path_w = wide(path);
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: path is NUL-terminated; blob is freed with FwpmFreeMemory0 below.
        let rc = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(path_w.as_ptr()), &mut blob) };
        check(rc, "FwpmGetAppIdFromFileName0")?;
        let mut result = Ok(());
        for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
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
        for id in &previous {
            unsafe {
                FwpmFilterDeleteById0(self.engine, *id);
            }
        }
        match self.build(state) {
            Ok(()) => {
                let rc = unsafe { FwpmTransactionCommit0(self.engine) };
                if rc != 0 {
                    self.filter_ids.clear();
                    return Err(PlatformError::Os(format!("FwpmTransactionCommit0 failed: 0x{rc:08x}")));
                }
                Ok(())
            }
            Err(e) => {
                unsafe { FwpmTransactionAbort0(self.engine) };
                // Abort restores the previous filter set.
                self.filter_ids = previous;
                Err(e)
            }
        }
    }

    fn clear(&mut self) -> Result<()> {
        self.remove_all();
        Ok(())
    }

    fn supports(&self, target: &AppTarget) -> bool {
        matches!(target, AppTarget::Executable(_))
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        self.remove_all();
        // SAFETY: handle came from FwpmEngineOpen0; closing a dynamic session drops its objects.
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
