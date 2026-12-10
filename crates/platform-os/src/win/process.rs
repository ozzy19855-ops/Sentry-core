use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
    MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY, RM_PROCESS_INFO,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE,
};
use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
use winreg::RegKey;

use crate::{run_command, InstalledPackage, PersistenceEntry, PlatformError, ProcessMonitor, Result, SocketEntry};

pub struct Processes;

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: handle was returned by OpenProcess and is closed exactly once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

struct RmSession(u32);

impl Drop for RmSession {
    fn drop(&mut self) {
        unsafe {
            let _ = RmEndSession(self.0);
        }
    }
}

fn restart_manager_holders(path: &Path) -> Option<Vec<u32>> {
    const ERROR_MORE_DATA: u32 = 234;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    let mut handle = 0u32;
    unsafe {
        if RmStartSession(&mut handle, None, PWSTR(key.as_mut_ptr())).0 != 0 {
            return None;
        }
        let session = RmSession(handle);
        let files = [PCWSTR(wide.as_ptr())];
        if RmRegisterResources(session.0, Some(&files), None, None).0 != 0 {
            return None;
        }
        let mut infos: Vec<RM_PROCESS_INFO> = Vec::new();
        for _ in 0..4 {
            let mut needed = 0u32;
            let mut count = infos.len() as u32;
            let mut reasons = 0u32;
            let buf = if infos.is_empty() { None } else { Some(infos.as_mut_ptr()) };
            let rc = RmGetList(session.0, &mut needed, &mut count, buf, &mut reasons).0;
            if rc == 0 {
                infos.truncate(count as usize);
                return Some(infos.iter().map(|i| i.Process.dwProcessId).collect());
            }
            if rc != ERROR_MORE_DATA {
                return None;
            }
            infos = vec![RM_PROCESS_INFO::default(); needed as usize + 1];
        }
        None
    }
}

pub(crate) fn process_image(pid: u32) -> Option<String> {
    // SAFETY: the handle is wrapped immediately and the output buffer is sized correctly.
    unsafe {
        let handle = OwnedHandle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?);
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        QueryFullProcessImageNameW(handle.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

impl ProcessMonitor for Processes {
    fn kill(&self, pid: u32) -> Result<()> {
        if pid <= 4 || pid == std::process::id() {
            return Err(PlatformError::Os(format!("refusing to terminate protected pid {pid}")));
        }
        // SAFETY: handle is owned and closed by OwnedHandle.
        unsafe {
            let handle = OwnedHandle(
                OpenProcess(PROCESS_TERMINATE, false, pid)
                    .map_err(|e| PlatformError::Os(format!("OpenProcess({pid}): {e}")))?,
            );
            TerminateProcess(handle.0, 1).map_err(|e| PlatformError::Os(format!("TerminateProcess({pid}): {e}")))
        }
    }

    fn sockets(&self) -> Result<Vec<SocketEntry>> {
        let mut out = Vec::new();
        let mut names: HashMap<u32, Option<String>> = HashMap::new();
        let mut name_of = |pid: u32| names.entry(pid).or_insert_with(|| process_image(pid)).clone();

        for row in read_table::<MIB_TCPROW_OWNER_PID>(Table::Tcp, AF_INET.0 as u32)? {
            out.push(SocketEntry {
                protocol: "tcp".into(),
                local: format!("{}:{}", v4(row.dwLocalAddr), port(row.dwLocalPort)),
                remote: format!("{}:{}", v4(row.dwRemoteAddr), port(row.dwRemotePort)),
                state: tcp_state(row.dwState).into(),
                pid: Some(row.dwOwningPid),
                process: name_of(row.dwOwningPid),
            });
        }
        for row in read_table::<MIB_TCP6ROW_OWNER_PID>(Table::Tcp, AF_INET6.0 as u32)? {
            out.push(SocketEntry {
                protocol: "tcp6".into(),
                local: format!("[{}]:{}", Ipv6Addr::from(row.ucLocalAddr), port(row.dwLocalPort)),
                remote: format!("[{}]:{}", Ipv6Addr::from(row.ucRemoteAddr), port(row.dwRemotePort)),
                state: tcp_state(row.dwState).into(),
                pid: Some(row.dwOwningPid),
                process: name_of(row.dwOwningPid),
            });
        }
        for row in read_table::<MIB_UDPROW_OWNER_PID>(Table::Udp, AF_INET.0 as u32)? {
            out.push(SocketEntry {
                protocol: "udp".into(),
                local: format!("{}:{}", v4(row.dwLocalAddr), port(row.dwLocalPort)),
                remote: "*:*".into(),
                state: "UNCONN".into(),
                pid: Some(row.dwOwningPid),
                process: name_of(row.dwOwningPid),
            });
        }
        for row in read_table::<MIB_UDP6ROW_OWNER_PID>(Table::Udp, AF_INET6.0 as u32)? {
            out.push(SocketEntry {
                protocol: "udp6".into(),
                local: format!("[{}]:{}", Ipv6Addr::from(row.ucLocalAddr), port(row.dwLocalPort)),
                remote: "*:*".into(),
                state: "UNCONN".into(),
                pid: Some(row.dwOwningPid),
                process: name_of(row.dwOwningPid),
            });
        }
        Ok(out)
    }

    fn persistence(&self) -> Result<Vec<PersistenceEntry>> {
        let mut out = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        for (view, label) in [(KEY_WOW64_64KEY, "HKLM"), (KEY_WOW64_32KEY, "HKLM (32-bit)")] {
            for sub in ["Run", "RunOnce"] {
                let path = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\{sub}");
                collect_run_key(&hklm, &path, view, &format!(r"{label}\{path}"), &mut out);
            }
        }
        for sid in user_sids() {
            let hku = RegKey::predef(HKEY_USERS);
            for sub in ["Run", "RunOnce"] {
                let path = format!(r"{sid}\SOFTWARE\Microsoft\Windows\CurrentVersion\{sub}");
                collect_run_key(&hku, &path, KEY_WOW64_64KEY, &format!(r"HKU\{path}"), &mut out);
            }
        }
        collect_services(&mut out);
        collect_startup_folders(&mut out);
        let tasks = std::env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join(r"System32\Tasks"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\Tasks"));
        collect_tasks(&tasks, &tasks, &mut out);
        Ok(out)
    }

    fn installed_packages(&self) -> Result<Vec<InstalledPackage>> {
        let mut out = Vec::new();
        let path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            if let Ok(key) = hklm.open_subkey_with_flags(path, KEY_READ | view) {
                collect_uninstall(&key, "registry (machine)", &mut out);
            }
        }
        let hku = RegKey::predef(HKEY_USERS);
        for sid in user_sids() {
            if let Ok(key) = hku.open_subkey_with_flags(format!(r"{sid}\{path}"), KEY_READ) {
                collect_uninstall(&key, "registry (user)", &mut out);
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));
        out.dedup();
        Ok(out)
    }

    fn file_holders(&self, path: &Path) -> Vec<u32> {
        restart_manager_holders(path).unwrap_or_default()
    }

    fn flush_dns_cache(&self) -> Result<()> {
        run_command("ipconfig", &["/flushdns"]).map(|_| ())
    }
}

enum Table {
    Tcp,
    Udp,
}

fn read_table<Row: Copy>(kind: Table, family: u32) -> Result<Vec<Row>> {
    let mut size = 0u32;
    let call = |buf: Option<*mut std::ffi::c_void>, size: &mut u32| unsafe {
        match kind {
            Table::Tcp => GetExtendedTcpTable(buf, size, false, family, TCP_TABLE_OWNER_PID_ALL, 0),
            Table::Udp => GetExtendedUdpTable(buf, size, false, family, UDP_TABLE_OWNER_PID, 0),
        }
    };
    let rc = call(None, &mut size);
    if rc != ERROR_INSUFFICIENT_BUFFER && rc != 0 {
        return Err(PlatformError::Os(format!("socket table query failed: {rc}")));
    }
    for _ in 0..4 {
        // u32 storage keeps the buffer aligned for every row type.
        let mut buf = vec![0u32; (size as usize).div_ceil(4) + 1];
        let mut cap = (buf.len() * 4) as u32;
        let rc = call(Some(buf.as_mut_ptr().cast()), &mut cap);
        if rc == ERROR_INSUFFICIENT_BUFFER {
            size = cap;
            continue;
        }
        if rc != 0 {
            return Err(PlatformError::Os(format!("socket table query failed: {rc}")));
        }
        let count = buf[0] as usize;
        let row_size = std::mem::size_of::<Row>();
        let available = (buf.len() * 4).saturating_sub(4) / row_size.max(1);
        let count = count.min(available);
        // SAFETY: rows start right after the 4-byte entry count and `count` is bounds-checked.
        let rows = unsafe { std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<Row>(), count) };
        return Ok(rows.to_vec());
    }
    Err(PlatformError::Os("socket table kept growing".into()))
}

fn v4(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(raw.to_ne_bytes())
}

fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn tcp_state(code: u32) -> &'static str {
    match code {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RECV",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn user_sids() -> Vec<String> {
    RegKey::predef(HKEY_USERS)
        .enum_keys()
        .flatten()
        .filter(|k| k.starts_with("S-1-5-21-") && !k.ends_with("_Classes"))
        .collect()
}

const SUSPICIOUS_MARKERS: &[&str] = &[
    r"\appdata\local\temp\",
    r"\windows\temp\",
    r"\users\public\",
    r"\programdata\",
    "-enc ",
    "-encodedcommand",
    "frombase64string",
    "downloadstring",
    "iex(",
    "invoke-expression",
    "mshta",
    "regsvr32 /i:http",
    "bitsadmin",
    "certutil -urlcache",
    "wscript",
    "cscript",
    "rundll32 javascript:",
];

fn looks_suspicious(cmd: &str) -> bool {
    let lower = cmd.to_lowercase();
    SUSPICIOUS_MARKERS.iter().any(|m| lower.contains(m))
}

fn collect_run_key(root: &RegKey, path: &str, view: u32, label: &str, out: &mut Vec<PersistenceEntry>) {
    let Ok(key) = root.open_subkey_with_flags(path, KEY_READ | view) else { return };
    for (name, value) in key.enum_values().flatten() {
        let command = value.to_string();
        out.push(PersistenceEntry {
            kind: "Registry Run".into(),
            location: label.into(),
            name,
            suspicious: looks_suspicious(&command),
            command,
            note: None,
        });
    }
}

fn collect_services(out: &mut Vec<PersistenceEntry>) {
    let Ok(services) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SYSTEM\CurrentControlSet\Services") else {
        return;
    };
    for name in services.enum_keys().flatten() {
        let Ok(svc) = services.open_subkey(&name) else { continue };
        let start: u32 = svc.get_value("Start").unwrap_or(4);
        let kind: u32 = svc.get_value("Type").unwrap_or(0);
        // Auto-start (2) user-mode services (own or shared process).
        if start != 2 || kind & 0x30 == 0 {
            continue;
        }
        let image: String = svc.get_value("ImagePath").unwrap_or_default();
        let lower = image.to_lowercase();
        let vendor_path = lower.contains(r"\windows\system32\")
            || lower.contains(r"\windows\syswow64\")
            || lower.contains(r"\program files");
        let suspicious = looks_suspicious(&image) || (!vendor_path && !image.is_empty());
        out.push(PersistenceEntry {
            kind: "Service (auto-start)".into(),
            location: format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{name}"),
            name,
            command: image,
            suspicious,
            note: (!vendor_path).then(|| "Binary outside Windows / Program Files".into()),
        });
    }
}

fn collect_startup_folders(out: &mut Vec<PersistenceEntry>) {
    let mut dirs = Vec::new();
    if let Some(pd) = std::env::var_os("ProgramData") {
        dirs.push(PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    let users = PathBuf::from(r"C:\Users");
    if let Ok(entries) = std::fs::read_dir(&users) {
        for e in entries.flatten() {
            dirs.push(e.path().join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
        }
    }
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let lower = name.to_lowercase();
            let scripty = [".vbs", ".js", ".bat", ".cmd", ".ps1", ".hta", ".scr"].iter().any(|x| lower.ends_with(x));
            out.push(PersistenceEntry {
                kind: "Startup folder".into(),
                location: dir.display().to_string(),
                command: e.path().display().to_string(),
                name,
                suspicious: scripty,
                note: scripty.then(|| "Script launched at sign-in".into()),
            });
        }
    }
}

fn collect_tasks(root: &Path, dir: &Path, out: &mut Vec<PersistenceEntry>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let path = e.path();
        if path.is_dir() {
            collect_tasks(root, &path, out);
            continue;
        }
        let Ok(raw) = std::fs::read(&path) else { continue };
        let xml = decode_xml(&raw);
        let command = extract_tag(&xml, "Command").unwrap_or_default();
        if command.is_empty() {
            continue;
        }
        let args = extract_tag(&xml, "Arguments").unwrap_or_default();
        let full = if args.is_empty() { command } else { format!("{command} {args}") };
        let rel = path.strip_prefix(root).unwrap_or(&path).display().to_string();
        let microsoft = rel.starts_with("Microsoft");
        let suspicious = looks_suspicious(&full);
        if microsoft && !suspicious {
            continue;
        }
        let hidden = extract_tag(&xml, "Hidden").is_some_and(|h| h.eq_ignore_ascii_case("true"));
        out.push(PersistenceEntry {
            kind: "Scheduled task".into(),
            location: path.display().to_string(),
            name: rel,
            command: full,
            suspicious: suspicious || hidden,
            note: hidden.then(|| "Task is hidden".into()),
        });
    }
}

fn decode_xml(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let words: Vec<u16> = raw[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&words)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    }
}

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(
        xml[start..end]
            .replace("&quot;", "\"")
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .trim()
            .to_string(),
    )
}

fn collect_uninstall(key: &RegKey, source: &str, out: &mut Vec<InstalledPackage>) {
    for sub in key.enum_keys().flatten() {
        let Ok(app) = key.open_subkey(&sub) else { continue };
        let system_component: u32 = app.get_value("SystemComponent").unwrap_or(0);
        if system_component == 1 {
            continue;
        }
        let Ok(name) = app.get_value::<String, _>("DisplayName") else { continue };
        let version: String = app.get_value("DisplayVersion").unwrap_or_default();
        out.push(InstalledPackage { name, version, source: source.into() });
    }
}
