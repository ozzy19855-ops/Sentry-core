mod firewall;
mod fsguard;
mod hardware;
mod process;
mod timezone;
mod tunnel;

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::OnceLock;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, TokenElevation, ACL, DACL_SECURITY_INFORMATION,
    OBJECT_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_ELEVATION,
    TOKEN_QUERY,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::{PlatformError, Result, VaultStorage};

pub use firewall::Firewall;
pub use fsguard::FsGuard;
pub use hardware::Hardware;
pub use process::Processes;
pub use timezone::TimeZone;
pub use tunnel::{bind_to_interface, Tunnel};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn create_kill_on_close_job() -> Option<usize> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    unsafe {
        let job = CreateJobObjectW(None, PCWSTR::null()).ok()?;
        let configured = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if configured.is_err() {
            let _ = CloseHandle(job);
            return None;
        }
        Some(job.0 as usize)
    }
}

pub fn spawn_supervised(command: &mut Command) -> Result<Child> {
    static JOB: OnceLock<Option<usize>> = OnceLock::new();
    let job = JOB
        .get_or_init(create_kill_on_close_job)
        .ok_or_else(|| PlatformError::Os("create supervision job object".into()))?;
    let mut child =
        command.creation_flags(CREATE_NO_WINDOW).spawn().map_err(|e| PlatformError::io("start sidecar", e))?;
    let assigned =
        unsafe { AssignProcessToJobObject(HANDLE(job as *mut c_void), HANDLE(child.as_raw_handle() as *mut c_void)) };
    if let Err(e) = assigned {
        let _ = child.kill();
        let _ = child.wait();
        return Err(PlatformError::Os(format!("supervise sidecar: {e}")));
    }
    Ok(child)
}

/// SYSTEM and Administrators only, inherited by children.
const SDDL_SERVICE_ONLY: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// SYSTEM and Administrators only, no inheritance: strips every standard user's access to a
/// detected file in place while the elevated service can still read it into the vault.
const SDDL_LOCKED: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn wide_path(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

fn program_data() -> PathBuf {
    std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

fn apply_sddl(path: &Path, sddl: &str) -> Result<()> {
    let sddl_w = wide(sddl);
    let path_w = wide_path(path);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: all pointers reference live, NUL-terminated buffers; `sd` is freed with LocalFree.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl_w.as_ptr()), SDDL_REVISION_1, &mut sd, None)
            .map_err(|e| PlatformError::Os(format!("parse SDDL: {e}")))?;
        let mut present = windows::core::BOOL(0);
        let mut defaulted = windows::core::BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let result = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted)
            .map_err(|e| PlatformError::Os(format!("read DACL: {e}")))
            .and_then(|_| {
                let info =
                    OBJECT_SECURITY_INFORMATION(DACL_SECURITY_INFORMATION.0 | PROTECTED_DACL_SECURITY_INFORMATION.0);
                let err =
                    SetNamedSecurityInfoW(PCWSTR(path_w.as_ptr()), SE_FILE_OBJECT, info, None, None, Some(dacl), None);
                if err.0 == 0 {
                    Ok(())
                } else {
                    Err(PlatformError::Os(format!("SetNamedSecurityInfoW({}): error {}", path.display(), err.0)))
                }
            });
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        result
    }
}

pub struct Storage;

impl VaultStorage for Storage {
    fn data_dir(&self) -> PathBuf {
        std::env::var_os("SENTRY_CORE_DATA_DIR").map(PathBuf::from).unwrap_or_else(|| program_data().join("SentryCore"))
    }

    fn config_dir(&self) -> PathBuf {
        std::env::var_os("SENTRY_CORE_CONFIG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| program_data().join("SentryCore").join("config"))
    }

    fn secure_path(&self, path: &Path) -> Result<()> {
        apply_sddl(path, SDDL_SERVICE_ONLY)
    }

    fn lock_down(&self, path: &Path) -> Result<Option<u32>> {
        apply_sddl(path, SDDL_LOCKED)?;
        Ok(None)
    }

    fn restore_mode(&self, _path: &Path, _mode: Option<u32>) -> Result<()> {
        // Restored files are re-created in place and inherit the parent folder's ACL.
        Ok(())
    }

    fn default_watch_roots(&self) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        if let Some(windir) = std::env::var_os("SystemRoot") {
            roots.push(PathBuf::from(windir).join("Temp"));
        }
        let users = std::env::var_os("SystemDrive")
            .map(|d| PathBuf::from(format!("{}\\Users", d.to_string_lossy())))
            .unwrap_or_else(|| PathBuf::from(r"C:\Users"));
        if let Ok(entries) = std::fs::read_dir(&users) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_lowercase();
                if matches!(name.as_str(), "public" | "default" | "default user" | "all users") {
                    continue;
                }
                let home = entry.path();
                for sub in ["Downloads", "Desktop", "Documents", "Pictures", r"AppData\Local\Temp", r"AppData\Roaming"]
                {
                    let p = home.join(sub);
                    if p.is_dir() {
                        roots.push(p);
                    }
                }
            }
        }
        roots
    }
}

pub fn is_elevated() -> bool {
    // SAFETY: token handle is closed before returning; output buffer is correctly sized.
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

pub fn os_label() -> String {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
    match key {
        Ok(k) => {
            let product: String = k.get_value("ProductName").unwrap_or_else(|_| "Windows".into());
            let build: String = k.get_value("CurrentBuild").unwrap_or_default();
            let display: String = k.get_value("DisplayVersion").unwrap_or_default();
            // Windows 11 still reports "Windows 10" in ProductName; the build number disambiguates.
            let product = match build.parse::<u32>() {
                Ok(b) if b >= 22000 => product.replace("Windows 10", "Windows 11"),
                _ => product,
            };
            format!("{product} {display} (build {build})")
        }
        Err(_) => "Windows".into(),
    }
}

pub fn tune_allocator() {
    // The Windows heap already decommits large freed blocks.
}

pub fn trim_memory() {
    // SAFETY: trims the working set of the current process only.
    unsafe {
        let _ = windows::Win32::System::ProcessStatus::EmptyWorkingSet(GetCurrentProcess());
    }
}

pub fn current_rss() -> u64 {
    let mut counters = PROCESS_MEMORY_COUNTERS::default();
    // SAFETY: counters is a valid, correctly sized output buffer.
    let ok = unsafe {
        GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32)
            .is_ok()
    };
    if ok {
        counters.WorkingSetSize as u64
    } else {
        0
    }
}

/// Security descriptor for the service's named pipe: full control for SYSTEM and
/// Administrators, read/write for interactively logged-on users (the desktop app).
pub struct PipeSecurity {
    attrs: windows::Win32::Security::SECURITY_ATTRIBUTES,
    sd: PSECURITY_DESCRIPTOR,
}

// SAFETY: the descriptor is immutable after construction and freed exactly once.
unsafe impl Send for PipeSecurity {}
unsafe impl Sync for PipeSecurity {}

impl PipeSecurity {
    pub fn new() -> Result<Box<Self>> {
        let sddl = wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: sddl is NUL-terminated; sd is released in Drop.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl.as_ptr()), SDDL_REVISION_1, &mut sd, None)
                .map_err(|e| PlatformError::Os(format!("pipe SDDL: {e}")))?;
        }
        let attrs = windows::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: windows::core::BOOL(0),
        };
        Ok(Box::new(Self { attrs, sd }))
    }

    /// Pointer suitable for `ServerOptions::create_with_security_attributes_raw`.
    pub fn as_ptr(&mut self) -> *mut c_void {
        &mut self.attrs as *mut _ as *mut c_void
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.sd.0)));
        }
    }
}
