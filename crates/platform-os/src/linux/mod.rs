mod firewall;
mod fsguard;
mod hardware;
mod process;
mod timezone;
mod tunnel;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use crate::{PlatformError, Result, VaultStorage};

pub use firewall::Firewall;
pub use fsguard::FsGuard;
pub use hardware::Hardware;
pub use process::Processes;
pub use timezone::TimeZone;
pub use tunnel::{bind_to_interface, Tunnel};

pub fn spawn_supervised(command: &mut Command) -> Result<Child> {
    unsafe {
        command.pre_exec(|| {
            nix::sys::prctl::set_pdeathsig(nix::sys::signal::Signal::SIGKILL).map_err(std::io::Error::from)
        });
    }
    command.spawn().map_err(|e| PlatformError::io("start sidecar", e))
}

pub struct Storage;

impl VaultStorage for Storage {
    fn data_dir(&self) -> PathBuf {
        std::env::var_os("SENTRY_CORE_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/lib/sentry-core"))
    }

    fn config_dir(&self) -> PathBuf {
        std::env::var_os("SENTRY_CORE_CONFIG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/etc/sentry-core"))
    }

    fn secure_path(&self, path: &Path) -> Result<()> {
        let mode = if path.is_dir() { 0o700 } else { 0o600 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| PlatformError::io(format!("chmod {}", path.display()), e))
    }

    fn lock_down(&self, path: &Path) -> Result<Option<u32>> {
        let meta = fs::symlink_metadata(path).map_err(|e| PlatformError::io(format!("stat {}", path.display()), e))?;
        let previous = meta.permissions().mode() & 0o7777;
        fs::set_permissions(path, fs::Permissions::from_mode(0o000))
            .map_err(|e| PlatformError::io(format!("chmod 000 {}", path.display()), e))?;
        Ok(Some(previous))
    }

    fn restore_mode(&self, path: &Path, mode: Option<u32>) -> Result<()> {
        let mode = mode.unwrap_or(0o644) & 0o0777;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| PlatformError::io(format!("chmod {}", path.display()), e))
    }

    fn default_watch_roots(&self) -> Vec<PathBuf> {
        let mut roots: Vec<PathBuf> = ["/tmp", "/dev/shm", "/var/tmp"].iter().map(PathBuf::from).collect();
        for home in user_homes() {
            for sub in ["Downloads", "Desktop", "Documents", "Pictures"] {
                let p = home.join(sub);
                if p.is_dir() {
                    roots.push(p);
                }
            }
        }
        roots.retain(|p| p.is_dir());
        roots
    }
}

/// Home directories of interactive users (UID >= 1000 with a real shell) plus root.
pub(crate) fn user_homes() -> Vec<PathBuf> {
    let mut homes = Vec::new();
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 7 {
                continue;
            }
            let uid: u32 = fields[2].parse().unwrap_or(0);
            let shell = fields[6];
            let interactive = !(shell.ends_with("nologin") || shell.ends_with("false"));
            if ((1000..60000).contains(&uid) && interactive) || uid == 0 {
                let home = PathBuf::from(fields[5]);
                if home.is_dir() && !homes.contains(&home) {
                    homes.push(home);
                }
            }
        }
    }
    homes
}

pub fn is_elevated() -> bool {
    nix::unistd::geteuid().is_root()
}

pub fn os_label() -> String {
    let pretty = fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim_matches('"').to_string())))
        .unwrap_or_else(|| "Linux".into());
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    format!("{pretty} ({})", kernel.trim())
}

pub fn tune_allocator() {
    #[cfg(target_env = "gnu")]
    // SAFETY: mallopt only adjusts allocator tunables; called before worker threads start.
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 128 * 1024);
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }
}

pub fn trim_memory() {
    #[cfg(target_env = "gnu")]
    // SAFETY: malloc_trim only releases free heap memory.
    unsafe {
        libc::malloc_trim(0);
    }
}

pub fn current_rss() -> u64 {
    let statm = fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let pages: u64 = statm.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    pages * page.max(4096) as u64
}

/// Iterates numeric entries of /proc.
pub(crate) fn proc_pids() -> impl Iterator<Item = u32> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()))
}

pub(crate) fn process_name(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| format!("pid {pid}"))
}

pub(crate) fn process_exe(pid: u32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/exe")).ok()
}
