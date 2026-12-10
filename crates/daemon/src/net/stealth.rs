use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context};
use platform_os::{RouteState, VpnTunnel};

use super::vless::TUN_ADDRESS_V4;
use super::{Link, FWMARK, INTERFACE};

const CORE_NAME: &str = if cfg!(windows) { "xray.exe" } else { "xray" };
const LOG_LINES: usize = 20;
const READY_TIMEOUT: Duration = Duration::from_secs(15);
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

type Log = Arc<Mutex<VecDeque<String>>>;

pub fn locate_core() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SENTRY_XRAY_PATH").map(PathBuf::from) {
        return path.is_file().then_some(path);
    }
    let beside = std::env::current_exe().ok().and_then(|exe| exe.parent().map(|dir| dir.join(CORE_NAME)));
    let system: &[&str] = if cfg!(target_os = "linux") {
        &["/usr/lib/sentry-core/xray", "/usr/local/lib/sentry-core/xray", "/usr/local/bin/xray", "/usr/bin/xray"]
    } else {
        &[]
    };
    beside.into_iter().chain(system.iter().map(PathBuf::from)).find(|p| p.is_file())
}

fn command(core: &Path, extra: &[&str]) -> Command {
    let mut command = Command::new(core);
    command.arg("run").args(extra).args(["-config=stdin:", "-format=json"]);
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(dir) = core.parent() {
        command.current_dir(dir);
    }
    command
}

fn collect(stream: impl Read + Send + 'static, log: Log) -> Option<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("xray-log".into())
        .spawn(move || {
            for line in BufReader::new(stream).split(b'\n').map_while(Result::ok) {
                let line = String::from_utf8_lossy(&line).trim().to_string();
                if line.is_empty() {
                    continue;
                }
                tracing::debug!(target: "xray", "{line}");
                if let Ok(mut log) = log.lock() {
                    if log.len() >= LOG_LINES {
                        log.pop_front();
                    }
                    log.push_back(line);
                }
            }
        })
        .ok()
}

fn launch(command: &mut Command, config: &str, log: &Log) -> anyhow::Result<(Child, Vec<JoinHandle<()>>)> {
    let mut child = platform_os::spawn_supervised(command)?;
    let mut readers = Vec::new();
    readers.extend(child.stdout.take().and_then(|s| collect(s, log.clone())));
    readers.extend(child.stderr.take().and_then(|s| collect(s, log.clone())));
    let written = child.stdin.take().map(|mut stdin| stdin.write_all(config.as_bytes()));
    if !matches!(written, Some(Ok(()))) {
        let _ = child.kill();
        let _ = child.wait();
        bail!("xray-core did not accept its configuration: {}", tail(log));
    }
    Ok((child, readers))
}

fn tail(log: &Log) -> String {
    log.lock().map(|l| l.iter().rev().take(3).rev().cloned().collect::<Vec<_>>().join(" | ")).unwrap_or_default()
}

pub fn validate(core: &Path, config: &str) -> anyhow::Result<()> {
    let log = Log::default();
    let (mut child, readers) = launch(&mut command(core, &["-test"]), config, &log)?;
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().context("wait for xray-core")? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("xray-core did not finish checking the profile");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    for reader in readers {
        let _ = reader.join();
    }
    if status.success() {
        Ok(())
    } else {
        Err(anyhow!("xray-core rejected the profile: {}", tail(&log)))
    }
}

pub struct StealthLink {
    stop: Arc<AtomicBool>,
    fault: Arc<Mutex<Option<String>>>,
    supervisor: Option<JoinHandle<()>>,
    tunnel: Arc<dyn VpnTunnel>,
    routes: RouteState,
    baseline: (u64, u64),
}

impl StealthLink {
    fn stop(&mut self) {
        self.tunnel.remove_routes(&self.routes);
        self.stop.store(true, Ordering::SeqCst);
        if let Some(supervisor) = self.supervisor.take() {
            let _ = supervisor.join();
        }
    }

    fn wait_for_interface(&self) -> anyhow::Result<()> {
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            if let Some(fault) = self.fault() {
                bail!(fault);
            }
            if self.tunnel.interface_bytes(INTERFACE).is_some() && UdpSocket::bind((TUN_ADDRESS_V4, 0)).is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("xray-core did not bring up {INTERFACE}");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Link for StealthLink {
    fn interface(&self) -> &str {
        INTERFACE
    }

    fn traffic(&self) -> (u64, u64) {
        let (rx, tx) = self.tunnel.interface_bytes(INTERFACE).unwrap_or(self.baseline);
        (rx.saturating_sub(self.baseline.0), tx.saturating_sub(self.baseline.1))
    }

    fn handshake_secs(&self) -> Option<u64> {
        None
    }

    fn established(&self) -> bool {
        true
    }

    fn fault(&self) -> Option<String> {
        self.fault.lock().ok().and_then(|f| f.clone())
    }

    fn stall(&self) -> Option<String> {
        None
    }

    fn shutdown(mut self: Box<Self>) {
        self.stop();
    }
}

pub fn start(
    tunnel: Arc<dyn VpnTunnel>,
    core: PathBuf,
    config: String,
    server: SocketAddr,
) -> anyhow::Result<StealthLink> {
    let stop = Arc::new(AtomicBool::new(false));
    let fault = Arc::new(Mutex::new(None));
    let (started_tx, started_rx) = mpsc::channel();

    let supervisor = {
        let (stop, fault) = (stop.clone(), fault.clone());
        std::thread::Builder::new().name("xray-supervisor".into()).spawn(move || {
            let log = Log::default();
            let (mut child, readers) = match launch(&mut command(&core, &[]), &config, &log) {
                Ok(started) => {
                    let _ = started_tx.send(Ok(()));
                    started
                }
                Err(e) => {
                    let _ = started_tx.send(Err(e));
                    return;
                }
            };
            while !stop.load(Ordering::Relaxed) {
                match child.try_wait() {
                    Ok(None) => std::thread::sleep(Duration::from_millis(200)),
                    outcome => {
                        for reader in readers {
                            let _ = reader.join();
                        }
                        let reason = match outcome {
                            Ok(Some(status)) => status.to_string(),
                            _ => "state unknown".to_string(),
                        };
                        let message = format!("xray-core stopped ({reason}): {}", tail(&log));
                        tracing::error!("{message}");
                        if let Ok(mut slot) = fault.lock() {
                            *slot = Some(message);
                        }
                        let _ = child.kill();
                        let _ = child.wait();
                        return;
                    }
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        })?
    };

    let mut link = StealthLink {
        stop,
        fault,
        supervisor: Some(supervisor),
        tunnel,
        routes: RouteState::default(),
        baseline: (0, 0),
    };
    let ready = started_rx
        .recv()
        .map_err(|_| anyhow!("xray-core supervisor exited early"))
        .and_then(|started| started)
        .and_then(|()| link.wait_for_interface())
        .and_then(|()| Ok(link.tunnel.install_routes(INTERFACE, server, FWMARK)?));
    match ready {
        Ok(routes) => {
            link.routes = routes;
            link.baseline = link.tunnel.interface_bytes(INTERFACE).unwrap_or_default();
            Ok(link)
        }
        Err(e) => {
            link.stop();
            Err(e)
        }
    }
}
