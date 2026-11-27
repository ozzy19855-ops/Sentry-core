use std::path::PathBuf;
use std::process::ExitCode;

use sentry_core::{engine, selftest};
use shared_ipc::{Request, Response};
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
sentry-core — endpoint protection service

USAGE:
    sentry-core run                     Run the protection service in the foreground
    sentry-core service <install|uninstall|run>
                                        Manage the Windows service (Windows only)
    sentry-core scan <path>             Scan a file or folder with the installed signatures
    sentry-core status                  Query the running service
    sentry-core selftest                Run the end-to-end self-test harness
    sentry-core version";

fn init_logging(file: Option<PathBuf>) {
    let filter = EnvFilter::try_from_env("SENTRY_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_target(false);
    match file.and_then(|p| {
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        std::fs::OpenOptions::new().create(true).append(true).open(p).ok()
    }) {
        Some(f) => builder.with_ansi(false).with_writer(std::sync::Mutex::new(f)).init(),
        None => builder.init(),
    }
}

fn main() -> ExitCode {
    platform_os::tune_allocator();
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let result = match cmd {
        "run" => {
            init_logging(None);
            run_foreground()
        }
        "service" => service(args.get(2).map(String::as_str)),
        "scan" => {
            init_logging(None);
            match args.get(2) {
                Some(p) => scan(PathBuf::from(p)),
                None => Err(anyhow::anyhow!("usage: sentry-core scan <path>")),
            }
        }
        "status" => status(),
        "selftest" => {
            init_logging(None);
            let report = selftest::run();
            return if report.failed() { ExitCode::FAILURE } else { ExitCode::SUCCESS };
        }
        "yara-worker" => match args.get(2) {
            Some(dir) => sentry_core::scanner::yara::worker_main(std::path::Path::new(dir)),
            None => Err(anyhow::anyhow!("missing rules directory")),
        },
        "selftest-writer" => match args.get(2) {
            Some(p) => selftest::writer(std::path::Path::new(p)),
            None => Err(anyhow::anyhow!("missing target")),
        },
        "version" | "--version" | "-V" => {
            println!("sentry-core {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            println!("{USAGE}");
            return if cmd.is_empty() || cmd == "help" || cmd == "--help" {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run_foreground() -> anyhow::Result<()> {
    let rt = sentry_core::build_runtime()?;
    rt.block_on(async {
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            wait_for_signal().await;
            let _ = tx.send(true);
        });
        sentry_core::run_service(rx).await
    })
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(windows)]
async fn wait_for_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(windows)]
fn service(sub: Option<&str>) -> anyhow::Result<()> {
    use sentry_core::service;
    match sub {
        Some("install") => service::install(),
        Some("uninstall") => service::uninstall(),
        Some("run") => {
            let storage = platform_os::current().storage;
            init_logging(Some(storage.data_dir().join("logs").join("sentry-core.log")));
            service::dispatch()
        }
        _ => Err(anyhow::anyhow!("usage: sentry-core service <install|uninstall|run>")),
    }
}

#[cfg(not(windows))]
fn service(_sub: Option<&str>) -> anyhow::Result<()> {
    Err(anyhow::anyhow!("on Linux the service is managed by systemd: systemctl enable --now sentry-core"))
}

fn scan(path: PathBuf) -> anyhow::Result<()> {
    let platform = platform_os::current();
    let paths = engine::Paths::new(platform.storage.as_ref());
    let cfg = sentry_core::config::ConfigStore::load(paths.config_file.clone()).get();
    let scanner = engine::load_scanner(&paths, &cfg);
    let exclusions = sentry_core::exclusions::Exclusions::new(&cfg.exclusions, &[]);
    println!("signatures: {}  yara rules: {}", scanner.signature_count(), scanner.rule_count());
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let report = if path.is_dir() {
        scanner.scan_tree(&path, &exclusions, &cancel)
    } else {
        let started = std::time::Instant::now();
        let v = scanner.scan_path(&path)?;
        shared_ipc::ScanReport {
            files_scanned: 1,
            bytes_scanned: 0,
            skipped: 0,
            detections: v
                .filter(|v| v.is_suspicious())
                .map(|v| shared_ipc::Detection {
                    path: path.display().to_string(),
                    sha256: v.sha256,
                    score: v.score,
                    findings: v.findings,
                    action: "reported".into(),
                })
                .into_iter()
                .collect(),
            elapsed_ms: started.elapsed().as_millis() as u64,
        }
    };
    for d in &report.detections {
        println!("[score {:>3}] {}\n            {}", d.score, d.path, engine::describe(&d.findings));
    }
    println!(
        "{} files scanned, {} skipped, {} detections in {} ms",
        report.files_scanned,
        report.skipped,
        report.detections.len(),
        report.elapsed_ms
    );
    if report.detections.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!("threats found"))
    }
}

fn status() -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    match rt.block_on(shared_ipc::client::call(&Request::Status))? {
        Response::Status(s) => {
            println!("{}", serde_json::to_string_pretty(&s)?);
            Ok(())
        }
        Response::Error { message } => Err(anyhow::anyhow!(message)),
        other => Err(anyhow::anyhow!("unexpected response: {other:?}")),
    }
}
