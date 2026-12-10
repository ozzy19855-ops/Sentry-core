pub mod canary;
pub mod config;
pub mod engine;
pub mod events;
pub mod exclusions;
pub mod guard;
pub mod host;
pub mod ipc_server;
pub mod net;
pub mod quarantine;
pub mod scanner;
pub mod selftest;
#[cfg(windows)]
pub mod service;

use std::sync::Arc;

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Runs the protection service until `shutdown` fires.
pub async fn run_service(shutdown: tokio::sync::watch::Receiver<bool>) -> anyhow::Result<()> {
    if !platform_os::is_elevated() {
        tracing::warn!("running without administrator/root privileges: most shields will be degraded");
    }
    let engine = tokio::task::spawn_blocking(|| engine::Engine::new(platform_os::current())).await??;
    engine.start_services().await;
    let result = ipc_server::serve(Arc::clone(&engine), shutdown).await;
    tokio::task::spawn_blocking(move || engine.shutdown()).await?;
    result
}

/// Small runtime: two async workers keep idle memory low; blocking work has its own pool.
pub fn build_runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(16)
        .thread_name("sentry-core")
        .enable_all()
        .build()?)
}
