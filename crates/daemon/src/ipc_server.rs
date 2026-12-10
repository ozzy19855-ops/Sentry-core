//! Local IPC endpoint: a Unix socket (`/run/sentry-core.sock`, root:sentry 0660) on Linux,
//! an ACL-restricted named pipe on Windows. One length-prefixed JSON request per frame.

use std::sync::Arc;

use shared_ipc::{read_frame, write_frame, FrameError, Request, Response};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

use crate::engine::Engine;

async fn serve_connection<S>(engine: Arc<Engine>, mut stream: S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let request: Request = match read_frame(&mut stream).await {
            Ok(r) => r,
            Err(FrameError::Closed) => return,
            Err(e) => {
                let _ = write_frame(&mut stream, &Response::error(format!("bad request: {e}"))).await;
                return;
            }
        };
        let response = engine.handle(request).await;
        if write_frame(&mut stream, &response).await.is_err() {
            return;
        }
    }
}

#[cfg(unix)]
pub async fn serve(engine: Arc<Engine>, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    let path = std::path::Path::new(shared_ipc::SOCKET_PATH);
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    match nix::unistd::Group::from_name(shared_ipc::SOCKET_GROUP) {
        Ok(Some(group)) => {
            if let Err(e) = nix::unistd::chown(path, None, Some(group.gid)) {
                tracing::warn!("could not assign socket to group {}: {e}", shared_ipc::SOCKET_GROUP);
            }
        }
        _ => tracing::warn!(
            "group '{}' does not exist; only root can reach the service (run install.sh to create it)",
            shared_ipc::SOCKET_GROUP
        ),
    }
    tracing::info!("IPC listening on {}", path.display());

    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    if let Ok(cred) = stream.peer_cred() {
                        tracing::debug!(uid = cred.uid(), pid = ?cred.pid(), "IPC client connected");
                    }
                    tokio::spawn(serve_connection(engine.clone(), stream));
                }
                Err(e) => tracing::warn!("IPC accept failed: {e}"),
            },
            _ = shutdown.changed() => break,
        }
    }
    let _ = std::fs::remove_file(path);
    Ok(())
}

#[cfg(windows)]
pub async fn serve(engine: Arc<Engine>, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut security = platform_os::PipeSecurity::new()?;
    let create = |first: bool, security: &mut platform_os::PipeSecurity| {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first).reject_remote_clients(true);
        // SAFETY: the security attributes live in `security`, which outlives every pipe instance.
        unsafe { opts.create_with_security_attributes_raw(shared_ipc::PIPE_NAME, security.as_ptr()) }
    };
    let mut server = create(true, &mut security)?;
    tracing::info!("IPC listening on {}", shared_ipc::PIPE_NAME);
    loop {
        tokio::select! {
            connected = server.connect() => {
                if let Err(e) = connected {
                    tracing::warn!("IPC connect failed: {e}");
                    continue;
                }
                let next = create(false, &mut security)?;
                let client = std::mem::replace(&mut server, next);
                tokio::spawn(serve_connection(engine.clone(), client));
            }
            _ = shutdown.changed() => break,
        }
    }
    Ok(())
}
