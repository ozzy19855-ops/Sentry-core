use std::time::Duration;

use crate::{read_frame, write_frame, FrameError, Request, Response};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("protection service is not running or not reachable: {0}")]
    Unavailable(std::io::Error),
    #[error("request timed out")]
    Timeout,
    #[error(transparent)]
    Frame(#[from] FrameError),
}

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Sends a single request to the local protection service and waits for its reply.
pub async fn call(request: &Request) -> Result<Response, ClientError> {
    call_with_timeout(request, DEFAULT_TIMEOUT).await
}

pub async fn call_with_timeout(request: &Request, timeout: Duration) -> Result<Response, ClientError> {
    let fut = async {
        let mut stream = connect().await?;
        write_frame(&mut stream, request).await?;
        let response: Response = read_frame(&mut stream).await?;
        Ok::<_, ClientError>(response)
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| ClientError::Timeout)?
}

#[cfg(unix)]
async fn connect() -> Result<tokio::net::UnixStream, ClientError> {
    tokio::net::UnixStream::connect(crate::SOCKET_PATH).await.map_err(ClientError::Unavailable)
}

#[cfg(windows)]
async fn connect() -> Result<tokio::net::windows::named_pipe::NamedPipeClient, ClientError> {
    use tokio::net::windows::named_pipe::ClientOptions;
    const ERROR_PIPE_BUSY: i32 = 231;

    let mut attempts = 0;
    loop {
        match ClientOptions::new().open(crate::PIPE_NAME) {
            Ok(client) => return Ok(client),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 20 => {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(ClientError::Unavailable(e)),
        }
    }
}
