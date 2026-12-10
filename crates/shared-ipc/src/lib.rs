mod codec;
mod protocol;

pub mod client;

pub use codec::{read_frame, write_frame, FrameError, MAX_FRAME_LEN};
pub use protocol::*;

#[cfg(windows)]
pub const PIPE_NAME: &str = r"\\.\pipe\sentry-core";

#[cfg(unix)]
pub const SOCKET_PATH: &str = "/run/sentry-core.sock";

pub const SOCKET_GROUP: &str = "sentry";
