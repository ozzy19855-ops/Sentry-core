//! User-session tools: the zero-knowledge vault, password generator, file shredder,
//! per-user privacy cleaner and clipboard heuristics. These run unprivileged inside the
//! desktop app, so they only ever touch the signed-in user's own data.

pub mod cleaner;
pub mod clipboard;
pub mod generator;
pub mod shred;
pub mod vault;
