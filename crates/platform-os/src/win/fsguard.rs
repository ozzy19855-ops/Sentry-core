//! Real-time file system guard for Windows built on `ReadDirectoryChangesW` (via `notify`).
//!
//! User-mode Windows cannot veto a process launch without a kernel minifilter, so binaries
//! are scanned the moment they are written or renamed into a watched folder; canary
//! attribution is resolved by the engine from per-process write activity.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use std::sync::Arc;

use notify::event::ModifyKind;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use crate::{ExecGate, FileGuard, FsEvent, FsEventKind, GuardCapabilities, PlatformError, Result, WatchSpec};

#[derive(Default)]
pub struct FsGuard {
    watcher: Option<RecommendedWatcher>,
}

impl FileGuard for FsGuard {
    fn start(
        &mut self,
        spec: WatchSpec,
        sink: SyncSender<FsEvent>,
        _gate: Option<Arc<dyn ExecGate>>,
    ) -> Result<GuardCapabilities> {
        self.stop();
        let canaries: HashSet<PathBuf> = spec.canaries.iter().cloned().collect();

        let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            let Ok(event) = res else { return };
            let kind = match event.kind {
                EventKind::Create(_) => FsEventKind::Created,
                EventKind::Modify(ModifyKind::Name(_)) => FsEventKind::Renamed,
                EventKind::Modify(_) => FsEventKind::Written,
                EventKind::Remove(_) => FsEventKind::Removed,
                _ => return,
            };
            for path in event.paths {
                let kind = if canaries.contains(&path) { FsEventKind::CanaryTouched } else { kind };
                if sink.try_send(FsEvent { kind, path, pid: None }).is_err() {
                    tracing::debug!("file event queue full; dropping event");
                }
            }
        })
        .map_err(|e| PlatformError::Os(format!("create directory watcher: {e}")))?;

        let mut watched = 0;
        for root in &spec.roots {
            match watcher.watch(root, RecursiveMode::Recursive) {
                Ok(()) => watched += 1,
                Err(e) => tracing::warn!("watch {} failed: {e}", root.display()),
            }
        }
        // Canaries outside every watched root still need a (non-recursive) parent watch.
        for canary in &spec.canaries {
            if spec.roots.iter().any(|r| canary.starts_with(r)) {
                continue;
            }
            if let Some(parent) = canary.parent() {
                if let Err(e) = watcher.watch(parent, RecursiveMode::NonRecursive) {
                    tracing::warn!("watch canary folder {} failed: {e}", parent.display());
                }
            }
        }
        tracing::info!(roots = watched, "file guard armed");
        self.watcher = Some(watcher);
        Ok(GuardCapabilities { pre_exec_blocking: false, canary_pid_attribution: false })
    }

    fn stop(&mut self) {
        self.watcher = None;
    }
}
