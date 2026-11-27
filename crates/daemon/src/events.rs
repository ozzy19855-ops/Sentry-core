use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use shared_ipc::{Event, EventCategory, Severity};

const CAPACITY: usize = 1000;

/// Bounded in-memory event journal; every event is also written to the service log.
pub struct EventLog {
    events: Mutex<VecDeque<Event>>,
    seq: AtomicU64,
    threats: AtomicU64,
}

pub struct NewEvent<'a> {
    pub severity: Severity,
    pub category: EventCategory,
    pub title: &'a str,
    pub detail: String,
    pub path: Option<String>,
    pub pid: Option<u32>,
    pub action: Option<String>,
}

impl Default for EventLog {
    fn default() -> Self {
        Self { events: Mutex::new(VecDeque::with_capacity(64)), seq: AtomicU64::new(0), threats: AtomicU64::new(0) }
    }
}

impl EventLog {
    pub fn push(&self, e: NewEvent<'_>) -> u64 {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        if e.severity == Severity::Critical {
            self.threats.fetch_add(1, Ordering::Relaxed);
        }
        match e.severity {
            Severity::Critical => {
                tracing::error!(category = ?e.category, path = ?e.path, pid = ?e.pid, "{}: {}", e.title, e.detail)
            }
            Severity::Warning => {
                tracing::warn!(category = ?e.category, path = ?e.path, pid = ?e.pid, "{}: {}", e.title, e.detail)
            }
            Severity::Info => tracing::info!(category = ?e.category, "{}: {}", e.title, e.detail),
        }
        let event = Event {
            seq,
            ts: crate::now_secs(),
            severity: e.severity,
            category: e.category,
            title: e.title.to_string(),
            detail: e.detail,
            path: e.path,
            pid: e.pid,
            action: e.action,
        };
        if let Ok(mut q) = self.events.lock() {
            if q.len() >= CAPACITY {
                q.pop_front();
            }
            q.push_back(event);
        }
        seq
    }

    pub fn info(&self, category: EventCategory, title: &str, detail: impl Into<String>) {
        self.push(NewEvent {
            severity: Severity::Info,
            category,
            title,
            detail: detail.into(),
            path: None,
            pid: None,
            action: None,
        });
    }

    pub fn warn(&self, category: EventCategory, title: &str, detail: impl Into<String>) {
        self.push(NewEvent {
            severity: Severity::Warning,
            category,
            title,
            detail: detail.into(),
            path: None,
            pid: None,
            action: None,
        });
    }

    pub fn since(&self, seq: u64, limit: u32) -> (Vec<Event>, u64) {
        let latest = self.seq.load(Ordering::SeqCst);
        let events = self
            .events
            .lock()
            .map(|q| {
                let mut v: Vec<Event> = q.iter().filter(|e| e.seq > seq).cloned().collect();
                let limit = limit.clamp(1, CAPACITY as u32) as usize;
                if v.len() > limit {
                    v.drain(..v.len() - limit);
                }
                v
            })
            .unwrap_or_default();
        (events, latest)
    }

    pub fn threats(&self) -> u64 {
        self.threats.load(Ordering::Relaxed)
    }
}
