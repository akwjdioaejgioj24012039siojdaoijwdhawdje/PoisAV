//! Runs [`Keeper`] on its own thread: taking a snapshot can take several seconds, and
//! must not delay the decoy trap.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use poisav_recovery::keeper::{Keeper, KeeperOptions, Notice};
use poisav_recovery::Snapshots;
use serde::{Deserialize, Serialize};

use crate::events::{Event, EventId};
use crate::pipeline::now_ms;

/// The list of PoisAV's snapshots, in the data folder.
pub const SNAPSHOTS_FILE: &str = "snapshots.json";

/// Time between two looks at the snapshots.
const EVERY: Duration = Duration::from_secs(300);

/// Damage begins before it is noticed. The snapshot kept for recovery is at least this
/// much older than the incident.
const BEFORE_INCIDENT_MS: u64 = 10 * 60 * 1000;

/// What `poisav status` says about snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotStatus {
    /// How many PoisAV keeps now.
    pub kept: usize,
    /// When the oldest was taken (Unix ms).
    pub oldest_unix_ms: Option<u64>,
    /// When the newest was taken (Unix ms).
    pub newest_unix_ms: Option<u64>,
}

/// The thread. Ends when this is dropped.
#[derive(Debug)]
pub struct SnapshotThread {
    attacks: Mutex<Sender<u64>>,
    status: Arc<Mutex<SnapshotStatus>>,
}

impl SnapshotThread {
    /// Starts it. `report` gets everything an administrator should know.
    pub fn start<S: Snapshots + Send + 'static>(
        snapshots: S,
        options: KeeperOptions,
        file: PathBuf,
        report: impl Fn(Notice) + Send + 'static,
    ) -> std::io::Result<SnapshotThread> {
        let (attacks, incidents) = std::sync::mpsc::channel();
        let status = Arc::new(Mutex::new(SnapshotStatus::default()));
        let shared = status.clone();
        std::thread::Builder::new()
            .name("poisav-snapshots".into())
            .spawn(move || {
                let (keeper, notice) = Keeper::new(snapshots, options, file);
                notice.into_iter().for_each(&report);
                run(keeper, &incidents, &shared, &report);
            })?;
        Ok(SnapshotThread {
            attacks: Mutex::new(attacks),
            status,
        })
    }

    /// Keeps the snapshot from before this incident for longer.
    pub fn incident(&self, unix_ms: u64) {
        if let Ok(tx) = self.attacks.lock() {
            let _ = tx.send(unix_ms.saturating_sub(BEFORE_INCIDENT_MS));
        }
    }

    /// The current state.
    pub fn status(&self) -> SnapshotStatus {
        self.status.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

fn run<S: Snapshots>(
    mut keeper: Keeper<S>,
    incidents: &Receiver<u64>,
    status: &Mutex<SnapshotStatus>,
    report: &impl Fn(Notice),
) {
    loop {
        // Before the tick, so that it doesn't delete what an incident needs.
        incidents.try_iter().for_each(|t| keeper.attack(t));
        keeper.tick(now_ms()).into_iter().for_each(report);
        if let Ok(mut s) = status.lock() {
            let times = || keeper.taken().iter().map(|t| t.unix_ms);
            *s = SnapshotStatus {
                kept: times().count(),
                oldest_unix_ms: times().min(),
                newest_unix_ms: times().max(),
            };
        }
        let next = std::time::Instant::now() + EVERY;
        loop {
            match incidents.recv_timeout(next.saturating_duration_since(std::time::Instant::now()))
            {
                Ok(t) => keeper.attack(t),
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}

/// The event for a notice, if it deserves one.
pub fn event(notice: &Notice) -> Option<Event> {
    match notice {
        Notice::Took(_) => None,
        Notice::Vanished { drive, count } => Some(
            Event::new(
                EventId::SnapshotsDeleted,
                format!(
                    "{count} snapshots that PoisAV keeps of {} were deleted. Ransomware does this so that files can't be recovered. Windows also does it when the space for snapshots is full.",
                    drive.display()
                ),
            )
            .field("drive", drive)
            .field("count", count),
        ),
        Notice::Problem(text) => Some(Event::new(EventId::ServiceProblem, text.clone())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use poisav_recovery::Snapshot;
    use std::path::Path;

    struct One;

    impl Snapshots for One {
        fn list(&self) -> Result<Vec<Snapshot>, String> {
            Ok(Vec::new())
        }
        fn create(&self, _: &Path) -> Result<String, String> {
            Ok("{1}".into())
        }
        fn delete(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn free_percent(&self, _: &Path) -> Result<u8, String> {
            Ok(50)
        }
    }

    #[test]
    fn takes_a_snapshot_at_start_and_ends_with_its_owner() {
        let dir = tempfile::tempdir().unwrap();
        let options = KeeperOptions {
            drives: vec![r"C:\".into()],
            every: Duration::from_secs(3600),
            kept: 4,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = SnapshotThread::start(One, options, dir.path().join("s.json"), move |n| {
            tx.send(n).unwrap();
        })
        .unwrap();
        let wait = Duration::from_secs(10);
        assert_eq!(rx.recv_timeout(wait), Ok(Notice::Took(r"C:\".into())));
        let start = std::time::Instant::now();
        while thread.status().kept == 0 && start.elapsed() < wait {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(thread.status().kept, 1);
        thread.incident(now_ms());
        drop(thread);
        assert_eq!(
            rx.recv_timeout(wait),
            Err(RecvTimeoutError::Disconnected),
            "the thread ended"
        );
    }

    #[test]
    fn only_what_matters_becomes_an_event() {
        let drive = PathBuf::from(r"C:\");
        assert_eq!(event(&Notice::Took(drive.clone())), None);
        let gone = event(&Notice::Vanished { drive, count: 3 }).unwrap();
        assert_eq!(gone.id.code(), 2300);
        assert!(gone.message.starts_with("3 snapshots"));
    }
}
