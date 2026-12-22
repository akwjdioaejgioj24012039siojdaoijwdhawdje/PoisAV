//! Takes a snapshot every few hours and deletes the old ones.
//!
//! Only snapshots PoisAV took are ever deleted. After an attack, the last snapshot
//! from before it is kept for a week, so it isn't replaced by newer ones that already
//! contain the damage.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::Snapshots;

/// How long the snapshot from before an attack is kept.
pub const KEEP_AFTER_ATTACK: Duration = Duration::from_secs(7 * 24 * 3600);
/// No snapshot is taken with less free space than this (percent).
pub const MIN_FREE_PERCENT: u8 = 10;
/// Attacks closer together than this count as one.
const SAME_ATTACK_MS: u64 = 60_000;
/// Most attacks remembered. Later ones within the week share the last one's snapshot.
const MAX_ATTACKS: usize = 16;

/// What to keep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeeperOptions {
    /// Roots of the drives, such as `C:\`.
    pub drives: Vec<PathBuf>,
    /// Time between two snapshots of a drive.
    pub every: Duration,
    /// Snapshots kept per drive, besides those from before an attack.
    pub kept: usize,
}

/// A snapshot PoisAV took.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Taken {
    /// Windows' id.
    pub id: String,
    /// The drive's root.
    pub drive: PathBuf,
    /// When (Unix ms).
    pub unix_ms: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    taken: Vec<Taken>,
    #[serde(default)]
    attacks_unix_ms: Vec<u64>,
}

/// Something worth telling the administrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// A snapshot was taken.
    Took(PathBuf),
    /// Snapshots PoisAV took are gone. Ransomware deletes them to prevent recovery,
    /// but Windows also does when their storage is full.
    Vanished {
        /// The drive.
        drive: PathBuf,
        /// How many.
        count: usize,
    },
    /// Something went wrong.
    Problem(String),
}

/// Looks after the snapshots.
#[derive(Debug)]
pub struct Keeper<S> {
    snapshots: S,
    options: KeeperOptions,
    file: PathBuf,
    state: State,
    /// Problems already reported, so trying again doesn't repeat them.
    reported: BTreeSet<String>,
    /// When a snapshot last failed, per drive.
    failed: Vec<(PathBuf, u64)>,
}

/// Time before a failed snapshot is tried again.
const RETRY_MS: u64 = 10 * 60 * 1000;

impl<S: Snapshots> Keeper<S> {
    /// Remembers its snapshots in `file`. If that can't be read, older snapshots are
    /// left to Windows, which deletes the oldest when it needs the space.
    pub fn new(snapshots: S, options: KeeperOptions, file: PathBuf) -> (Self, Option<Notice>) {
        let (state, notice) = match std::fs::read(&file) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(state) => (state, None),
                Err(e) => (State::default(), Some(e.to_string())),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (State::default(), None),
            Err(e) => (State::default(), Some(e.to_string())),
        };
        let notice = notice.map(|e| {
            Notice::Problem(format!(
                "Could not read {}, so PoisAV starts a new list of snapshots: {e}",
                file.display()
            ))
        });
        let keeper = Keeper {
            snapshots,
            options,
            file,
            state,
            reported: BTreeSet::new(),
            failed: Vec::new(),
        };
        (keeper, notice)
    }

    /// The snapshots PoisAV has, oldest first.
    pub fn taken(&self) -> &[Taken] {
        &self.state.taken
    }

    /// Remembers that an attack began at this time.
    pub fn attack(&mut self, unix_ms: u64) {
        let attacks = &mut self.state.attacks_unix_ms;
        if attacks.len() < MAX_ATTACKS
            && attacks.iter().all(|a| a.abs_diff(unix_ms) > SAME_ATTACK_MS)
        {
            attacks.push(unix_ms);
            let _ = self.save();
        }
    }

    /// Takes a snapshot of every drive that is due and deletes what isn't needed any
    /// more. Call this every few minutes.
    pub fn tick(&mut self, now: u64) -> Vec<Notice> {
        let mut notices = Vec::new();
        let existing: BTreeSet<String> = match self.snapshots.list() {
            Ok(list) => list.into_iter().map(|s| s.id.to_lowercase()).collect(),
            Err(e) => {
                self.problem(&mut notices, format!("Could not list snapshots: {e}"));
                return notices;
            }
        };
        let (still, gone): (Vec<Taken>, Vec<Taken>) = std::mem::take(&mut self.state.taken)
            .into_iter()
            .partition(|t| existing.contains(&t.id.to_lowercase()));
        self.state.taken = still;
        let drives: BTreeSet<&PathBuf> = gone.iter().map(|t| &t.drive).collect();
        for drive in drives {
            notices.push(Notice::Vanished {
                drive: drive.clone(),
                count: gone.iter().filter(|t| t.drive == *drive).count(),
            });
        }
        let week = KEEP_AFTER_ATTACK.as_millis() as u64;
        self.state
            .attacks_unix_ms
            .retain(|a| now.saturating_sub(*a) < week);
        for drive in self.options.drives.clone() {
            self.keep(&drive, now, &mut notices);
        }
        if let Err(e) = self.save() {
            self.problem(
                &mut notices,
                format!("Could not write {}: {e}", self.file.display()),
            );
        }
        notices
    }

    fn keep(&mut self, drive: &Path, now: u64, notices: &mut Vec<Notice>) {
        let newest = self.of(drive).map(|t| t.unix_ms).max();
        // A time in the future means that the clock was set back.
        let due =
            newest.is_none_or(|t| t > now || now - t >= self.options.every.as_millis() as u64);
        let waiting = self
            .failed
            .iter()
            .any(|(d, at)| d == drive && now.saturating_sub(*at) < RETRY_MS);
        if due && !waiting {
            match self.take(drive) {
                Ok(id) => {
                    self.failed.retain(|(d, _)| d != drive);
                    self.state.taken.push(Taken {
                        id,
                        drive: drive.to_path_buf(),
                        unix_ms: now,
                    });
                    notices.push(Notice::Took(drive.to_path_buf()));
                }
                Err(e) => {
                    self.failed.retain(|(d, _)| d != drive);
                    self.failed.push((drive.to_path_buf(), now));
                    self.problem(
                        notices,
                        format!("Could not take a snapshot of {}: {e}", drive.display()),
                    );
                }
            }
        }
        for id in self.surplus(drive) {
            match self.snapshots.delete(&id) {
                Ok(()) => self.state.taken.retain(|t| t.id != id),
                Err(e) => self.problem(notices, format!("Could not delete an old snapshot: {e}")),
            }
        }
    }

    fn take(&self, drive: &Path) -> Result<String, String> {
        let free = self.snapshots.free_percent(drive)?;
        if free < MIN_FREE_PERCENT {
            return Err(format!(
                "only {free}% of it is free, and PoisAV leaves the last {MIN_FREE_PERCENT}% alone"
            ));
        }
        self.snapshots.create(drive)
    }

    fn of<'a>(&'a self, drive: &'a Path) -> impl Iterator<Item = &'a Taken> {
        self.state.taken.iter().filter(move |t| t.drive == drive)
    }

    /// Snapshots of a drive that are neither among the newest nor the last one from
    /// before an attack.
    fn surplus(&self, drive: &Path) -> Vec<String> {
        let mut all: Vec<&Taken> = self.of(drive).collect();
        all.sort_by_key(|t| std::cmp::Reverse(t.unix_ms));
        let pinned: Vec<&str> = self
            .state
            .attacks_unix_ms
            .iter()
            .filter_map(|a| all.iter().find(|t| t.unix_ms < *a))
            .map(|t| t.id.as_str())
            .collect();
        all.iter()
            .skip(self.options.kept)
            .filter(|t| !pinned.contains(&t.id.as_str()))
            .map(|t| t.id.clone())
            .collect()
    }

    fn problem(&mut self, notices: &mut Vec<Notice>, text: String) {
        if self.reported.insert(text.clone()) {
            notices.push(Notice::Problem(text));
        }
    }

    /// Replaces the file in one step, so a crash can't leave half of it.
    fn save(&self) -> std::io::Result<()> {
        let new = self.file.with_extension("json.new");
        std::fs::write(&new, serde_json::to_vec_pretty(&self.state)?)?;
        std::fs::rename(&new, &self.file)
    }
}

/// Deletes every snapshot PoisAV took, according to `file`. For uninstalling.
pub fn delete_all(snapshots: &impl Snapshots, file: &Path) -> Result<usize, String> {
    let bytes = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.to_string()),
    };
    let state: State = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let existing: BTreeSet<String> = snapshots
        .list()?
        .into_iter()
        .map(|s| s.id.to_lowercase())
        .collect();
    let mut deleted = 0;
    for t in state.taken {
        if existing.contains(&t.id.to_lowercase()) {
            snapshots.delete(&t.id)?;
            deleted += 1;
        }
    }
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Snapshot;
    use std::cell::{Cell, RefCell};

    const HOUR: u64 = 3600 * 1000;
    const START: u64 = 1_800_000_000_000;

    #[derive(Default)]
    struct Fake {
        ids: RefCell<Vec<String>>,
        made: Cell<usize>,
        full: Cell<bool>,
    }

    impl Snapshots for &Fake {
        fn list(&self) -> Result<Vec<Snapshot>, String> {
            Ok(self
                .ids
                .borrow()
                .iter()
                .map(|id| Snapshot {
                    // Windows doesn't always write ids in the same case.
                    id: id.to_uppercase(),
                    drive: r"C:\".into(),
                    root: "x".into(),
                    taken_unix_ms: 0,
                })
                .collect())
        }
        fn create(&self, _: &Path) -> Result<String, String> {
            self.made.set(self.made.get() + 1);
            let id = format!("{{a{}}}", self.made.get());
            self.ids.borrow_mut().push(id.clone());
            Ok(id)
        }
        fn delete(&self, id: &str) -> Result<(), String> {
            self.ids.borrow_mut().retain(|i| i != id);
            Ok(())
        }
        fn free_percent(&self, _: &Path) -> Result<u8, String> {
            Ok(if self.full.get() { 4 } else { 50 })
        }
    }

    fn keeper<'a>(fake: &'a Fake, dir: &Path) -> Keeper<&'a Fake> {
        let options = KeeperOptions {
            drives: vec![r"C:\".into()],
            every: Duration::from_secs(6 * 3600),
            kept: 4,
        };
        let (keeper, notice) = Keeper::new(fake, options, dir.join("snapshots.json"));
        assert_eq!(notice, None);
        keeper
    }

    #[test]
    fn takes_one_every_six_hours_and_keeps_four() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        let mut k = keeper(&fake, dir.path());
        for quarter in 0..=4 * 48 {
            k.tick(START + quarter * HOUR / 4);
        }
        assert_eq!(fake.made.get(), 9);
        assert_eq!(*fake.ids.borrow(), ["{a6}", "{a7}", "{a8}", "{a9}"]);
    }

    #[test]
    fn a_restart_takes_no_extra_snapshot() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        keeper(&fake, dir.path()).tick(START);
        keeper(&fake, dir.path()).tick(START + HOUR);
        assert_eq!(fake.made.get(), 1);
    }

    #[test]
    fn the_snapshot_from_before_an_attack_stays_for_a_week() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        let mut k = keeper(&fake, dir.path());
        for h in 0..200 {
            if h == 9 {
                k.attack(START + 9 * HOUR - 1);
            }
            k.tick(START + h * HOUR);
            let kept = fake.ids.borrow().contains(&"{a2}".to_string());
            assert_eq!(kept, (6..9 + 7 * 24).contains(&h), "hour {h}");
        }
        assert_eq!(fake.ids.borrow().len(), 4);
    }

    #[test]
    fn snapshots_of_others_are_never_deleted() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        fake.ids.borrow_mut().push("{windows}".into());
        let mut k = keeper(&fake, dir.path());
        for h in 0..100 {
            k.tick(START + h * HOUR);
        }
        assert_eq!(fake.ids.borrow()[0], "{windows}");
        assert_eq!(
            delete_all(&&fake, &dir.path().join("snapshots.json")).unwrap(),
            4
        );
        assert_eq!(*fake.ids.borrow(), ["{windows}"]);
    }

    #[test]
    fn deleted_snapshots_are_reported_once_and_replaced() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        let mut k = keeper(&fake, dir.path());
        k.tick(START);
        k.tick(START + 6 * HOUR);
        fake.ids.borrow_mut().clear();
        let drive = PathBuf::from(r"C:\");
        assert_eq!(
            k.tick(START + 6 * HOUR + 1),
            [
                Notice::Vanished {
                    drive: drive.clone(),
                    count: 2
                },
                Notice::Took(drive)
            ]
        );
        assert_eq!(k.tick(START + 6 * HOUR + 2), []);
    }

    #[test]
    fn a_nearly_full_drive_is_left_alone_and_reported_once() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        fake.full.set(true);
        let mut k = keeper(&fake, dir.path());
        assert!(matches!(&k.tick(START)[..], [Notice::Problem(p)] if p.contains("4%")));
        assert_eq!(k.tick(START + 2 * HOUR), []);
        fake.full.set(false);
        assert_eq!(
            k.tick(START + 2 * HOUR + 1),
            [],
            "waits a little after a failure"
        );
        assert_eq!(k.tick(START + 4 * HOUR), [Notice::Took(r"C:\".into())]);
    }

    #[test]
    fn a_damaged_list_is_reported_and_started_anew() {
        let (fake, dir) = (Fake::default(), tempfile::tempdir().unwrap());
        let file = dir.path().join("snapshots.json");
        std::fs::write(&file, "{").unwrap();
        let (mut k, notice) = Keeper::new(
            &fake,
            keeper(&fake, &dir.path().join("elsewhere")).options,
            file,
        );
        assert!(matches!(notice, Some(Notice::Problem(_))));
        assert_eq!(k.tick(START).len(), 1);
    }
}
