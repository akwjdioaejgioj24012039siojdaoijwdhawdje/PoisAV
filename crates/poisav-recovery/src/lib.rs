//! Getting damaged documents back.
//!
//! Ransomware has always scrambled a few files by the time it is stopped. Windows can
//! keep snapshots of a whole drive (Volume Shadow Copies) that only store what changed
//! since, so [`keeper`] takes one every few hours, and [`find`] compares documents with
//! them and puts the good versions back.
//!
//! See `docs/recovery.md`.

use std::path::{Path, PathBuf};

pub mod find;
pub mod keeper;
#[cfg(windows)]
mod wmi;

#[cfg(windows)]
pub use wmi::WindowsSnapshots;

/// A snapshot of a drive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Windows' id for it, a GUID in braces.
    pub id: String,
    /// The drive's root, such as `C:\`.
    pub drive: PathBuf,
    /// Where its files can be read, in place of [`Snapshot::drive`].
    pub root: PathBuf,
    /// When it was taken (Unix ms).
    pub taken_unix_ms: u64,
}

impl Snapshot {
    /// Where `path` is in this snapshot. `None` if it is on another drive.
    pub fn locate(&self, path: &Path) -> Option<PathBuf> {
        let lower = |p: &Path| p.to_string_lossy().to_lowercase();
        let (whole, drive) = (lower(path), lower(&self.drive));
        if !whole.starts_with(&drive) {
            return None;
        }
        let depth = self.drive.components().count();
        let rest: PathBuf = path.components().skip(depth).collect();
        Some(self.root.join(rest))
    }
}

/// The system's snapshots.
pub trait Snapshots {
    /// All of them, PoisAV's and others'.
    fn list(&self) -> Result<Vec<Snapshot>, String>;
    /// Takes one of the drive with this root and returns its id.
    fn create(&self, drive: &Path) -> Result<String, String>;
    /// Deletes one.
    fn delete(&self, id: &str) -> Result<(), String>;
    /// Free space on a drive, in percent.
    fn free_percent(&self, drive: &Path) -> Result<u8, String>;
}
