//! Refuses to plant decoys inside cloud sync folders.
//!
//! A decoy in OneDrive, Dropbox or Google Drive would be uploaded, copied to the
//! user's other devices and touched by the sync client all the time. That causes
//! false alarms and spreads bait files where we don't track them.

use std::fmt;
use std::path::{Path, PathBuf};

/// Why a directory was skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkipReason(pub String);

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Folder names that belong to sync clients wherever they appear in a path.
const SYNC_FOLDER_NAMES: &[(&str, &str)] = &[
    ("dropbox", "Dropbox"),
    ("google drive", "Google Drive"),
    ("googledrive", "Google Drive"),
    ("my drive", "Google Drive"),
];

/// Decides whether a directory is inside a cloud sync folder.
#[derive(Debug, Clone, Default)]
pub struct SyncGuard {
    roots: Vec<(PathBuf, String)>,
}

impl SyncGuard {
    /// A guard that knows the OneDrive folders named by the `OneDrive`,
    /// `OneDriveCommercial` and `OneDriveConsumer` environment variables.
    pub fn from_env() -> Self {
        let roots = ["OneDrive", "OneDriveCommercial", "OneDriveConsumer"]
            .iter()
            .filter_map(|var| {
                std::env::var_os(var)
                    .filter(|v| !v.is_empty())
                    .map(|v| (PathBuf::from(v), "OneDrive".to_string()))
            })
            .collect();
        SyncGuard { roots }
    }

    /// A guard with an explicit list of sync roots and the service each belongs to.
    pub fn with_roots(roots: Vec<(PathBuf, String)>) -> Self {
        SyncGuard { roots }
    }

    /// Returns why `dir` must be skipped, or `None` if it is safe to plant there.
    pub fn check(&self, dir: &Path) -> Option<SkipReason> {
        let dir_norm = normalize(dir);
        for (root, service) in &self.roots {
            if dir_norm.starts_with(normalize(root)) {
                return Some(SkipReason(format!(
                    "{} is inside the {service} folder {}, which syncs to the cloud",
                    dir.display(),
                    root.display()
                )));
            }
        }
        for component in dir_norm.iter() {
            let name = component.to_string_lossy();
            if name.starts_with("onedrive") {
                return Some(SkipReason(format!(
                    "{} is inside a OneDrive folder, which syncs to the cloud",
                    dir.display()
                )));
            }
            if let Some((_, service)) = SYNC_FOLDER_NAMES.iter().find(|(n, _)| *n == name) {
                return Some(SkipReason(format!(
                    "{} is inside a {service} folder, which syncs to the cloud",
                    dir.display()
                )));
            }
        }
        None
    }
}

/// Makes paths comparable: absolute, links resolved where possible, lower case.
fn normalize(p: &Path) -> PathBuf {
    let resolved = std::fs::canonicalize(p)
        .or_else(|_| std::path::absolute(p))
        .unwrap_or_else(|_| p.to_path_buf());
    PathBuf::from(resolved.to_string_lossy().to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_configured_root_and_children() {
        let root = tempfile::tempdir().unwrap();
        let child = root.path().join("Documents");
        std::fs::create_dir(&child).unwrap();
        let guard = SyncGuard::with_roots(vec![(root.path().to_path_buf(), "OneDrive".into())]);
        assert!(guard.check(root.path()).is_some());
        let reason = guard.check(&child).unwrap();
        assert!(reason.0.contains("OneDrive"));
    }

    #[test]
    fn refuses_well_known_folder_names() {
        let guard = SyncGuard::default();
        for p in [
            "C:/Users/x/Dropbox/work",
            "G:/My Drive",
            "C:/Users/x/OneDrive - Contoso/Docs",
        ] {
            assert!(guard.check(Path::new(p)).is_some(), "{p} should be refused");
        }
    }

    #[test]
    fn allows_ordinary_folders() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(SyncGuard::default().check(dir.path()), None);
    }
}
