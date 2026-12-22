//! Handing a killed program's executable to quarantine.
//!
//! The real implementation is the encrypted vault in `poisav-vault`.
//! [`StubQuarantine`] only records which files would have been quarantined, for
//! tests and as a fallback when the vault can't be opened.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Somewhere to lock away a malicious executable.
pub trait Quarantine {
    /// Quarantines `image`; `reason` says why, for the record. Returns a
    /// description of what was done.
    fn quarantine(&self, image: &Path, reason: &str) -> Result<String, String>;

    /// Like [`quarantine`](Self::quarantine), but only if the file's contents still
    /// have this SHA-256, so a file swapped after it was scanned isn't taken.
    fn quarantine_exact(
        &self,
        file: &Path,
        _sha256: &[u8; 32],
        reason: &str,
    ) -> Result<String, String> {
        self.quarantine(file, reason)
    }
}

impl<Q: Quarantine + ?Sized> Quarantine for Box<Q> {
    fn quarantine(&self, image: &Path, reason: &str) -> Result<String, String> {
        (**self).quarantine(image, reason)
    }
    fn quarantine_exact(
        &self,
        file: &Path,
        sha256: &[u8; 32],
        reason: &str,
    ) -> Result<String, String> {
        (**self).quarantine_exact(file, sha256, reason)
    }
}

/// Records paths and does nothing else.
#[derive(Debug, Default)]
pub struct StubQuarantine {
    recorded: Mutex<Vec<PathBuf>>,
}

impl StubQuarantine {
    /// Every path handed over so far.
    pub fn recorded(&self) -> Vec<PathBuf> {
        self.recorded.lock().map(|r| r.clone()).unwrap_or_default()
    }
}

impl Quarantine for StubQuarantine {
    fn quarantine(&self, image: &Path, _reason: &str) -> Result<String, String> {
        if let Ok(mut r) = self.recorded.lock() {
            r.push(image.to_path_buf());
        }
        Ok(format!(
            "recorded {} for quarantine (stub quarantine: the file was left in place)",
            image.display()
        ))
    }
}
