//! Handing a killed program's executable to quarantine.
//!
//! The encrypted vault comes in a later step. Until then, [`StubQuarantine`] only
//! records which files would have been quarantined.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Somewhere to lock away a malicious executable.
pub trait Quarantine {
    /// Quarantines `image`. Returns a description of what was done.
    fn quarantine(&self, image: &Path) -> Result<String, String>;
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
    fn quarantine(&self, image: &Path) -> Result<String, String> {
        if let Ok(mut r) = self.recorded.lock() {
            r.push(image.to_path_buf());
        }
        Ok(format!(
            "recorded {} for quarantine (the vault isn't built yet, so the file was left in place)",
            image.display()
        ))
    }
}
