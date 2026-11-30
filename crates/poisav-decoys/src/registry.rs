//! The decoy registry: a JSON file listing every decoy PoisAV planted.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{DecoyError, Result};
use crate::templates::DecoyKind;

/// Current registry format version.
pub const REGISTRY_VERSION: u32 = 1;

/// One planted decoy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyRecord {
    /// Absolute path of the decoy file.
    pub path: PathBuf,
    /// SHA-256 of the file contents, in lowercase hex.
    pub sha256: String,
    /// The random canary token embedded in the file (128 bits, hex).
    pub token: String,
    /// What kind of bait it is.
    pub kind: DecoyKind,
    /// When it was planted, in seconds since the Unix epoch.
    pub planted_at: u64,
}

/// All planted decoys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registry {
    /// Format version.
    pub version: u32,
    /// The decoys.
    pub decoys: Vec<DecoyRecord>,
}

impl Default for Registry {
    fn default() -> Self {
        Registry {
            version: REGISTRY_VERSION,
            decoys: Vec::new(),
        }
    }
}

impl Registry {
    /// Loads the registry, or returns an empty one if the file doesn't exist yet.
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|source| DecoyError::BadRegistry {
                path: path.to_path_buf(),
                source,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Registry::default()),
            Err(e) => Err(DecoyError::io("reading registry", path, e)),
        }
    }

    /// Saves the registry atomically: it writes a temporary file next to the registry,
    /// then renames it over the old one, so a crash never leaves a half-written file.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| DecoyError::io("creating registry folder", parent, e))?;
        }
        let json = serde_json::to_vec_pretty(self)?;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        {
            let mut f = std::fs::File::create(&tmp)
                .map_err(|e| DecoyError::io("creating temporary registry", &tmp, e))?;
            f.write_all(&json)
                .and_then(|_| f.sync_all())
                .map_err(|e| DecoyError::io("writing temporary registry", &tmp, e))?;
        }
        std::fs::rename(&tmp, path).map_err(|e| DecoyError::io("replacing registry", path, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_empty_registry() {
        let dir = tempfile::tempdir().unwrap();
        let reg = Registry::load(&dir.path().join("none.json")).unwrap();
        assert!(reg.decoys.is_empty());
    }

    #[test]
    fn round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("registry.json");
        let reg = Registry {
            version: REGISTRY_VERSION,
            decoys: vec![DecoyRecord {
                path: dir.path().join("!passwords.txt"),
                sha256: "ab".repeat(32),
                token: "cd".repeat(16),
                kind: DecoyKind::Passwords,
                planted_at: 1_700_000_000,
            }],
        };
        reg.save(&path).unwrap();
        assert_eq!(Registry::load(&path).unwrap(), reg);
        // Saving again replaces the existing file.
        reg.save(&path).unwrap();
        assert!(!dir.path().join("sub").join("registry.json.tmp").exists());
    }

    #[test]
    fn corrupt_registry_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("r.json");
        std::fs::write(&path, b"not json").unwrap();
        assert!(matches!(
            Registry::load(&path),
            Err(DecoyError::BadRegistry { .. })
        ));
    }
}
