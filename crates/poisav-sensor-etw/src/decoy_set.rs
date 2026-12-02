//! The set of decoy paths the sensor watches for.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use poisav_decoys::Registry;

use crate::paths::normalize_dos_path;

/// Decoy paths in normalized form, for a fast hash lookup on every file open.
#[derive(Debug, Clone, Default)]
pub struct DecoySet {
    /// normalized path -> path as written in the registry
    paths: HashMap<String, PathBuf>,
}

impl DecoySet {
    /// Builds the set from any list of paths.
    pub fn from_paths<I, P>(paths: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let paths = paths
            .into_iter()
            .map(|p| {
                let p = p.as_ref();
                (normalize_dos_path(&p.to_string_lossy()), p.to_path_buf())
            })
            .collect();
        DecoySet { paths }
    }

    /// Builds the set from a decoy registry.
    pub fn from_registry(registry: &Registry) -> Self {
        Self::from_paths(registry.decoys.iter().map(|d| &d.path))
    }

    /// Looks up an already-normalized path. Returns the registry's spelling.
    pub fn get(&self, normalized: &str) -> Option<&PathBuf> {
        self.paths.get(normalized)
    }

    /// How many decoys are watched.
    pub fn len(&self) -> usize {
        self.paths.len()
    }

    /// True when there is nothing to watch.
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_regardless_of_case_and_prefix() {
        let set = DecoySet::from_paths([r"\\?\C:\Users\Pois\Documents\!passwords.txt"]);
        assert_eq!(
            set.get(r"c:\users\pois\documents\!passwords.txt"),
            Some(&PathBuf::from(
                r"\\?\C:\Users\Pois\Documents\!passwords.txt"
            ))
        );
        assert!(set.get(r"c:\users\pois\documents\passwords.txt").is_none());
        assert_eq!(set.len(), 1);
    }
}
