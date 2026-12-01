//! Turning the paths ETW reports into the paths the decoy registry stores.
//!
//! The kernel names files by device, for example
//! `\Device\HarddiskVolume3\Users\pois\Documents\!passwords.txt`, while the registry
//! stores `C:\Users\pois\Documents\!passwords.txt`. Both sides are reduced to one
//! comparable form: drive-letter path, backslashes, lower case, no `\\?\` prefix.

/// Normalizes a drive-letter path for comparison.
///
/// Windows file names are case-insensitive, so the result is lower case. This uses
/// Unicode lower-casing, which matches NTFS for every name a decoy can have.
pub fn normalize_dos_path(path: &str) -> String {
    let mut s = path.replace('/', "\\");
    for prefix in [r"\\?\", r"\??\"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_string();
        }
    }
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s.to_lowercase()
}

/// Maps kernel device names (`\Device\HarddiskVolume3`) to drive letters (`C:`).
#[derive(Debug, Clone, Default)]
pub struct VolumeMap {
    /// (lower-case device prefix, lower-case drive such as `c:`), longest prefix first.
    entries: Vec<(String, String)>,
}

impl VolumeMap {
    /// Builds a map from explicit `(device, drive)` pairs, for example
    /// `("\\Device\\HarddiskVolume3", "C:")`.
    pub fn from_entries<I, D, L>(entries: I) -> Self
    where
        I: IntoIterator<Item = (D, L)>,
        D: AsRef<str>,
        L: AsRef<str>,
    {
        let mut entries: Vec<(String, String)> = entries
            .into_iter()
            .map(|(d, l)| {
                (
                    d.as_ref().trim_end_matches('\\').to_lowercase(),
                    l.as_ref().trim_end_matches('\\').to_lowercase(),
                )
            })
            .collect();
        // Longest first, so `\Device\HarddiskVolume10` wins over `...Volume1`.
        entries.sort_by_key(|e| std::cmp::Reverse(e.0.len()));
        VolumeMap { entries }
    }

    /// Asks Windows for the device behind every drive letter (`QueryDosDeviceW`).
    #[cfg(windows)]
    pub fn from_system() -> Self {
        Self::from_entries(crate::win::dos_devices())
    }

    /// On other systems there are no drive letters to map.
    #[cfg(not(windows))]
    pub fn from_system() -> Self {
        Self::default()
    }

    /// Converts a path as ETW reports it into normalized drive-letter form.
    /// Returns `None` for paths on devices without a drive letter (network
    /// redirectors, volume shadow copies and so on).
    pub fn to_normalized_dos(&self, kernel_path: &str) -> Option<String> {
        let lower = kernel_path.to_lowercase();
        // Already a drive-letter path (possibly behind \??\ or \\?\).
        let stripped = lower
            .strip_prefix(r"\??\")
            .or_else(|| lower.strip_prefix(r"\\?\"))
            .unwrap_or(&lower);
        if stripped.as_bytes().get(1) == Some(&b':') {
            return Some(normalize_dos_path(stripped));
        }
        for (device, drive) in &self.entries {
            if let Some(rest) = lower.strip_prefix(device.as_str()) {
                if rest.is_empty() || rest.starts_with('\\') {
                    return Some(normalize_dos_path(&format!("{drive}{rest}")));
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_slashes_and_prefixes() {
        assert_eq!(
            normalize_dos_path(r"\\?\C:\Users\Pois\Docs\!Passwords.TXT"),
            r"c:\users\pois\docs\!passwords.txt"
        );
        assert_eq!(normalize_dos_path("C:/a/b/"), r"c:\a\b");
        assert_eq!(normalize_dos_path(r"C:\"), r"c:\");
    }

    #[test]
    fn maps_device_paths_to_drive_letters() {
        let map = VolumeMap::from_entries([
            (r"\Device\HarddiskVolume1", "D:"),
            (r"\Device\HarddiskVolume10", "E:"),
            (r"\Device\HarddiskVolume3", "C:"),
        ]);
        assert_eq!(
            map.to_normalized_dos(r"\Device\HarddiskVolume3\Users\Pois\x.TXT")
                .as_deref(),
            Some(r"c:\users\pois\x.txt")
        );
        assert_eq!(
            map.to_normalized_dos(r"\Device\HarddiskVolume10\a.txt")
                .as_deref(),
            Some(r"e:\a.txt")
        );
        assert_eq!(
            map.to_normalized_dos(r"\Device\HarddiskVolume1\a.txt")
                .as_deref(),
            Some(r"d:\a.txt")
        );
        // A prefix that only matches part of a component is not a match.
        assert_eq!(map.to_normalized_dos(r"\Device\HarddiskVolume33\a"), None);
        assert_eq!(map.to_normalized_dos(r"\Device\Mup\server\share\a"), None);
    }

    #[test]
    fn passes_drive_letter_paths_through() {
        let map = VolumeMap::default();
        assert_eq!(
            map.to_normalized_dos(r"\??\C:\Temp\A.txt").as_deref(),
            Some(r"c:\temp\a.txt")
        );
    }
}
