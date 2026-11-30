//! The decoy manager: plants, lists, verifies, removes and rotates decoys.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};

use crate::error::{DecoyError, Result};
use crate::platform;
use crate::registry::{DecoyRecord, Registry};
use crate::sync_guard::{SkipReason, SyncGuard};
use crate::templates::DecoyKind;

/// Prefixes that sort before ordinary names. NTFS lists names in upper-cased
/// code-point order, so `!` and digits come before letters.
const EARLY_PREFIXES: &[&str] = &["!", "!!", "0_", "00_"];
/// Prefixes that sort after ordinary names.
const LATE_PREFIXES: &[&str] = &["zz_", "zzz_"];

const DAY: u64 = 24 * 60 * 60;
const MIN_AGE: u64 = 365 * DAY;
const MAX_AGE: u64 = 3 * 365 * DAY;

/// The result of planting into one directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlantOutcome {
    /// Decoys were created.
    Planted(Vec<DecoyRecord>),
    /// The directory was refused, for example because it syncs to the cloud.
    Skipped(SkipReason),
}

/// The state of one decoy on disk compared with the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecoyStatus {
    /// The file exists and its contents are unchanged.
    Intact,
    /// The file is gone.
    Missing,
    /// The file exists but its contents changed.
    Modified,
    /// The file exists but couldn't be read.
    Unreadable(String),
}

/// One line of a verify report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyEntry {
    /// The decoy, as recorded.
    pub record: DecoyRecord,
    /// What was found on disk.
    pub status: DecoyStatus,
}

/// What `remove_all` did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoveReport {
    /// Decoys that were deleted.
    pub removed: Vec<PathBuf>,
    /// Decoys that were already gone; they were dropped from the registry.
    pub already_missing: Vec<PathBuf>,
    /// Decoys whose contents changed. They were left on disk and kept in the registry,
    /// because the file may now hold something that isn't ours.
    pub kept_modified: Vec<PathBuf>,
}

/// What `rotate` did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotateReport {
    /// The removal step.
    pub removed: RemoveReport,
    /// The fresh decoys.
    pub planted: Vec<DecoyRecord>,
    /// Directories that were refused during replanting.
    pub skipped: Vec<SkipReason>,
}

/// Plants and tracks decoy files. Changes are saved to the registry file as they happen.
#[derive(Debug)]
pub struct DecoyManager {
    registry_path: PathBuf,
    registry: Registry,
    rng: ChaCha20Rng,
    sync_guard: SyncGuard,
}

impl DecoyManager {
    /// Opens (or starts) the registry at `registry_path`. Uses a random seed and
    /// the OneDrive folders from the environment.
    pub fn open(registry_path: impl Into<PathBuf>) -> Result<Self> {
        let registry_path = registry_path.into();
        let registry = Registry::load(&registry_path)?;
        Ok(DecoyManager {
            registry_path,
            registry,
            rng: ChaCha20Rng::from_entropy(),
            sync_guard: SyncGuard::from_env(),
        })
    }

    /// Uses a fixed seed so names, contents and tokens are reproducible (for tests).
    pub fn with_seed(mut self, seed: u64) -> Self {
        self.rng = ChaCha20Rng::seed_from_u64(seed);
        self
    }

    /// Replaces the sync-folder guard.
    pub fn with_sync_guard(mut self, guard: SyncGuard) -> Self {
        self.sync_guard = guard;
        self
    }

    /// Every decoy in the registry.
    pub fn list(&self) -> &[DecoyRecord] {
        &self.registry.decoys
    }

    /// Plants `count` decoys into `dir`, which must already exist.
    pub fn plant(&mut self, dir: &Path, count: usize) -> Result<PlantOutcome> {
        if !dir.is_dir() {
            return Err(DecoyError::NotADirectory(dir.to_path_buf()));
        }
        if let Some(reason) = self.sync_guard.check(dir) {
            return Ok(PlantOutcome::Skipped(reason));
        }
        let dir = std::path::absolute(dir).map_err(|e| DecoyError::io("resolving", dir, e))?;

        let mut kinds: Vec<DecoyKind> = Vec::new();
        let mut planted = Vec::with_capacity(count);
        for _ in 0..count {
            if kinds.is_empty() {
                kinds = DecoyKind::ALL.to_vec();
                kinds.shuffle(&mut self.rng);
            }
            let kind = kinds.pop().expect("refilled above");
            match self.plant_one(&dir, kind) {
                Ok(record) => {
                    self.registry.decoys.push(record.clone());
                    planted.push(record);
                }
                Err(e) => {
                    // Keep track of what we already created before reporting the error.
                    self.save()?;
                    return Err(e);
                }
            }
        }
        self.save()?;
        Ok(PlantOutcome::Planted(planted))
    }

    /// Checks every decoy against its recorded hash.
    pub fn verify(&self) -> Vec<VerifyEntry> {
        self.registry
            .decoys
            .iter()
            .map(|record| VerifyEntry {
                record: record.clone(),
                status: check(record),
            })
            .collect()
    }

    /// Deletes every decoy whose contents still match the registry. Nothing outside
    /// the registry is ever touched, and changed files are left alone.
    pub fn remove_all(&mut self) -> Result<RemoveReport> {
        let mut report = RemoveReport::default();
        let mut keep = Vec::new();
        for record in std::mem::take(&mut self.registry.decoys) {
            match check(&record) {
                DecoyStatus::Intact => match std::fs::remove_file(&record.path) {
                    Ok(()) => report.removed.push(record.path),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        report.already_missing.push(record.path)
                    }
                    Err(_) => {
                        report.kept_modified.push(record.path.clone());
                        keep.push(record);
                    }
                },
                DecoyStatus::Missing => report.already_missing.push(record.path),
                DecoyStatus::Modified | DecoyStatus::Unreadable(_) => {
                    report.kept_modified.push(record.path.clone());
                    keep.push(record);
                }
            }
        }
        self.registry.decoys = keep;
        self.save()?;
        Ok(report)
    }

    /// Replaces every decoy with fresh ones: same folders and counts, new names,
    /// contents and tokens.
    pub fn rotate(&mut self) -> Result<RotateReport> {
        let mut per_dir: BTreeMap<PathBuf, usize> = BTreeMap::new();
        for record in &self.registry.decoys {
            if let Some(parent) = record.path.parent() {
                *per_dir.entry(parent.to_path_buf()).or_default() += 1;
            }
        }
        let mut report = RotateReport {
            removed: self.remove_all()?,
            ..Default::default()
        };
        for (dir, count) in per_dir {
            if !dir.is_dir() {
                continue;
            }
            match self.plant(&dir, count)? {
                PlantOutcome::Planted(records) => report.planted.extend(records),
                PlantOutcome::Skipped(reason) => report.skipped.push(reason),
            }
        }
        Ok(report)
    }

    fn plant_one(&mut self, dir: &Path, kind: DecoyKind) -> Result<DecoyRecord> {
        let token = hex::encode(self.rng.gen::<[u8; 16]>());
        let contents = kind.render(&mut self.rng, &token);

        let (path, mut file) = self.create_unique(dir, kind)?;
        file.write_all(contents.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| DecoyError::io("writing decoy", &path, e))?;
        drop(file);

        let now = SystemTime::now();
        let created_age = self.rng.gen_range(MIN_AGE..=MAX_AGE);
        let modified_age = self.rng.gen_range(MIN_AGE..=created_age);
        platform::apply_file_metadata(
            &path,
            now - Duration::from_secs(created_age),
            now - Duration::from_secs(modified_age),
        )?;

        Ok(DecoyRecord {
            path,
            sha256: sha256_hex(contents.as_bytes()),
            token,
            kind,
            planted_at: now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()),
        })
    }

    /// Picks a name and creates the file, never overwriting anything that exists.
    fn create_unique(&mut self, dir: &Path, kind: DecoyKind) -> Result<(PathBuf, std::fs::File)> {
        for attempt in 0..20 {
            let stem = self.random_stem(kind);
            // After many clashes, add a number so we always find a free name.
            let name = if attempt < 10 {
                format!("{stem}.{}", kind.extension())
            } else {
                format!("{stem}_{attempt}.{}", kind.extension())
            };
            let path = dir.join(name);
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => return Ok((path, file)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(DecoyError::io("creating decoy", path, e)),
            }
        }
        Err(DecoyError::NoFreeName(dir.to_path_buf()))
    }

    /// A file name without extension: a name from the kind's pool, often with a
    /// prefix that sorts it to the start or end of a folder listing.
    fn random_stem(&mut self, kind: DecoyKind) -> String {
        let base = kind
            .name_pool()
            .choose(&mut self.rng)
            .expect("pool not empty");
        let roll: f64 = self.rng.gen();
        let prefix = if roll < 0.5 {
            *EARLY_PREFIXES.choose(&mut self.rng).expect("not empty")
        } else if roll < 0.7 {
            *LATE_PREFIXES.choose(&mut self.rng).expect("not empty")
        } else {
            ""
        };
        format!("{prefix}{base}")
    }

    fn save(&self) -> Result<()> {
        self.registry.save(&self.registry_path)
    }
}

fn check(record: &DecoyRecord) -> DecoyStatus {
    match std::fs::read(&record.path) {
        Ok(bytes) if sha256_hex(&bytes) == record.sha256 => DecoyStatus::Intact,
        Ok(_) => DecoyStatus::Modified,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => DecoyStatus::Missing,
        Err(e) => DecoyStatus::Unreadable(e.to_string()),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn manager(reg_dir: &Path, seed: u64) -> DecoyManager {
        DecoyManager::open(reg_dir.join("registry.json"))
            .unwrap()
            .with_seed(seed)
            .with_sync_guard(SyncGuard::default())
    }

    fn planted(outcome: PlantOutcome) -> Vec<DecoyRecord> {
        match outcome {
            PlantOutcome::Planted(r) => r,
            PlantOutcome::Skipped(reason) => panic!("unexpected skip: {reason}"),
        }
    }

    fn names(records: &[DecoyRecord]) -> Vec<String> {
        records
            .iter()
            .map(|r| r.path.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn plant_creates_files_with_unique_tokens() {
        let reg = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let mut m = manager(reg.path(), 1);
        let records = planted(m.plant(target.path(), 12).unwrap());
        assert_eq!(records.len(), 12);
        let tokens: HashSet<_> = records.iter().map(|r| r.token.clone()).collect();
        assert_eq!(tokens.len(), 12, "tokens must be unique");
        for r in &records {
            assert_eq!(r.token.len(), 32, "128-bit token in hex");
            let text = std::fs::read_to_string(&r.path).unwrap();
            assert!(text.contains(&r.token));
            assert_eq!(sha256_hex(text.as_bytes()), r.sha256);
        }
        // The registry on disk matches.
        let reopened = DecoyManager::open(reg.path().join("registry.json")).unwrap();
        assert_eq!(reopened.list(), &records[..]);
    }

    #[test]
    fn same_seed_same_names_different_seed_differs() {
        let reg = tempfile::tempdir().unwrap();
        let (a, b, c) = (
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
            tempfile::tempdir().unwrap(),
        );
        let na = names(&planted(
            manager(&reg.path().join("a"), 42)
                .plant(a.path(), 6)
                .unwrap(),
        ));
        let nb = names(&planted(
            manager(&reg.path().join("b"), 42)
                .plant(b.path(), 6)
                .unwrap(),
        ));
        let nc = names(&planted(
            manager(&reg.path().join("c"), 43)
                .plant(c.path(), 6)
                .unwrap(),
        ));
        assert_eq!(na, nb);
        assert_ne!(na, nc);
    }

    #[test]
    fn timestamps_are_one_to_three_years_old() {
        let reg = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let records = planted(manager(reg.path(), 5).plant(target.path(), 5).unwrap());
        let now = SystemTime::now();
        for r in records {
            let age = now
                .duration_since(std::fs::metadata(&r.path).unwrap().modified().unwrap())
                .unwrap()
                .as_secs();
            assert!((MIN_AGE - DAY..=MAX_AGE + DAY).contains(&age), "age {age}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_attributes_and_creation_time() {
        use std::os::windows::fs::MetadataExt;
        const HIDDEN: u32 = 0x2;
        const NOT_CONTENT_INDEXED: u32 = 0x2000;
        let reg = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let records = planted(manager(reg.path(), 6).plant(target.path(), 3).unwrap());
        let now = SystemTime::now();
        for r in records {
            let meta = std::fs::metadata(&r.path).unwrap();
            assert_ne!(meta.file_attributes() & NOT_CONTENT_INDEXED, 0);
            assert_eq!(
                meta.file_attributes() & HIDDEN,
                0,
                "decoys must not be hidden"
            );
            let created = meta.created().unwrap();
            assert!(created <= meta.modified().unwrap());
            let age = now.duration_since(created).unwrap().as_secs();
            assert!((MIN_AGE - DAY..=MAX_AGE + DAY).contains(&age), "age {age}");
        }
    }

    #[test]
    fn verify_flags_tampered_and_deleted() {
        let reg = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let mut m = manager(reg.path(), 9);
        let records = planted(m.plant(target.path(), 3).unwrap());
        std::fs::write(&records[0].path, b"encrypted!").unwrap();
        std::fs::remove_file(&records[1].path).unwrap();
        let statuses: Vec<_> = m.verify().into_iter().map(|e| e.status).collect();
        assert_eq!(
            statuses,
            vec![
                DecoyStatus::Modified,
                DecoyStatus::Missing,
                DecoyStatus::Intact
            ]
        );
    }

    #[test]
    fn sync_folder_is_refused() {
        let reg = tempfile::tempdir().unwrap();
        let cloud = tempfile::tempdir().unwrap();
        let inside = cloud.path().join("Documents");
        std::fs::create_dir(&inside).unwrap();
        let mut m = manager(reg.path(), 1).with_sync_guard(SyncGuard::with_roots(vec![(
            cloud.path().to_path_buf(),
            "OneDrive".into(),
        )]));
        match m.plant(&inside, 3).unwrap() {
            PlantOutcome::Skipped(reason) => assert!(reason.0.contains("OneDrive")),
            other => panic!("expected skip, got {other:?}"),
        }
        assert_eq!(std::fs::read_dir(&inside).unwrap().count(), 0);
        assert!(m.list().is_empty());
    }

    #[test]
    fn remove_all_deletes_only_matching_registry_files() {
        let reg = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let bystander = target.path().join("my_real_notes.txt");
        std::fs::write(&bystander, b"keep me").unwrap();

        let mut m = manager(reg.path(), 3);
        let records = planted(m.plant(target.path(), 4).unwrap());
        std::fs::write(&records[0].path, b"user edited this").unwrap();
        std::fs::remove_file(&records[1].path).unwrap();

        let report = m.remove_all().unwrap();
        assert_eq!(
            report.removed,
            vec![records[2].path.clone(), records[3].path.clone()]
        );
        assert_eq!(report.already_missing, vec![records[1].path.clone()]);
        assert_eq!(report.kept_modified, vec![records[0].path.clone()]);

        assert!(bystander.exists());
        assert!(records[0].path.exists());
        assert!(!records[2].path.exists() && !records[3].path.exists());
        assert_eq!(m.list(), &records[..1]);
    }

    #[test]
    fn rotate_replaces_decoys() {
        let reg = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let mut m = manager(reg.path(), 11);
        let before = planted(m.plant(target.path(), 4).unwrap());
        let report = m.rotate().unwrap();
        assert_eq!(report.removed.removed.len(), 4);
        assert_eq!(report.planted.len(), 4);
        let old: HashSet<_> = before.iter().map(|r| &r.token).collect();
        assert!(report.planted.iter().all(|r| !old.contains(&r.token)));
        assert_eq!(std::fs::read_dir(target.path()).unwrap().count(), 4);
    }

    #[test]
    fn never_overwrites_existing_files() {
        let reg = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        // Same seed twice into the same folder: the second run must pick new names.
        let first = planted(
            manager(&reg.path().join("a"), 7)
                .plant(target.path(), 5)
                .unwrap(),
        );
        let second = planted(
            manager(&reg.path().join("b"), 7)
                .plant(target.path(), 5)
                .unwrap(),
        );
        for r in first.iter().chain(&second) {
            assert!(std::fs::read_to_string(&r.path).unwrap().contains(&r.token));
        }
        assert_eq!(std::fs::read_dir(target.path()).unwrap().count(), 10);
    }

    #[test]
    fn missing_directory_is_an_error() {
        let reg = tempfile::tempdir().unwrap();
        let err = manager(reg.path(), 1)
            .plant(&reg.path().join("nope"), 1)
            .unwrap_err();
        assert!(matches!(err, DecoyError::NotADirectory(_)));
    }
}
