//! Decides whether documents a process just changed were damaged.
//!
//! Every ordinary document starts in a recognisable way: a PDF with `%PDF`, a Word
//! file with `PK`, a note with readable text. Encrypted data starts with noise. So
//! PoisAV reads the first bytes of the changed files: a backup, sync or zip program
//! leaves files that still look like documents, ransomware doesn't.
//!
//! Only the first few kilobytes are read, nothing is kept, and nothing leaves the
//! computer. Ransomware that leaves the start of each file alone, or writes a
//! believable one, gets past this check; the decoys are there for that case too.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;

use poisav_sensor_etw::{document_of, MassChange};

/// Bytes read from the start of each file.
const HEAD: usize = 4096;
/// Files shorter than this say too little to judge.
const MIN_HEAD: usize = 32;
/// Damaged documents, out of those looked at, that make it an attack.
pub const MIN_DAMAGED: usize = 5;
/// Most entries of one folder looked at for renamed copies.
const MAX_FOLDER_ENTRIES: usize = 50_000;

/// Known beginnings: offset and bytes.
const SIGNATURES: &[(usize, &[u8])] = &[
    (0, b"PK\x03\x04"),
    (0, b"PK\x05\x06"),
    (0, b"PK\x07\x08"),
    (0, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"), // old Office, password-protected new Office
    (0, b"\x89PNG"),
    (0, b"\xFF\xD8\xFF"),
    (0, b"GIF8"),
    (0, b"BM"),
    (0, b"II*\0"),
    (0, b"MM\0*"),
    (0, b"RIFF"),
    (0, b"8BPS"),
    (0, b"ID3"),
    (0, b"fLaC"),
    (0, b"OggS"),
    (0, b"\x1A\x45\xDF\xA3"),
    (4, b"ftyp"),
    (4, b"moov"),
    (4, b"mdat"),
    (4, b"free"),
    (4, b"wide"),
    (4, b"skip"),
    (0, b"7z\xBC\xAF\x27\x1C"),
    (0, b"Rar!"),
    (0, b"\x1F\x8B"),
    (0, b"BZh"),
    (0, b"\xFD7zXZ"),
    (0, b"\x28\xB5\x2F\xFD"),
    (0, b"SQLite format 3\0"),
    (4, b"Standard Jet DB"),
    (4, b"Standard ACE DB"),
    (0, b"!BDN"),
    (0, b"AC10"),
    (0, b"\x03\xD9\xA2\x9A"),
    (0, b"MZ"),
];

/// Whether the start of a file looks like a known file type or readable text.
/// `None` if there is too little of it to say.
pub fn looks_ordinary(head: &[u8]) -> Option<bool> {
    if head.len() < MIN_HEAD {
        return None;
    }
    let known = SIGNATURES
        .iter()
        .any(|(at, sig)| head.get(*at..).is_some_and(|h| h.starts_with(sig)))
        // PDF readers accept some junk before the header.
        || head
            .get(..1024.min(head.len()))
            .is_some_and(|h| h.windows(5).any(|w| w == b"%PDF-"))
        // MP3 without a tag: an MPEG audio layer III frame.
        || (head[0] == 0xFF && head[1] & 0xE6 == 0xE2 && head[2] >> 4 != 0xF);
    Some(known || is_text(head))
}

/// Readable text has almost no control characters; about one byte in nine of
/// encrypted data is one.
fn is_text(head: &[u8]) -> bool {
    if head.starts_with(b"\xFF\xFE") || head.starts_with(b"\xFE\xFF") {
        return true;
    }
    let mut control = 0;
    let mut nul = [0usize; 2];
    for (i, &b) in head.iter().enumerate() {
        match b {
            0 => nul[i % 2] += 1,
            b'\t' | b'\n' | b'\r' | 0x0C | 0x1A | 0x1B => {}
            0x01..=0x1F | 0x7F => control += 1,
            _ => {}
        }
    }
    // UTF-16 without a mark at the start: most of every other byte is zero.
    let half = head.len() / 2;
    let (fewer, more) = (nul[0].min(nul[1]), nul[0].max(nul[1]));
    let nuls = if more * 10 >= half * 6 && fewer * 50 <= half {
        0
    } else {
        nul[0] + nul[1]
    };
    (control + nuls) * 50 <= head.len()
}

/// What a look at the changed documents found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Damage {
    /// Documents that could be read and judged.
    pub checked: usize,
    /// Files that no longer look like any document.
    pub damaged: Vec<PathBuf>,
}

impl Damage {
    /// Whether this is enough to act on.
    pub fn is_attack(&self) -> bool {
        self.damaged.len() >= MIN_DAMAGED
    }
}

/// Looks at the documents of a [`MassChange`], including copies with a suffix
/// added to the name (`report.docx.locked`).
pub fn inspect(documents: &[PathBuf]) -> Damage {
    let mut folders: HashMap<PathBuf, BTreeMap<String, Vec<PathBuf>>> = HashMap::new();
    let mut result = Damage::default();
    for document in documents {
        let mut candidates = vec![document.clone()];
        if let Some(folder) = document.parent() {
            let copies = folders
                .entry(folder.to_path_buf())
                .or_insert_with(|| renamed_copies(folder));
            candidates.extend(
                copies
                    .get(&document.to_string_lossy().to_lowercase())
                    .into_iter()
                    .flatten()
                    .cloned(),
            );
        }
        let verdicts: Vec<(PathBuf, bool)> = candidates
            .into_iter()
            .filter_map(|p| {
                let ordinary = looks_ordinary(&read_head(&p)?)?;
                Some((p, ordinary))
            })
            .collect();
        if verdicts.is_empty() {
            continue;
        }
        result.checked += 1;
        if let Some((path, _)) = verdicts.into_iter().find(|(_, ordinary)| !ordinary) {
            result.damaged.push(path);
        }
    }
    result
}

/// Files in `folder` whose name is a document's name plus something, by that
/// document's path.
fn renamed_copies(folder: &Path) -> BTreeMap<String, Vec<PathBuf>> {
    let mut found: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for entry in std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .take(MAX_FOLDER_ENTRIES)
    {
        let path = entry.path();
        let lower = path.to_string_lossy().to_lowercase();
        if let Some(document) = document_of(&lower).filter(|d| *d != lower) {
            found.entry(document.to_string()).or_default().push(path);
        }
    }
    found
}

fn read_head(path: &Path) -> Option<Vec<u8>> {
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Don't download files that only exist in the cloud (OneDrive).
        const FILE_FLAG_OPEN_NO_RECALL: u32 = 0x0010_0000;
        options.custom_flags(FILE_FLAG_OPEN_NO_RECALL);
    }
    if !path.metadata().ok()?.is_file() {
        return None;
    }
    let mut head = Vec::with_capacity(HEAD);
    options
        .open(path)
        .ok()?
        .take(HEAD as u64)
        .read_to_end(&mut head)
        .ok()?;
    Some(head)
}

/// A finished check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    /// What was reported.
    pub change: MassChange,
    /// When the process started, read before the check, to tell it apart from a
    /// later process that reuses the id.
    pub started: Option<u64>,
    /// What the files looked like.
    pub damage: Damage,
}

/// Runs [`inspect`] away from the service's main loop, so slow disks, or a program
/// that makes opening its files hang, can't delay the decoy trap.
#[derive(Debug)]
pub struct Inspector {
    results: Sender<Inspection>,
    running: Arc<AtomicUsize>,
}

/// Checks running at once.
const MAX_RUNNING: usize = 4;

impl Inspector {
    /// Results are sent to `results`.
    pub fn new(results: Sender<Inspection>) -> Self {
        Inspector {
            results,
            running: Arc::default(),
        }
    }

    /// Starts a check. `false` if too many are still running, so this one was skipped.
    pub fn check(&self, change: MassChange, started: Option<u64>) -> bool {
        if self.running.fetch_add(1, Ordering::SeqCst) >= MAX_RUNNING {
            self.running.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
        let (results, running) = (self.results.clone(), self.running.clone());
        let spawned = std::thread::Builder::new()
            .name("poisav-damage".into())
            .spawn(move || {
                let damage = inspect(&change.documents);
                let _ = results.send(Inspection {
                    change,
                    started,
                    damage,
                });
                running.fetch_sub(1, Ordering::SeqCst);
            });
        if spawned.is_err() {
            self.running.fetch_sub(1, Ordering::SeqCst);
        }
        spawned.is_ok()
    }

    /// Whether a check is running.
    pub fn is_busy(&self) -> bool {
        self.running.load(Ordering::SeqCst) > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Repeatable noise (xorshift), standing in for encrypted data.
    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 32) as u8
            })
            .collect()
    }

    fn with_start(start: &[u8]) -> Vec<u8> {
        let mut v = start.to_vec();
        v.extend(noise(9, 4000));
        v
    }

    #[test]
    fn ordinary_files_are_recognised() {
        let utf16: Vec<u8> = "Meeting notes, Tuesday\r\n"
            .repeat(20)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        for (name, head) in [
            ("docx", with_start(b"PK\x03\x04")),
            ("doc", with_start(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")),
            ("pdf", with_start(b"%PDF-1.7\n")),
            ("jpg", with_start(b"\xFF\xD8\xFF\xE1")),
            ("mp4", with_start(b"\0\0\0\x20ftypisom")),
            ("mp3", with_start(b"\xFF\xFB\x90\x44")),
            ("text", b"Buy milk, call the bank.\r\n".repeat(20)),
            ("russian", "Привет, как дела? ".repeat(20).into_bytes()),
            ("latin-1", b"caf\xE9 cr\xE8me \xFC\xDF ".repeat(20)),
            ("utf-16", utf16),
        ] {
            assert_eq!(looks_ordinary(&head), Some(true), "{name}");
        }
    }

    #[test]
    fn scrambled_and_wiped_files_are_not() {
        for seed in 1..200 {
            assert_eq!(looks_ordinary(&noise(seed, 4096)), Some(false), "{seed}");
        }
        assert_eq!(looks_ordinary(&[0; 4096]), Some(false), "all zeros");
        let xored: Vec<u8> = b"Ordinary document 7\n"
            .repeat(200)
            .iter()
            .zip(b"PoisAV simulator".iter().cycle())
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(looks_ordinary(&xored), Some(false));
    }

    #[test]
    fn tiny_files_are_not_judged() {
        assert_eq!(looks_ordinary(b""), None);
        assert_eq!(looks_ordinary(&noise(3, 20)), None);
    }

    fn documents(dir: &Path, n: usize) -> Vec<PathBuf> {
        (0..n)
            .map(|i| dir.join(format!("Report {i}.docx")))
            .collect()
    }

    #[test]
    fn files_encrypted_in_place_are_an_attack() {
        let dir = tempfile::tempdir().unwrap();
        let docs = documents(dir.path(), 10);
        for (i, d) in docs.iter().enumerate() {
            std::fs::write(d, noise(i as u64 + 1, 5000)).unwrap();
        }
        let got = inspect(&docs);
        assert_eq!((got.checked, got.damaged.len()), (10, 10));
        assert!(got.is_attack());
    }

    #[test]
    fn files_replaced_by_a_locked_copy_are_an_attack() {
        let dir = tempfile::tempdir().unwrap();
        let docs = documents(dir.path(), 10);
        for (i, d) in docs.iter().enumerate() {
            let locked = format!("{}.id-7.locked", d.display());
            std::fs::write(locked, noise(i as u64 + 1, 5000)).unwrap();
        }
        let got = inspect(&docs);
        assert_eq!(got.damaged.len(), 10);
        assert!(got.damaged[0].to_string_lossy().ends_with(".id-7.locked"));
    }

    #[test]
    fn a_backup_or_sync_program_is_not_an_attack() {
        let dir = tempfile::tempdir().unwrap();
        let docs = documents(dir.path(), 16);
        for d in &docs {
            std::fs::write(d, with_start(b"PK\x03\x04")).unwrap();
            std::fs::write(format!("{}.bak", d.display()), with_start(b"PK\x03\x04")).unwrap();
            std::fs::write(format!("{}.gz", d.display()), with_start(b"\x1F\x8B\x08")).unwrap();
        }
        let got = inspect(&docs);
        assert_eq!((got.checked, got.damaged.len()), (16, 0));
    }

    #[test]
    fn deleted_files_and_a_few_odd_ones_are_not_an_attack() {
        let dir = tempfile::tempdir().unwrap();
        let docs = documents(dir.path(), 16);
        assert_eq!(inspect(&docs), Damage::default());
        for (i, d) in docs.iter().take(MIN_DAMAGED - 1).enumerate() {
            std::fs::write(d, noise(i as u64 + 1, 5000)).unwrap();
        }
        assert!(!inspect(&docs).is_attack());
    }

    #[test]
    fn checks_run_in_the_background_and_report_back() {
        let (tx, rx) = std::sync::mpsc::channel();
        let inspector = Inspector::new(tx);
        let change = MassChange {
            pid: 5,
            tid: 6,
            changed: 10,
            documents: vec![],
            timestamp: std::time::SystemTime::now(),
        };
        assert!(inspector.check(change.clone(), Some(77)));
        let got = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        assert_eq!(
            got,
            Inspection {
                change,
                started: Some(77),
                damage: Damage::default()
            }
        );
    }
}
