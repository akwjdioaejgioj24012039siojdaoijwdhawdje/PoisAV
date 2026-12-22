//! Compares documents with the snapshots and puts good versions back.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};

use poisav_core::documents::{document_of, is_text, looks_ordinary, read_head, renamed_copies};

use crate::Snapshot;

/// Added to the name of a damaged file when its good version is put back.
pub const ASIDE: &str = ".damaged";

/// Why a document should be put back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// It no longer looks like a document.
    Damaged,
    /// It is gone, and a scrambled copy with a longer name (`report.docx.locked`)
    /// is there instead.
    Replaced,
    /// It is gone. The person may have deleted or moved it.
    Missing,
    /// It was asked for by name, and it differs.
    Asked,
}

/// A document with a good version in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recoverable {
    /// Where it belongs.
    pub path: PathBuf,
    /// The good version.
    pub source: PathBuf,
    /// When the snapshot was taken (Unix ms).
    pub from_unix_ms: u64,
    /// Size of the good version in bytes.
    pub size: u64,
    /// Why.
    pub why: Why,
}

/// The result of a search.
#[derive(Debug, Default)]
pub struct Found {
    /// What can be put back, by path.
    pub documents: Vec<Recoverable>,
    /// Folders and files that couldn't be read.
    pub problems: Vec<String>,
}

/// Searches a folder, or looks for older versions of a single file, in the snapshots
/// of its drive. `path` must be absolute, without `..`.
pub fn find(path: &Path, snapshots: &[Snapshot]) -> Found {
    let mut newest_first: Vec<&Snapshot> = snapshots.iter().collect();
    newest_first.sort_by_key(|s| std::cmp::Reverse(s.taken_unix_ms));
    let mut search = Search {
        settled: BTreeMap::new(),
        copies: BTreeMap::new(),
        problems: Vec::new(),
    };
    for snapshot in newest_first {
        let Some(source) = snapshot.locate(path) else {
            continue;
        };
        if !plain_path(&snapshot.root, &source) {
            continue;
        }
        let Ok(kind) = std::fs::symlink_metadata(&source) else {
            continue;
        };
        if kind.is_dir() {
            search.folder(path, &source, snapshot.taken_unix_ms);
        } else if kind.is_file() {
            search.asked(path, &source, snapshot.taken_unix_ms);
        }
    }
    Found {
        documents: search.settled.into_values().flatten().collect(),
        problems: search.problems,
    }
}

/// Whether nothing on the way from `root` to `path` is a link or junction. A person
/// could have made one before the snapshot to have an administrator copy a file they
/// can't read into their own folder.
fn plain_path(root: &Path, path: &Path) -> bool {
    path.ancestors()
        .take_while(|p| *p != root)
        .all(|p| std::fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink()))
}

struct Search {
    /// Every document dealt with, by lower-case path. `None` if it needs nothing.
    settled: BTreeMap<String, Option<Recoverable>>,
    /// Renamed copies per folder.
    copies: BTreeMap<PathBuf, BTreeMap<String, Vec<PathBuf>>>,
    problems: Vec<String>,
}

fn key(path: &Path) -> String {
    path.to_string_lossy().to_lowercase()
}

/// What a file looks like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Looks {
    Good,
    Bad,
    Empty,
}

/// `None` if the file can't be read.
fn looks(path: &Path) -> Option<Looks> {
    let head = read_head(path)?;
    Some(match looks_ordinary(&head) {
        _ if head.is_empty() => Looks::Empty,
        Some(true) => Looks::Good,
        Some(false) => Looks::Bad,
        // Shorter than any real document, except for a note.
        None if is_text(&head) => Looks::Good,
        None => Looks::Bad,
    })
}

/// Whether the contents of a file are only in the cloud, such as OneDrive.
fn online_only(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const OFFLINE_OR_RECALL: u32 = 0x1000 | 0x0004_0000 | 0x0040_0000;
        meta.file_attributes() & OFFLINE_OR_RECALL != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

impl Search {
    fn folder(&mut self, live: &Path, source: &Path, taken: u64) {
        let mut folders = vec![(live.to_path_buf(), source.to_path_buf())];
        while let Some((live, source)) = folders.pop() {
            let entries = match std::fs::read_dir(&source) {
                Ok(e) => e,
                Err(e) => {
                    self.problems.push(format!("{}: {e}", live.display()));
                    continue;
                }
            };
            for entry in entries.flatten() {
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                let (live, source) = (live.join(entry.file_name()), entry.path());
                // Links are neither, so they are not followed.
                if kind.is_dir() {
                    folders.push((live, source));
                } else if kind.is_file() {
                    self.document(live, source, taken);
                }
            }
        }
    }

    fn document(&mut self, live: PathBuf, source: PathBuf, taken: u64) {
        let key = key(&live);
        if document_of(&key) != Some(&key) || self.settled.contains_key(&key) {
            return;
        }
        let why = match std::fs::symlink_metadata(&live) {
            Ok(meta) => match looks(&live) {
                Some(Looks::Good) => None,
                Some(Looks::Bad | Looks::Empty) => Some(Why::Damaged),
                None => {
                    if !online_only(&meta) {
                        self.problems
                            .push(format!("{}: can't be read", live.display()));
                    }
                    None
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Some(if self.scrambled_copy(&live, &key) {
                    Why::Replaced
                } else {
                    Why::Missing
                })
            }
            Err(e) => {
                self.problems.push(format!("{}: {e}", live.display()));
                None
            }
        };
        let Some(why) = why else {
            self.settled.insert(key, None);
            return;
        };
        let good = match looks(&source) {
            Some(Looks::Good) => true,
            // An empty version is only right for a file that is gone.
            Some(Looks::Empty) => why != Why::Damaged,
            Some(Looks::Bad) | None => false,
        };
        // If not, an older snapshot may have a good version.
        if good {
            self.add(key, live, source, taken, why);
        }
    }

    fn asked(&mut self, live: &Path, source: &Path, taken: u64) {
        let key = key(live);
        if self.settled.contains_key(&key) {
            return;
        }
        match same_contents(live, source) {
            // The newest version is what is there now, so there is nothing to do. Unless
            // the snapshot was taken after the attack.
            Ok(true) if document_of(&key) == Some(&key) && looks(live) == Some(Looks::Bad) => {}
            Ok(true) => {
                self.settled.insert(key, None);
            }
            Ok(false) => self.add(key, live.into(), source.into(), taken, Why::Asked),
            Err(e) => self.problems.push(format!("{}: {e}", live.display())),
        }
    }

    fn add(&mut self, key: String, path: PathBuf, source: PathBuf, taken: u64, why: Why) {
        let size = source.metadata().map_or(0, |m| m.len());
        self.settled.insert(
            key,
            Some(Recoverable {
                path,
                source,
                from_unix_ms: taken,
                size,
                why,
            }),
        );
    }

    fn scrambled_copy(&mut self, live: &Path, key: &str) -> bool {
        let Some(folder) = live.parent() else {
            return false;
        };
        self.copies
            .entry(folder.to_path_buf())
            .or_insert_with(|| renamed_copies(folder))
            .get(key)
            .is_some_and(|c| c.iter().any(|p| looks(p) == Some(Looks::Bad)))
    }
}

/// A missing file differs from every version of it.
fn same_contents(live: &Path, source: &Path) -> std::io::Result<bool> {
    use std::io::{BufReader, Read};
    let live = match File::open(live) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let source = File::open(source)?;
    if live.metadata()?.len() != source.metadata()?.len() {
        return Ok(false);
    }
    let (mut a, mut b) = (
        BufReader::with_capacity(1 << 16, live).bytes(),
        BufReader::with_capacity(1 << 16, source).bytes(),
    );
    loop {
        match (a.next().transpose()?, b.next().transpose()?) {
            (None, None) => return Ok(true),
            (x, y) if x != y => return Ok(false),
            _ => {}
        }
    }
}

/// Puts a good version back. A damaged file in its place is kept under another name,
/// which is returned.
pub fn put_back(document: &Recoverable) -> Result<Option<PathBuf>, String> {
    let mut source =
        File::open(&document.source).map_err(|e| format!("reading the snapshot: {e}"))?;
    let modified = source.metadata().and_then(|m| m.modified()).ok();
    poisav_vault::put_back(&mut source, modified, &document.path, ASIDE).map_err(|e| e.to_string())
}
