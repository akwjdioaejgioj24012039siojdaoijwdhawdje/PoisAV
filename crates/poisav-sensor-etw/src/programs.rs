//! Notices programs and scripts that appear, change or are opened, so they can be
//! checked against known malware (`poisav_scan`). Nothing is read here: this runs on
//! the event thread and only looks at names.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use crate::event::{RawFileEvent, RawKind};
use crate::paths::{normalize_dos_path, VolumeMap};

/// File types Windows can run, directly or through a script host.
const PROGRAM_EXTENSIONS: &[&str] = &[
    "bat", "chm", "cmd", "com", "cpl", "exe", "hta", "jar", "js", "jse", "lnk", "msc", "msi",
    "msix", "ps1", "psm1", "scr", "vbe", "vbs", "wsf",
];
/// Loaded by other programs. Checked when they change, not each time they are opened.
const LIBRARY_EXTENSIONS: &[&str] = &["dll", "ocx", "sys", "xll"];
/// Names browsers use until a download is complete.
const PARTIAL_EXTENSIONS: &[&str] = &["crdownload", "opdownload", "part", "partial", "tmp"];
/// An unchanged file that is opened again within this time isn't reported again.
const QUIET: Duration = Duration::from_secs(60);
/// Files remembered. Everything is forgotten when there are more.
const MAX_REMEMBERED: usize = 8192;

/// `FILE_OPEN` and `FILE_OPEN_IF`, the dispositions that can open an existing file as
/// it is.
const FILE_OPEN: u32 = 1;
const FILE_OPEN_IF: u32 = 3;

/// A program, script or download worth checking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramSeen {
    /// The file (normalized path).
    pub path: PathBuf,
    /// Whether it was created, written or renamed, rather than only opened.
    pub changed: bool,
}

/// Which folders to leave out, as normalized paths.
#[derive(Debug, Clone, Default)]
pub struct ProgramOptions {
    /// Not reported at all.
    pub ignore: Vec<String>,
    /// Only reported when something changes. Meant for folders that ordinary users
    /// can't write to, where opens are frequent and tell nothing new.
    pub only_changes: Vec<String>,
    /// Processes whose activity is ignored, such as PoisAV itself, which opens the
    /// files to scan them.
    pub ignore_pids: Vec<u32>,
}

impl ProgramOptions {
    /// Folders under `windows` that updates rewrite all the time are ignored, and
    /// opens in the `protected` folders don't count. `data` is PoisAV's own folder.
    pub fn new(windows: &str, protected: &[String], data: &str) -> Self {
        let windows = normalize_dos_path(windows);
        ProgramOptions {
            ignore: ["winsxs", "servicing", "softwaredistribution", "assembly"]
                .iter()
                .map(|d| format!(r"{windows}\{d}\"))
                .chain([folder(data)])
                .collect(),
            only_changes: protected.iter().map(|p| folder(p)).collect(),
            ignore_pids: vec![std::process::id()],
        }
    }
}

fn folder(path: &str) -> String {
    let mut p = normalize_dos_path(path);
    if !p.ends_with('\\') {
        p.push('\\');
    }
    p
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interest {
    Always,
    Changes,
}

fn interest(lower_path: &str) -> Option<Interest> {
    let name = lower_path.rsplit('\\').next()?;
    let extension = name.rsplit_once('.').map_or("", |(_, e)| e);
    if PROGRAM_EXTENSIONS.contains(&extension) {
        Some(Interest::Always)
    } else if LIBRARY_EXTENSIONS.contains(&extension)
        || (lower_path.contains(r"\downloads\") && !PARTIAL_EXTENSIONS.contains(&extension))
    {
        Some(Interest::Changes)
    } else {
        None
    }
}

#[derive(Debug)]
struct Open {
    path: String,
    reported: bool,
}

/// Picks [`ProgramSeen`] out of the event stream.
#[derive(Debug)]
pub struct ProgramTracker {
    volumes: VolumeMap,
    options: ProgramOptions,
    open: HashMap<u64, Open>,
    quiet: HashMap<String, SystemTime>,
}

impl ProgramTracker {
    /// A tracker with these options.
    pub fn new(volumes: VolumeMap, options: ProgramOptions) -> Self {
        ProgramTracker {
            volumes,
            options,
            open: HashMap::new(),
            quiet: HashMap::new(),
        }
    }

    /// Handles one raw event.
    pub fn handle(&mut self, event: &RawFileEvent) -> Option<ProgramSeen> {
        if self.options.ignore_pids.contains(&event.header.pid) {
            return None;
        }
        match &event.kind {
            RawKind::Create {
                file_object,
                file_name,
                create_options,
            } => {
                self.open.remove(file_object);
                let (path, interest) = self.wanted(file_name)?;
                if self.open.len() >= MAX_REMEMBERED {
                    self.open.clear();
                }
                let fresh = !matches!(create_options >> 24, FILE_OPEN | FILE_OPEN_IF);
                self.open.insert(
                    *file_object,
                    Open {
                        path: path.clone(),
                        reported: fresh,
                    },
                );
                if fresh {
                    return self.changed(path);
                }
                if interest == Interest::Changes
                    || starts_with_any(&path, &self.options.only_changes)
                {
                    return None;
                }
                self.opened(path, event.header.timestamp)
            }
            RawKind::Write { file_object } | RawKind::Rename { file_object } => {
                let open = self.open.get_mut(file_object)?;
                if std::mem::replace(&mut open.reported, true) {
                    return None;
                }
                let path = open.path.clone();
                self.changed(path)
            }
            // The last bytes may be written long after the first, so say so again.
            RawKind::Close { file_object } => {
                let open = self.open.remove(file_object)?;
                open.reported.then(|| self.changed(open.path)).flatten()
            }
            RawKind::RenamePath { path, .. } => {
                let (path, _) = self.wanted(path)?;
                self.changed(path)
            }
            RawKind::Read { .. } | RawKind::SetDelete { .. } | RawKind::DeletePath { .. } => None,
        }
    }

    fn wanted(&self, kernel_path: &str) -> Option<(String, Interest)> {
        let interest = interest(&kernel_path.to_lowercase())?;
        let path = self.volumes.to_normalized_dos(kernel_path)?;
        (!starts_with_any(&path, &self.options.ignore)).then_some((path, interest))
    }

    fn changed(&mut self, path: String) -> Option<ProgramSeen> {
        // Its next open is worth a look even if it was looked at just now.
        self.quiet.remove(&path);
        Some(ProgramSeen {
            path: path.into(),
            changed: true,
        })
    }

    fn opened(&mut self, path: String, now: SystemTime) -> Option<ProgramSeen> {
        let recent = self
            .quiet
            .get(&path)
            .is_some_and(|t| now.duration_since(*t).unwrap_or_default() < QUIET);
        if recent {
            return None;
        }
        if self.quiet.len() >= MAX_REMEMBERED {
            self.quiet.clear();
        }
        self.quiet.insert(path.clone(), now);
        Some(ProgramSeen {
            path: path.into(),
            changed: false,
        })
    }
}

fn starts_with_any(path: &str, folders: &[String]) -> bool {
    folders.iter().any(|f| path.starts_with(f.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::EventHeader;
    use std::time::UNIX_EPOCH;

    const OPEN: u32 = FILE_OPEN << 24;
    /// `FILE_OVERWRITE_IF`, what copying and downloading use.
    const NEW: u32 = 5 << 24;

    fn tracker() -> ProgramTracker {
        ProgramTracker::new(
            VolumeMap::from_entries([(r"\Device\HarddiskVolume3", "C:")]),
            ProgramOptions::new(
                r"C:\Windows",
                &[r"C:\Windows".into(), r"C:\Program Files".into()],
                r"C:\ProgramData\PoisAV",
            ),
        )
    }

    fn at(t: &mut ProgramTracker, secs: u64, kind: RawKind) -> Option<(String, bool)> {
        t.handle(&RawFileEvent {
            header: EventHeader {
                pid: 1,
                tid: 1,
                timestamp: UNIX_EPOCH + Duration::from_secs(1_800_000_000 + secs),
            },
            kind,
        })
        .map(|s| (s.path.to_string_lossy().into_owned(), s.changed))
    }

    fn create(path: &str, options: u32) -> RawKind {
        RawKind::Create {
            file_object: 1,
            file_name: format!(r"\Device\HarddiskVolume3\{path}"),
            create_options: options,
        }
    }

    #[test]
    fn a_new_program_is_reported_when_created_and_when_complete() {
        let mut t = tracker();
        let app = Some((r"c:\users\p\app.exe".to_string(), true));
        assert_eq!(at(&mut t, 0, create(r"Users\P\App.exe", NEW)), app);
        assert_eq!(at(&mut t, 0, RawKind::Write { file_object: 1 }), None);
        assert_eq!(at(&mut t, 9, RawKind::Close { file_object: 1 }), app);
    }

    #[test]
    fn an_existing_program_that_is_changed_is_reported() {
        let mut t = tracker();
        at(&mut t, 0, create(r"Users\P\app.exe", OPEN));
        let changed = at(&mut t, 0, RawKind::Write { file_object: 1 });
        assert!(changed.unwrap().1);
        assert!(at(&mut t, 0, RawKind::Close { file_object: 1 }).is_some());
    }

    #[test]
    fn opening_is_reported_once_a_minute_unless_the_file_changed() {
        let mut t = tracker();
        let opened = |t: &mut _, s| at(t, s, create(r"Users\P\app.exe", OPEN));
        assert!(!opened(&mut t, 0).unwrap().1);
        assert_eq!(opened(&mut t, 30), None);
        assert!(opened(&mut t, 61).is_some());
        at(&mut t, 62, create(r"Users\P\app.exe", NEW));
        assert!(!opened(&mut t, 63).unwrap().1);
    }

    #[test]
    fn a_renamed_download_is_reported_under_its_new_name() {
        let mut t = tracker();
        assert_eq!(
            at(
                &mut t,
                0,
                create(r"Users\P\Downloads\a.exe.crdownload", NEW)
            ),
            None
        );
        let got = at(
            &mut t,
            1,
            RawKind::RenamePath {
                file_object: 1,
                path: r"\Device\HarddiskVolume3\Users\P\Downloads\a.exe".into(),
            },
        );
        assert_eq!(got, Some((r"c:\users\p\downloads\a.exe".into(), true)));
    }

    #[test]
    fn protected_folders_only_count_when_changed() {
        let mut t = tracker();
        assert_eq!(
            at(&mut t, 0, create(r"Windows\System32\cmd.exe", OPEN)),
            None
        );
        assert!(at(&mut t, 0, create(r"Windows\System32\new.exe", NEW)).is_some());
        // A folder whose name only begins the same is not protected.
        assert!(at(&mut t, 0, create(r"Program Files Fake\a.exe", OPEN)).is_some());
        for ignored in [r"Windows\WinSxS\x\a.dll", r"ProgramData\PoisAV\Undo\a.exe"] {
            assert_eq!(at(&mut t, 0, create(ignored, NEW)), None, "{ignored}");
        }
    }

    #[test]
    fn poisav_opening_files_to_scan_them_is_ignored() {
        let mut t = tracker();
        t.options.ignore_pids = vec![1];
        assert_eq!(at(&mut t, 0, create(r"Users\P\a.exe", OPEN)), None);
    }

    #[test]
    fn other_files_only_count_in_downloads() {
        let mut t = tracker();
        assert_eq!(
            at(&mut t, 0, create(r"Users\P\Documents\a.docm", NEW)),
            None
        );
        assert!(at(&mut t, 0, create(r"Users\P\Downloads\a.docm", NEW)).is_some());
        assert_eq!(
            at(&mut t, 0, create(r"Users\P\Downloads\b.docm", OPEN)),
            None
        );
        assert_eq!(at(&mut t, 0, create(r"Users\P\lib.dll", OPEN)), None);
        assert!(at(&mut t, 0, create(r"Users\P\lib.dll", NEW)).is_some());
    }

    #[test]
    fn memory_is_bounded() {
        let mut t = tracker();
        for i in 0..20_000u64 {
            t.handle(&RawFileEvent {
                header: EventHeader {
                    pid: 1,
                    tid: 1,
                    timestamp: UNIX_EPOCH,
                },
                kind: RawKind::Create {
                    file_object: i,
                    file_name: format!(r"\Device\HarddiskVolume3\a\{i}.exe"),
                    create_options: OPEN,
                },
            });
        }
        assert!(t.open.len() <= MAX_REMEMBERED && t.quiet.len() <= MAX_REMEMBERED);
    }
}
