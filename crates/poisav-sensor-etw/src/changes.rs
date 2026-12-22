//! Spots a process that changes many documents, decoys or not.
//!
//! The decoy trap only works if ransomware walks into it. This watches the same
//! event stream for the thing ransomware can't avoid: changing the user's files.
//! It counts, per process, how many different documents were written, renamed or
//! deleted, and hands out the latest ones when there are enough to be worth a look.
//!
//! Counting proves nothing by itself, because backup, sync and zip programs also
//! change many files. Whether the files were *damaged* is decided by reading them,
//! which happens elsewhere (`poisav_service::damage`), not on the event thread.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use crate::event::{EventHeader, RawFileEvent, RawKind};
use crate::paths::VolumeMap;

/// File types worth attacking whose contents can be told from scrambled data.
const DOCUMENT_EXTENSIONS: &[&str] = &[
    "7z", "accdb", "avi", "bmp", "cr2", "csv", "doc", "docm", "docx", "dwg", "epub", "flac", "gif",
    "gz", "heic", "jpeg", "jpg", "kdbx", "md", "mdb", "mkv", "mov", "mp3", "mp4", "nef", "odp",
    "ods", "odt", "ogg", "pdf", "png", "pptm", "pptx", "ppt", "psd", "pst", "rar", "rtf", "sqlite",
    "tif", "tiff", "txt", "wav", "webp", "xls", "xlsm", "xlsx", "zip",
];

/// Suffixes looked past to find the document type, as in
/// `report.docx.id-1A2B.[mail@example.com].locked`.
const MAX_SUFFIXES: usize = 6;

/// The document a (lower-case) path is about: the path itself if it has a document
/// extension, or the path without the suffixes added after one, so
/// `c:\a\report.docx.locked` is about `c:\a\report.docx`. `None` for other files.
pub fn document_of(path: &str) -> Option<&str> {
    let name_start = path.rfind(['\\', '/']).map_or(0, |i| i + 1);
    // Office's hidden owner files (`~$report.docx`) are not documents.
    if path[name_start..].starts_with("~$") {
        return None;
    }
    let mut rest = path;
    for _ in 0..=MAX_SUFFIXES {
        let dot = rest.rfind('.').filter(|&d| d > name_start)?;
        if DOCUMENT_EXTENSIONS.contains(&&rest[dot + 1..]) {
            return Some(rest);
        }
        rest = &rest[..dot];
    }
    None
}

/// Knobs for [`ChangeTracker`].
#[derive(Debug, Clone)]
pub struct ChangeOptions {
    /// Different documents a process must change before it is reported.
    pub first_check: usize,
    /// While its files keep turning out fine, a busy process is reported after
    /// twice as many changes each time, up to this many.
    pub max_check: usize,
    /// After this long without a report, `first_check` applies again.
    pub calm_after: Duration,
    /// A process that changes nothing for this long is forgotten.
    pub forget_after: Duration,
    /// How many of the latest documents a report lists.
    pub listed: usize,
    /// Most open documents remembered at once. Oldest are dropped first.
    pub max_open: usize,
    /// Processes whose activity is ignored, such as PoisAV itself.
    pub ignore_pids: Vec<u32>,
}

impl Default for ChangeOptions {
    fn default() -> Self {
        ChangeOptions {
            first_check: 10,
            max_check: 160,
            calm_after: Duration::from_secs(60),
            forget_after: Duration::from_secs(600),
            listed: 16,
            max_open: 16_384,
            ignore_pids: vec![std::process::id()],
        }
    }
}

/// A process changed many documents. Not proof of anything yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MassChange {
    /// The process.
    pub pid: u32,
    /// The thread that made the latest change.
    pub tid: u32,
    /// How many different documents it has changed.
    pub changed: usize,
    /// The latest of them (normalized paths, original names without any suffix
    /// that was added), newest last.
    pub documents: Vec<PathBuf>,
    /// When the latest change happened.
    pub timestamp: SystemTime,
}

#[derive(Debug)]
struct Open {
    document: String,
    pid: u32,
    seq: u64,
}

#[derive(Debug)]
struct Activity {
    seen: HashSet<String>,
    changed: usize,
    latest: VecDeque<String>,
    since_check: usize,
    next_check: usize,
    last_check: Option<SystemTime>,
    last_change: SystemTime,
}

/// Paths kept per process to count each document once. After that many the set
/// starts afresh, so memory stays bounded.
const MAX_SEEN: usize = 4096;
/// Processes followed at once.
const MAX_PROCESSES: usize = 1024;

/// Counts changed documents per process.
#[derive(Debug)]
pub struct ChangeTracker {
    volumes: VolumeMap,
    options: ChangeOptions,
    open: HashMap<u64, Open>,
    order: VecDeque<(u64, u64)>,
    seq: u64,
    processes: HashMap<u32, Activity>,
}

impl ChangeTracker {
    /// A tracker with these options.
    pub fn new(volumes: VolumeMap, options: ChangeOptions) -> Self {
        ChangeTracker {
            volumes,
            options,
            open: HashMap::new(),
            order: VecDeque::new(),
            seq: 0,
            processes: HashMap::new(),
        }
    }

    /// Handles one raw event. Returns a report when a process has changed enough
    /// documents since its last one.
    pub fn handle(&mut self, event: &RawFileEvent) -> Option<MassChange> {
        let header = event.header;
        match &event.kind {
            RawKind::Create {
                file_object,
                file_name,
                ..
            } => {
                match self.document(file_name) {
                    Some(document) => self.remember(*file_object, document, header.pid),
                    // The address may belong to an open we missed the close of.
                    None => {
                        self.open.remove(file_object);
                    }
                }
                None
            }
            RawKind::Write { file_object }
            | RawKind::Rename { file_object }
            | RawKind::SetDelete { file_object } => self.changed_open(header, *file_object),
            RawKind::RenamePath { file_object, path }
            | RawKind::DeletePath { file_object, path } => {
                if self.open.contains_key(file_object) {
                    return self.changed_open(header, *file_object);
                }
                let document = self.document(path)?;
                self.changed(header, header.pid, document)
            }
            RawKind::Close { file_object } => {
                self.open.remove(file_object);
                None
            }
            RawKind::Read { .. } => None,
        }
    }

    fn document(&self, kernel_path: &str) -> Option<String> {
        // Most files aren't documents, so look at the name before mapping the path.
        document_of(&kernel_path.to_lowercase())?;
        let path = self.volumes.to_normalized_dos(kernel_path)?;
        document_of(&path).map(str::to_string)
    }

    fn remember(&mut self, file_object: u64, document: String, pid: u32) {
        self.seq += 1;
        self.open.insert(
            file_object,
            Open {
                document,
                pid,
                seq: self.seq,
            },
        );
        self.order.push_back((file_object, self.seq));
        let current = |open: &HashMap<u64, Open>, (fo, seq): (u64, u64)| {
            open.get(&fo).is_some_and(|o| o.seq == seq)
        };
        while self.open.len() > self.options.max_open {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if current(&self.open, oldest) {
                self.open.remove(&oldest.0);
            }
        }
        // Closed files leave their place in the queue behind.
        if self.order.len() > 2 * self.options.max_open {
            let open = &self.open;
            self.order.retain(|&o| current(open, o));
        }
    }

    fn changed_open(&mut self, header: EventHeader, file_object: u64) -> Option<MassChange> {
        let open = self.open.get(&file_object)?;
        // Windows writes cached and memory-mapped data to disk from its own System
        // process. The program that opened the file is the one that changed it.
        let pid = if matches!(header.pid, 0 | 4) {
            open.pid
        } else {
            header.pid
        };
        let document = open.document.clone();
        self.changed(header, pid, document)
    }

    fn changed(&mut self, header: EventHeader, pid: u32, document: String) -> Option<MassChange> {
        if matches!(pid, 0 | 4) || self.options.ignore_pids.contains(&pid) {
            return None;
        }
        let now = header.timestamp;
        let passed = |since: SystemTime| now.duration_since(since).unwrap_or_default();
        if self.processes.len() >= MAX_PROCESSES && !self.processes.contains_key(&pid) {
            let idlest = self
                .processes
                .iter()
                .min_by_key(|(_, a)| a.last_change)
                .map(|(p, _)| *p)?;
            self.processes.remove(&idlest);
        }
        if self
            .processes
            .get(&pid)
            .is_some_and(|a| passed(a.last_change) >= self.options.forget_after)
        {
            self.processes.remove(&pid);
        }
        let activity = self.processes.entry(pid).or_insert_with(|| Activity {
            seen: HashSet::new(),
            changed: 0,
            latest: VecDeque::new(),
            since_check: 0,
            next_check: self.options.first_check,
            last_check: None,
            last_change: now,
        });
        activity.last_change = now;
        if activity.seen.contains(&document) {
            return None;
        }
        if activity.seen.len() >= MAX_SEEN {
            activity.seen.clear();
        }
        activity.seen.insert(document.clone());
        activity.changed += 1;
        activity.since_check += 1;
        activity.latest.push_back(document);
        if activity.latest.len() > self.options.listed {
            activity.latest.pop_front();
        }
        if activity
            .last_check
            .is_some_and(|t| passed(t) >= self.options.calm_after)
        {
            activity.next_check = self.options.first_check;
            activity.last_check = None;
        }
        if activity.since_check < activity.next_check {
            return None;
        }
        activity.since_check = 0;
        activity.next_check = (activity.next_check * 2).min(self.options.max_check);
        activity.last_check = Some(now);
        Some(MassChange {
            pid,
            tid: header.tid,
            changed: activity.changed,
            documents: activity.latest.iter().map(PathBuf::from).collect(),
            timestamp: now,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    fn tracker() -> ChangeTracker {
        ChangeTracker::new(
            VolumeMap::from_entries([(r"\Device\HarddiskVolume3", "C:")]),
            ChangeOptions {
                ignore_pids: vec![42],
                ..Default::default()
            },
        )
    }

    fn ev(pid: u32, secs: u64, kind: RawKind) -> RawFileEvent {
        RawFileEvent {
            header: EventHeader {
                pid,
                tid: 7,
                timestamp: UNIX_EPOCH + Duration::from_secs(1_800_000_000 + secs),
            },
            kind,
        }
    }

    fn device(name: &str) -> String {
        format!(r"\Device\HarddiskVolume3\Users\Pois\Documents\{name}")
    }

    fn create(fo: u64, name: &str) -> RawKind {
        RawKind::Create {
            file_object: fo,
            file_name: device(name),
            create_options: 1 << 24,
        }
    }

    /// Opens, changes and closes file `i`.
    fn change(
        t: &mut ChangeTracker,
        pid: u32,
        secs: u64,
        i: u64,
        name: &str,
    ) -> Option<MassChange> {
        t.handle(&ev(pid, secs, create(i, name)));
        let got = t.handle(&ev(pid, secs, RawKind::Write { file_object: i }));
        t.handle(&ev(pid, secs, RawKind::Close { file_object: i }));
        got
    }

    #[test]
    fn finds_the_document_behind_added_suffixes() {
        for (path, document) in [
            (r"c:\a\report.docx", Some(r"c:\a\report.docx")),
            (r"c:\a\report.docx.locked", Some(r"c:\a\report.docx")),
            (
                r"c:\a\report.docx.id-1e.[me@mail.com].arrow",
                Some(r"c:\a\report.docx"),
            ),
            (r"c:\a\program.exe", None),
            (r"c:\my.docx\program.exe", None),
            (r"c:\a\~$report.docx", None),
            (r"c:\a\noextension", None),
            (r"c:\a\.txt", None),
        ] {
            assert_eq!(document_of(path), document, "{path}");
        }
    }

    #[test]
    fn ten_changed_documents_are_reported_once() {
        let mut t = tracker();
        for i in 0..9 {
            assert_eq!(change(&mut t, 100, i, i, &format!("Report {i}.docx")), None);
        }
        let got = change(&mut t, 100, 9, 9, "Report 9.docx").unwrap();
        assert_eq!((got.pid, got.changed, got.documents.len()), (100, 10, 10));
        assert_eq!(
            got.documents[9],
            PathBuf::from(r"c:\users\pois\documents\report 9.docx")
        );
        assert_eq!(change(&mut t, 100, 10, 10, "Report 10.docx"), None);
    }

    #[test]
    fn saving_the_same_document_again_and_again_counts_once() {
        let mut t = tracker();
        for i in 0..50 {
            assert_eq!(change(&mut t, 100, i, i, "Thesis.docx"), None);
        }
    }

    #[test]
    fn a_locked_copy_and_the_deleted_original_are_one_document() {
        let mut t = tracker();
        for i in 0..9u64 {
            assert_eq!(change(&mut t, 1, i, i, &format!("{i}.pdf.locked")), None);
            t.handle(&ev(1, i, create(500, &format!("{i}.pdf"))));
            assert_eq!(
                t.handle(&ev(1, i, RawKind::SetDelete { file_object: 500 })),
                None
            );
        }
        let got = change(&mut t, 1, 9, 9, "9.pdf.locked").unwrap();
        assert_eq!(got.changed, 10);
        assert!(got.documents[9].to_string_lossy().ends_with(r"\9.pdf"));
    }

    #[test]
    fn reading_and_other_file_types_do_not_count() {
        let mut t = tracker();
        for i in 0..50 {
            t.handle(&ev(1, i, create(i, &format!("{i}.docx"))));
            assert_eq!(t.handle(&ev(1, i, RawKind::Read { file_object: i })), None);
            assert_eq!(change(&mut t, 1, i, 1000 + i, &format!("{i}.dll")), None);
        }
    }

    #[test]
    fn processes_are_counted_apart() {
        let mut t = tracker();
        for i in 0..18 {
            let pid = 100 + (i % 2) as u32;
            assert_eq!(change(&mut t, pid, i, i, &format!("{i}.docx")), None);
        }
    }

    #[test]
    fn writes_by_the_kernel_belong_to_the_program_that_opened_the_file() {
        let mut t = tracker();
        let mut got = None;
        for i in 0..10 {
            t.handle(&ev(66, i, create(i, &format!("{i}.xlsx"))));
            got = t.handle(&ev(4, i, RawKind::Write { file_object: i }));
        }
        assert_eq!(got.unwrap().pid, 66);
    }

    #[test]
    fn a_busy_process_is_reported_less_and_less_until_it_calms_down() {
        let mut t = tracker();
        let mut at = Vec::new();
        for i in 0..800u64 {
            if change(&mut t, 1, 0, i, &format!("{i}.txt")).is_some() {
                at.push(i + 1);
            }
        }
        assert_eq!(at, [10, 30, 70, 150, 310, 470, 630, 790]);
        // A minute later ten changes are enough again.
        let n = (0..10)
            .filter(|i| change(&mut t, 1, 61, 900 + i, &format!("b{i}.txt")).is_some())
            .count();
        assert_eq!(n, 1);
    }

    #[test]
    fn slow_changes_still_add_up_but_a_long_pause_starts_over() {
        let mut t = tracker();
        // One every 5 minutes.
        let slow = (0..10)
            .filter_map(|i| change(&mut t, 1, i * 300, i, &format!("{i}.jpg")))
            .count();
        assert_eq!(slow, 1);
        // One every 10 minutes is forgotten each time.
        let slower = (0..30)
            .filter_map(|i| change(&mut t, 2, i * 600, i, &format!("{i}.jpg")))
            .count();
        assert_eq!(slower, 0);
    }

    #[test]
    fn ignored_processes_are_silent() {
        let mut t = tracker();
        for i in 0..50 {
            assert_eq!(change(&mut t, 42, i, i, &format!("{i}.docx")), None);
        }
    }

    #[test]
    fn memory_is_bounded() {
        let mut t = tracker();
        t.options.max_open = 8;
        for i in 0..1000 {
            t.handle(&ev(1, 0, create(i, &format!("{i}.docx"))));
        }
        for i in 1000..2000 {
            change(&mut t, i as u32, 0, i, "a.docx");
        }
        for i in 5000..9000 {
            change(&mut t, i as u32, 0, i, "a.docx");
        }
        assert!(t.open.len() <= 8);
        assert!(t.order.len() <= 17, "{}", t.order.len());
        assert!(t.processes.len() <= MAX_PROCESSES);
        // The newest open still works.
        t.handle(&ev(1, 0, create(9999, "new.docx")));
        assert!(t.open.contains_key(&9999));
    }
}
