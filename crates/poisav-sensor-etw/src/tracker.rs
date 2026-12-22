//! Turns the raw stream of file events into decoy accesses.
//!
//! Only `Create` events say which file is being opened. Reads, writes, renames,
//! deletes and closes carry just a FILE_OBJECT address. So when a decoy is opened,
//! the tracker remembers its FILE_OBJECT, and maps later events back to the decoy.
//! Only decoy opens are remembered, which keeps the map tiny; it is also capped, and
//! entries are removed when the FILE_OBJECT is closed.

use std::collections::HashMap;
use std::path::PathBuf;

use crate::decoy_set::DecoySet;
use crate::event::{AccessKind, DecoyAccess, EventHeader, RawFileEvent, RawKind};
use crate::paths::VolumeMap;

/// `FILE_DELETE_ON_CLOSE` in CreateOptions.
const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
/// Create dispositions (top byte of CreateOptions) that truncate an existing file.
const FILE_SUPERSEDE: u32 = 0;
const FILE_OVERWRITE: u32 = 4;
const FILE_OVERWRITE_IF: u32 = 5;

/// Knobs for the sensor.
#[derive(Debug, Clone)]
pub struct SensorOptions {
    /// Report plain opens of a decoy (no read or write). Off by default: Explorer,
    /// thumbnailers, backup and antivirus software open files all the time.
    pub report_opens: bool,
    /// Most FILE_OBJECTs to remember at once. Oldest are dropped first.
    pub max_tracked: usize,
    /// Processes whose activity is ignored, such as PoisAV itself.
    pub ignore_pids: Vec<u32>,
}

impl Default for SensorOptions {
    fn default() -> Self {
        SensorOptions {
            report_opens: false,
            max_tracked: 4096,
            ignore_pids: vec![std::process::id()],
        }
    }
}

#[derive(Debug)]
struct Tracked {
    decoy: PathBuf,
    /// Who opened it.
    pid: u32,
    tid: u32,
    /// Which kinds were already reported for this open (bit set of `AccessKind`).
    reported: u8,
    /// Insertion order, used to drop the oldest entry when full.
    seq: u64,
}

/// The state machine between raw events and `DecoyAccess`.
#[derive(Debug)]
pub struct Tracker {
    decoys: DecoySet,
    volumes: VolumeMap,
    options: SensorOptions,
    open: HashMap<u64, Tracked>,
    seq: u64,
}

impl Tracker {
    /// A tracker for these decoys.
    pub fn new(decoys: DecoySet, volumes: VolumeMap, options: SensorOptions) -> Self {
        Tracker {
            decoys,
            volumes,
            options,
            open: HashMap::new(),
            seq: 0,
        }
    }

    /// How many FILE_OBJECTs are currently remembered.
    pub fn tracked(&self) -> usize {
        self.open.len()
    }

    /// Handles one raw event. Returns a decoy access if this event is one.
    ///
    /// Each kind of access is reported once per open of a file: a program that reads
    /// a decoy in a hundred small chunks produces one `Read`, not a hundred.
    pub fn handle(&mut self, event: &RawFileEvent) -> Option<DecoyAccess> {
        let header = event.header;
        match &event.kind {
            RawKind::Create {
                file_object,
                file_name,
                create_options,
            } => {
                let Some(decoy) = self.lookup(file_name) else {
                    // The address may belong to a FILE_OBJECT we missed the close of.
                    self.open.remove(file_object);
                    return None;
                };
                let dropped = self.remember(header, *file_object, decoy);
                let disposition = create_options >> 24;
                let kind = if matches!(
                    disposition,
                    FILE_SUPERSEDE | FILE_OVERWRITE | FILE_OVERWRITE_IF
                ) {
                    Some(AccessKind::Write)
                } else if create_options & FILE_DELETE_ON_CLOSE != 0 {
                    Some(AccessKind::Delete)
                } else if self.options.report_opens {
                    Some(AccessKind::Open)
                } else {
                    None
                };
                kind.and_then(|k| self.report(header, *file_object, k))
                    .or(dropped)
            }
            RawKind::Read { file_object } => self.report(header, *file_object, AccessKind::Read),
            RawKind::Write { file_object } => self.report(header, *file_object, AccessKind::Write),
            RawKind::SetDelete { file_object } => {
                self.report(header, *file_object, AccessKind::Delete)
            }
            RawKind::Rename { file_object } => {
                self.report(header, *file_object, AccessKind::Rename)
            }
            RawKind::DeletePath { file_object, path } => {
                self.report_by_path(header, *file_object, path, AccessKind::Delete)
            }
            RawKind::RenamePath { file_object, path } => {
                self.report_by_path(header, *file_object, path, AccessKind::Rename)
            }
            RawKind::Close { file_object } => {
                self.open.remove(file_object);
                None
            }
        }
    }

    fn lookup(&self, kernel_path: &str) -> Option<PathBuf> {
        let normalized = self.volumes.to_normalized_dos(kernel_path)?;
        self.decoys.get(&normalized).cloned()
    }

    /// Remembers an open of a decoy. If the table is full the oldest open is
    /// dropped. Later reads through it can't be seen, so if nothing was reported
    /// for it yet it is reported now, as an open: only a program trying to blind
    /// the sensor holds thousands of decoys open.
    fn remember(
        &mut self,
        header: EventHeader,
        file_object: u64,
        decoy: PathBuf,
    ) -> Option<DecoyAccess> {
        let mut dropped = None;
        if self.open.len() >= self.options.max_tracked && !self.open.contains_key(&file_object) {
            if let Some(oldest) = self.open.iter().min_by_key(|(_, t)| t.seq).map(|(k, _)| *k) {
                dropped = self
                    .open
                    .remove(&oldest)
                    .filter(|t| t.reported == 0 && !self.options.ignore_pids.contains(&t.pid))
                    .map(|t| DecoyAccess {
                        pid: t.pid,
                        tid: t.tid,
                        path: t.decoy,
                        kind: AccessKind::Open,
                        timestamp: header.timestamp,
                    });
            }
        }
        self.seq += 1;
        self.open.insert(
            file_object,
            Tracked {
                decoy,
                pid: header.pid,
                tid: header.tid,
                reported: 0,
                seq: self.seq,
            },
        );
        dropped
    }

    fn report(
        &mut self,
        header: EventHeader,
        file_object: u64,
        kind: AccessKind,
    ) -> Option<DecoyAccess> {
        if self.options.ignore_pids.contains(&header.pid) {
            return None;
        }
        let tracked = self.open.get_mut(&file_object)?;
        if tracked.reported & kind.bit() != 0 {
            return None;
        }
        tracked.reported |= kind.bit();
        Some(DecoyAccess {
            pid: header.pid,
            tid: header.tid,
            path: tracked.decoy.clone(),
            kind,
            timestamp: header.timestamp,
        })
    }

    /// For events that carry a path: use the FILE_OBJECT if we know it, otherwise
    /// match the path itself (the open may have happened before the sensor started).
    fn report_by_path(
        &mut self,
        header: EventHeader,
        file_object: u64,
        path: &str,
        kind: AccessKind,
    ) -> Option<DecoyAccess> {
        if !self.open.contains_key(&file_object) {
            let decoy = self.lookup(path)?;
            let dropped = self.remember(header, file_object, decoy);
            return self.report(header, file_object, kind).or(dropped);
        }
        self.report(header, file_object, kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    const DECOY: &str = r"C:\Users\Pois\Documents\!passwords.txt";
    const DEVICE_DECOY: &str = r"\Device\HarddiskVolume3\Users\Pois\Documents\!PASSWORDS.txt";

    fn tracker(options: SensorOptions) -> Tracker {
        Tracker::new(
            DecoySet::from_paths([DECOY]),
            VolumeMap::from_entries([(r"\Device\HarddiskVolume3", "C:")]),
            options,
        )
    }

    fn opts() -> SensorOptions {
        SensorOptions {
            ignore_pids: vec![],
            ..Default::default()
        }
    }

    fn ev(pid: u32, kind: RawKind) -> RawFileEvent {
        RawFileEvent {
            header: EventHeader {
                pid,
                tid: 7,
                timestamp: UNIX_EPOCH + Duration::from_secs(1_800_000_000),
            },
            kind,
        }
    }

    fn create(fo: u64, name: &str, options: u32) -> RawKind {
        RawKind::Create {
            file_object: fo,
            file_name: name.into(),
            create_options: options,
        }
    }

    /// FILE_OPEN (1) disposition, no special options.
    const OPEN_EXISTING: u32 = 1 << 24;

    #[test]
    fn open_then_read_reports_one_read() {
        let mut t = tracker(opts());
        assert_eq!(
            t.handle(&ev(100, create(0xA0, DEVICE_DECOY, OPEN_EXISTING))),
            None
        );
        let got = t
            .handle(&ev(100, RawKind::Read { file_object: 0xA0 }))
            .unwrap();
        assert_eq!(got.kind, AccessKind::Read);
        assert_eq!(got.pid, 100);
        assert_eq!(got.tid, 7);
        assert_eq!(got.path, PathBuf::from(DECOY));
        // A second read on the same open is not reported again.
        assert_eq!(
            t.handle(&ev(100, RawKind::Read { file_object: 0xA0 })),
            None
        );
        // A write still is.
        let w = t
            .handle(&ev(100, RawKind::Write { file_object: 0xA0 }))
            .unwrap();
        assert_eq!(w.kind, AccessKind::Write);
    }

    #[test]
    fn plain_open_only_reported_when_enabled() {
        let mut quiet = tracker(opts());
        assert_eq!(
            quiet.handle(&ev(1, create(1, DEVICE_DECOY, OPEN_EXISTING))),
            None
        );
        let mut loud = tracker(SensorOptions {
            report_opens: true,
            ..opts()
        });
        let got = loud
            .handle(&ev(1, create(1, DEVICE_DECOY, OPEN_EXISTING)))
            .unwrap();
        assert_eq!(got.kind, AccessKind::Open);
    }

    #[test]
    fn overwrite_and_delete_on_close_are_recognised_at_open() {
        let mut t = tracker(opts());
        let w = t
            .handle(&ev(1, create(1, DEVICE_DECOY, FILE_OVERWRITE_IF << 24)))
            .unwrap();
        assert_eq!(w.kind, AccessKind::Write);
        let d = t
            .handle(&ev(
                1,
                create(2, DEVICE_DECOY, OPEN_EXISTING | FILE_DELETE_ON_CLOSE),
            ))
            .unwrap();
        assert_eq!(d.kind, AccessKind::Delete);
    }

    #[test]
    fn rename_and_delete_map_back_through_file_object() {
        let mut t = tracker(opts());
        t.handle(&ev(1, create(5, DEVICE_DECOY, OPEN_EXISTING)));
        assert_eq!(
            t.handle(&ev(1, RawKind::Rename { file_object: 5 }))
                .unwrap()
                .kind,
            AccessKind::Rename
        );
        assert_eq!(
            t.handle(&ev(1, RawKind::SetDelete { file_object: 5 }))
                .unwrap()
                .kind,
            AccessKind::Delete
        );
        // DeletePath for the same open is the same delete: not reported twice.
        assert_eq!(
            t.handle(&ev(
                1,
                RawKind::DeletePath {
                    file_object: 5,
                    path: DEVICE_DECOY.into()
                }
            )),
            None
        );
    }

    #[test]
    fn delete_path_matches_without_a_seen_open() {
        let mut t = tracker(opts());
        let got = t
            .handle(&ev(
                1,
                RawKind::DeletePath {
                    file_object: 9,
                    path: DEVICE_DECOY.into(),
                },
            ))
            .unwrap();
        assert_eq!(got.kind, AccessKind::Delete);
    }

    #[test]
    fn other_files_are_ignored_and_not_tracked() {
        let mut t = tracker(opts());
        let other = r"\Device\HarddiskVolume3\Users\Pois\Documents\real.docx";
        assert_eq!(t.handle(&ev(1, create(3, other, OPEN_EXISTING))), None);
        assert_eq!(t.handle(&ev(1, RawKind::Read { file_object: 3 })), None);
        assert_eq!(t.tracked(), 0);
    }

    #[test]
    fn close_forgets_and_reused_address_is_not_confused() {
        let mut t = tracker(opts());
        t.handle(&ev(1, create(4, DEVICE_DECOY, OPEN_EXISTING)));
        t.handle(&ev(1, RawKind::Close { file_object: 4 }));
        assert_eq!(t.tracked(), 0);
        assert_eq!(t.handle(&ev(1, RawKind::Read { file_object: 4 })), None);
        // Address reused for an unrelated file, after a close we missed.
        t.handle(&ev(1, create(4, DEVICE_DECOY, OPEN_EXISTING)));
        t.handle(&ev(
            1,
            create(4, r"\Device\HarddiskVolume3\x.txt", OPEN_EXISTING),
        ));
        assert_eq!(t.handle(&ev(1, RawKind::Read { file_object: 4 })), None);
    }

    #[test]
    fn memory_is_bounded() {
        let mut t = tracker(SensorOptions {
            max_tracked: 3,
            ..opts()
        });
        for fo in 0..10 {
            t.handle(&ev(1, create(fo, DEVICE_DECOY, OPEN_EXISTING)));
        }
        assert_eq!(t.tracked(), 3);
        // The newest survive.
        assert!(t.handle(&ev(1, RawKind::Read { file_object: 9 })).is_some());
        assert!(t.handle(&ev(1, RawKind::Read { file_object: 0 })).is_none());
    }

    #[test]
    fn pushing_an_unread_open_out_of_the_table_is_reported() {
        // Otherwise a program could open a decoy, open thousands more to push the
        // first one out, and then read it through the forgotten handle unseen.
        let mut t = tracker(SensorOptions {
            max_tracked: 3,
            ..opts()
        });
        for fo in 0..3 {
            assert_eq!(
                t.handle(&ev(66, create(fo, DEVICE_DECOY, OPEN_EXISTING))),
                None
            );
        }
        let got = t
            .handle(&ev(77, create(3, DEVICE_DECOY, OPEN_EXISTING)))
            .unwrap();
        assert_eq!(got.kind, AccessKind::Open);
        assert_eq!(got.pid, 66, "the program whose open was dropped");
    }

    #[test]
    fn an_open_that_was_already_reported_is_dropped_quietly() {
        let mut t = tracker(SensorOptions {
            max_tracked: 1,
            ..opts()
        });
        t.handle(&ev(66, create(1, DEVICE_DECOY, OPEN_EXISTING)));
        t.handle(&ev(66, RawKind::Read { file_object: 1 })).unwrap();
        assert_eq!(
            t.handle(&ev(66, create(2, DEVICE_DECOY, OPEN_EXISTING))),
            None
        );
    }

    #[test]
    fn ignored_processes_are_silent() {
        let mut t = tracker(SensorOptions {
            ignore_pids: vec![42],
            ..opts()
        });
        t.handle(&ev(42, create(1, DEVICE_DECOY, OPEN_EXISTING)));
        assert_eq!(t.handle(&ev(42, RawKind::Read { file_object: 1 })), None);
    }
}
