//! Event types: what comes in from ETW, and what the sensor sends out.

use std::path::PathBuf;
use std::time::SystemTime;

/// Who caused an event, and when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventHeader {
    /// Process id from the ETW event header.
    pub pid: u32,
    /// Thread id from the ETW event header.
    pub tid: u32,
    /// When the kernel logged the event.
    pub timestamp: SystemTime,
}

/// A Microsoft-Windows-Kernel-File event, reduced to the fields the sensor uses.
///
/// `file_object` is the kernel address of the FILE_OBJECT for one open of a file.
/// Only `Create` (and the `*Path` events) carry a file name; the others carry only
/// `file_object`, which is why the sensor remembers which objects belong to decoys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawKind {
    /// Event 12: a file was opened or created.
    Create {
        /// The FILE_OBJECT for this open.
        file_object: u64,
        /// The path, usually in `\Device\HarddiskVolumeN\...` form.
        file_name: String,
        /// `CreateOptions`: the top 8 bits are the create disposition.
        create_options: u32,
    },
    /// Event 15: data was read.
    Read {
        /// The FILE_OBJECT read from.
        file_object: u64,
    },
    /// Event 16: data was written.
    Write {
        /// The FILE_OBJECT written to.
        file_object: u64,
    },
    /// Event 18: the file was marked for deletion.
    SetDelete {
        /// The FILE_OBJECT.
        file_object: u64,
    },
    /// Event 19: the file was renamed (no path in the event).
    Rename {
        /// The FILE_OBJECT.
        file_object: u64,
    },
    /// Event 26: a delete, with the file's path.
    DeletePath {
        /// The FILE_OBJECT.
        file_object: u64,
        /// The path of the file.
        path: String,
    },
    /// Event 27: a rename, with a path.
    RenamePath {
        /// The FILE_OBJECT.
        file_object: u64,
        /// The path in the event.
        path: String,
    },
    /// Event 14: the FILE_OBJECT was freed. Its address may be reused afterwards.
    Close {
        /// The FILE_OBJECT.
        file_object: u64,
    },
}

/// One raw event with its header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFileEvent {
    /// Who and when.
    pub header: EventHeader,
    /// What happened.
    pub kind: RawKind,
}

/// What a process did to a decoy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessKind {
    /// Opened, with no read or write seen yet. Only reported when asked for,
    /// because many harmless programs open files without reading them.
    Open,
    /// Read some of its contents.
    Read,
    /// Wrote to it, or opened it in a way that truncates it.
    Write,
    /// Renamed it.
    Rename,
    /// Deleted it, or marked it for deletion.
    Delete,
}

impl AccessKind {
    pub(crate) fn bit(self) -> u8 {
        match self {
            AccessKind::Open => 1,
            AccessKind::Read => 2,
            AccessKind::Write => 4,
            AccessKind::Rename => 8,
            AccessKind::Delete => 16,
        }
    }
}

/// A process touched a decoy. This is what the sensor sends out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyAccess {
    /// Process id.
    pub pid: u32,
    /// Thread id.
    pub tid: u32,
    /// The decoy, as written in the registry.
    pub path: PathBuf,
    /// What was done to it.
    pub kind: AccessKind,
    /// When the kernel logged it.
    pub timestamp: SystemTime,
}
