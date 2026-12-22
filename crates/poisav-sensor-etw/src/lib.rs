//! Watches file access through Event Tracing for Windows (ETW) and reports touches on
//! decoy files.
//!
//! The pieces, in the order an event flows through them:
//!
//! 1. [`EtwSource`] runs a real-time ETW session on the Microsoft-Windows-Kernel-File
//!    provider and turns each event into a [`RawFileEvent`].
//! 2. [`Tracker`] remembers which FILE_OBJECTs belong to decoys (only `Create` events
//!    carry a path) and turns later reads, writes, renames and deletes into
//!    [`DecoyAccess`] values.
//! 3. [`Sensor`] wires a source to a tracker and hands out a channel of accesses.
//!
//! [`ChangeTracker`] looks at the same events for processes that change many documents,
//! whether or not they are decoys.
//!
//! The source sits behind the [`EventSource`] trait so everything after it can be
//! tested without ETW or administrator rights. See `docs/sensor.md`.

mod changes;
mod decoy_set;
mod error;
mod event;
mod paths;
mod programs;
mod sensor;
mod tracker;

#[cfg(windows)]
mod etw;
#[cfg(windows)]
mod win;

pub use changes::{document_of, ChangeOptions, ChangeTracker, MassChange};
pub use decoy_set::DecoySet;
pub use error::{Result, SensorError};
pub use event::{AccessKind, DecoyAccess, EventHeader, RawFileEvent, RawKind};
pub use paths::{normalize_dos_path, VolumeMap};
pub use programs::{ProgramOptions, ProgramSeen, ProgramTracker};
pub use sensor::{Detectors, EventSource, RawHandler, Sensor, SensorEvent};
pub use tracker::{SensorOptions, Tracker};

#[cfg(windows)]
pub use etw::{
    event_ids, events_handled, keywords, EtwSource, LostEvents, DEFAULT_FLUSH_INTERVAL,
    KERNEL_FILE_PROVIDER, SESSION_NAME,
};
#[cfg(windows)]
pub use win::{is_elevated, process_image_path};
