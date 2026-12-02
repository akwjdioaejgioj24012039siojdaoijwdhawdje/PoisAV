//! The real event source: a named, real-time ETW session on the
//! Microsoft-Windows-Kernel-File provider.
//!
//! Event IDs, keywords and field names below were read from the provider manifest
//! on Windows 11 (`wevtutil gp Microsoft-Windows-Kernel-File /ge /gm` and
//! `Get-WinEvent -ListProvider Microsoft-Windows-Kernel-File`). See docs/sensor.md.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows::core::HSTRING;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_FLUSH, EVENT_TRACE_PROPERTIES,
};

use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{stop_trace_by_name, TraceProperties, TraceTrait, UserTrace};
use ferrisetw::EventRecord;

use crate::error::{Result, SensorError};
use crate::event::{EventHeader, RawFileEvent, RawKind};
use crate::sensor::{EventSource, RawHandler};

/// Microsoft-Windows-Kernel-File.
pub const KERNEL_FILE_PROVIDER: &str = "edd08927-9cc4-4e65-b970-c2560fb5c289";
/// Name of PoisAV's ETW session, visible in `logman query -ets`.
pub const SESSION_NAME: &str = "PoisAV-FileSensor";

/// Keywords from the manifest.
pub mod keywords {
    /// Create (12), Cleanup, Close (14), SetDelete (18), Rename (19) and many others.
    pub const FILEIO: u64 = 0x20;
    /// Create (12).
    pub const CREATE: u64 = 0x80;
    /// Read (15).
    pub const READ: u64 = 0x100;
    /// Write (16).
    pub const WRITE: u64 = 0x200;
    /// DeletePath (26).
    pub const DELETE_PATH: u64 = 0x400;
    /// RenamePath (27) and SetLinkPath (28).
    pub const RENAME_SETLINK_PATH: u64 = 0x800;
}

/// Event IDs from the manifest.
pub mod event_ids {
    /// Create: Irp, FileObject, IssuingThreadId, CreateOptions, CreateAttributes, ShareAccess, FileName.
    pub const CREATE: u16 = 12;
    /// Close: Irp, FileObject, FileKey, IssuingThreadId.
    pub const CLOSE: u16 = 14;
    /// Read: ByteOffset, Irp, FileObject, FileKey, IssuingThreadId, IOSize, IOFlags, ExtraFlags.
    pub const READ: u16 = 15;
    /// Write: same fields as Read.
    pub const WRITE: u16 = 16;
    /// SetDelete: Irp, FileObject, FileKey, ExtraInformation, IssuingThreadId, InfoClass.
    pub const SET_DELETE: u16 = 18;
    /// Rename: same fields as SetDelete.
    pub const RENAME: u16 = 19;
    /// DeletePath: as SetDelete plus FilePath.
    pub const DELETE_PATH: u16 = 26;
    /// RenamePath: as Rename plus FilePath.
    pub const RENAME_PATH: u16 = 27;
}

/// 100-nanosecond ticks between 1601-01-01 (the FILETIME epoch) and 1970-01-01.
const FILETIME_UNIX_OFFSET_100NS: i64 = 116_444_736_000_000_000;

/// How often the session's partly filled buffers are pushed to us by default.
///
/// ETW hands events to a real-time consumer one buffer at a time: when a buffer is
/// full, or when the session's flush timer fires (at most once a second). On a quiet
/// machine a lone decoy read can sit in a half-empty buffer until the next tick,
/// which is where the ~0.5 s delays measured on 2 Dec 2026 came from. Flushing
/// explicitly every 100 ms caps that wait.
pub const DEFAULT_FLUSH_INTERVAL: Duration = Duration::from_millis(100);

/// Loss counters ETW reports for the session.
#[derive(Debug, Default)]
pub struct LostEvents {
    events: AtomicU32,
    realtime_buffers: AtomicU32,
}

impl LostEvents {
    /// Events ETW could not store because every buffer was full.
    pub fn events(&self) -> u32 {
        self.events.load(Ordering::Relaxed)
    }
    /// Whole buffers dropped before the consumer read them.
    pub fn realtime_buffers(&self) -> u32 {
        self.realtime_buffers.load(Ordering::Relaxed)
    }
}

struct Flusher {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

/// The ETW event source.
pub struct EtwSource {
    trace: Option<UserTrace>,
    flush_interval: Option<Duration>,
    flusher: Option<Flusher>,
    lost: Arc<LostEvents>,
}

impl Default for EtwSource {
    fn default() -> Self {
        EtwSource {
            trace: None,
            flush_interval: Some(DEFAULT_FLUSH_INTERVAL),
            flusher: None,
            lost: Arc::default(),
        }
    }
}

impl EtwSource {
    /// A source that has not started yet, flushing every [`DEFAULT_FLUSH_INTERVAL`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Changes the explicit flush interval; `None` relies on ETW's own 1 s timer.
    pub fn with_flush_interval(mut self, interval: Option<Duration>) -> Self {
        self.flush_interval = interval;
        self
    }

    /// Loss counters, updated on every explicit flush.
    pub fn lost_events(&self) -> &LostEvents {
        &self.lost
    }
}

impl EventSource for EtwSource {
    fn start(&mut self, handler: RawHandler) -> Result<()> {
        if !crate::win::is_elevated() {
            return Err(SensorError::NotElevated);
        }
        // A session with our name may be left over from a crash. Sessions outlive
        // their process, so stop it first; it's fine if there is none.
        let _ = stop_trace_by_name(SESSION_NAME);

        let handler = Arc::new(Mutex::new(handler));
        let filter = EventFilter::ByEventIds(vec![
            event_ids::CREATE,
            event_ids::CLOSE,
            event_ids::READ,
            event_ids::WRITE,
            event_ids::SET_DELETE,
            event_ids::RENAME,
            event_ids::DELETE_PATH,
            event_ids::RENAME_PATH,
        ]);
        let provider = Provider::by_guid(KERNEL_FILE_PROVIDER)
            .any(
                keywords::FILEIO
                    | keywords::CREATE
                    | keywords::READ
                    | keywords::WRITE
                    | keywords::DELETE_PATH
                    | keywords::RENAME_SETLINK_PATH,
            )
            .add_filter(filter)
            .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
                if let Some(event) = parse(record, locator) {
                    if let Ok(mut handler) = handler.lock() {
                        handler(&event);
                    }
                }
            })
            .build();

        // Small buffers fill (and so reach us) sooner; many of them leave room for
        // bursts so ETW doesn't drop events: 16 KB x up to 512 = 8 MB.
        let properties = TraceProperties {
            buffer_size: 16,
            min_buffer: 64,
            max_buffer: 512,
            flush_timer: Duration::from_secs(1),
            ..Default::default()
        };
        let trace = UserTrace::new()
            .named(SESSION_NAME.to_string())
            .set_trace_properties(properties)
            .enable(provider)
            .start_and_process()
            .map_err(|e| SensorError::Etw(format!("{e:?}")))?;
        self.trace = Some(trace);

        if let Some(interval) = self.flush_interval {
            let stop = Arc::new(AtomicBool::new(false));
            let thread = {
                let stop = stop.clone();
                let lost = self.lost.clone();
                std::thread::Builder::new()
                    .name("poisav-etw-flush".into())
                    .spawn(move || {
                        while !stop.load(Ordering::Relaxed) {
                            std::thread::sleep(interval);
                            if let Some((events, buffers)) = flush_session(SESSION_NAME) {
                                lost.events.store(events, Ordering::Relaxed);
                                lost.realtime_buffers.store(buffers, Ordering::Relaxed);
                            }
                        }
                    })
                    .map_err(|e| SensorError::Etw(format!("starting flush thread: {e}")))?
            };
            self.flusher = Some(Flusher { stop, thread });
        }
        Ok(())
    }

    fn stop(&mut self) {
        if let Some(flusher) = self.flusher.take() {
            flusher.stop.store(true, Ordering::Relaxed);
            let _ = flusher.thread.join();
        }
        if let Some(trace) = self.trace.take() {
            let _ = trace.stop();
        }
    }
}

impl Drop for EtwSource {
    fn drop(&mut self) {
        self.stop();
    }
}

/// How many events the session has delivered so far (for diagnostics).
pub fn events_handled(source: &EtwSource) -> usize {
    source.trace.as_ref().map_or(0, |t| t.events_handled())
}

/// Asks ETW to hand over every partly filled buffer of the named session now
/// (`EVENT_TRACE_CONTROL_FLUSH`). Returns the session's (events lost, real-time
/// buffers lost) counters, which the same call reports.
fn flush_session(name: &str) -> Option<(u32, u32)> {
    // EVENT_TRACE_PROPERTIES must be followed by room for the session name. Use u64s
    // so the struct is suitably aligned.
    const NAME_BYTES: usize = 1024 * 2;
    let total = size_of::<EVENT_TRACE_PROPERTIES>() + NAME_BYTES;
    let mut buf = vec![0u64; total.div_ceil(8)];
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    // SAFETY: `buf` is zeroed, aligned and large enough for the struct plus the
    // name area; it outlives the call.
    unsafe {
        (*props).Wnode.BufferSize = total as u32;
        (*props).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        let status = ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            &HSTRING::from(name),
            props,
            EVENT_TRACE_CONTROL_FLUSH,
        );
        (status == ERROR_SUCCESS).then(|| ((*props).EventsLost, (*props).RealTimeBuffersLost))
    }
}

fn parse(record: &EventRecord, locator: &SchemaLocator) -> Option<RawFileEvent> {
    let schema = locator.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    let file_object = || -> Option<u64> {
        let p: Pointer = parser.try_parse("FileObject").ok()?;
        Some(*p as u64)
    };
    let kind = match record.event_id() {
        event_ids::CREATE => RawKind::Create {
            file_object: file_object()?,
            file_name: parser.try_parse("FileName").ok()?,
            create_options: parser.try_parse("CreateOptions").ok()?,
        },
        event_ids::READ => RawKind::Read {
            file_object: file_object()?,
        },
        event_ids::WRITE => RawKind::Write {
            file_object: file_object()?,
        },
        event_ids::SET_DELETE => RawKind::SetDelete {
            file_object: file_object()?,
        },
        event_ids::RENAME => RawKind::Rename {
            file_object: file_object()?,
        },
        event_ids::DELETE_PATH => RawKind::DeletePath {
            file_object: file_object()?,
            path: parser.try_parse("FilePath").ok()?,
        },
        event_ids::RENAME_PATH => RawKind::RenamePath {
            file_object: file_object()?,
            path: parser.try_parse("FilePath").ok()?,
        },
        event_ids::CLOSE => RawKind::Close {
            file_object: file_object()?,
        },
        _ => return None,
    };
    Some(RawFileEvent {
        header: EventHeader {
            pid: record.process_id(),
            tid: record.thread_id(),
            timestamp: filetime_to_system_time(record.raw_timestamp()),
        },
        kind,
    })
}

/// ETW timestamps are FILETIMEs: 100-nanosecond ticks since 1601-01-01 UTC.
pub(crate) fn filetime_to_system_time(filetime: i64) -> SystemTime {
    let since_unix = filetime.saturating_sub(FILETIME_UNIX_OFFSET_100NS).max(0) as u64;
    UNIX_EPOCH + Duration::from_nanos(since_unix.saturating_mul(100))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_conversion() {
        // 2026-01-01T00:00:00Z is 1_767_225_600 s after the Unix epoch.
        let ft = FILETIME_UNIX_OFFSET_100NS + 1_767_225_600 * 10_000_000;
        assert_eq!(
            filetime_to_system_time(ft),
            UNIX_EPOCH + Duration::from_secs(1_767_225_600)
        );
    }
}
