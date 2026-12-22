//! Events: what PoisAV reports to the Windows Event Log and its JSON-lines log.
//!
//! Every event has a fixed, documented id (see `docs/logging.md`), so a SIEM can
//! alert on, say, 2103 "process killed" without parsing message text. The
//! message is plain English; the key facts (incident id, pid, program, decoy,
//! decision, reasons) are also attached as named fields.
//!
//! Code that reports events only sees the [`EventSink`] trait. The service
//! fans out to the Event Log and the JSON log; tests use [`MemorySink`].

use std::sync::{Arc, Mutex};

use serde::Serialize;
use serde_json::{Map, Value};

/// How serious an event is. Maps to the Event Log's entry types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Normal operation.
    Information,
    /// Something an administrator should look at.
    Warning,
    /// PoisAV acted against a program, or something failed.
    Error,
}

/// Every event PoisAV writes, with its fixed id. The ids never change meaning;
/// new events get new ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventId {
    /// 1000: the service started.
    ServiceStarted,
    /// 1001: the service stopped.
    ServiceStopped,
    /// 1002: the first-install watch-only period ended; PoisAV now acts.
    WatchOnlyEnded,
    /// 1100: decoys were planted.
    DecoysPlanted,
    /// 1101: a decoy is missing, changed or unreadable.
    DecoyIntegrity,
    /// 2000: a program touched a decoy (first access of an incident, or one
    /// that escalated it; later accesses are counted in the incident).
    DecoyAccess,
    /// 2001: a program damaged many documents that are not decoys.
    DocumentsDamaged,
    /// 2100: an incident was opened or escalated.
    IncidentOpened,
    /// 2101: a process tree was suspended.
    ProcessSuspended,
    /// 2102: a suspended process waits for an administrator's decision.
    NeedsDecision,
    /// 2103: a process tree was killed.
    ProcessKilled,
    /// 2104: an autostart entry was removed.
    AutostartRemoved,
    /// 2105: a file was quarantined (or quarantine failed; see `ok`).
    FileQuarantined,
    /// 2106: an administrator resolved an incident (kill or resume).
    ResolvedByAdmin,
    /// 2107: nobody answered a question in time.
    DecisionTimedOut,
    /// 2200: known malware was found in a file.
    MalwareFound,
    /// 2201: a file looks like something malware does. Nothing was done.
    SuspiciousFile,
    /// 2300: snapshots PoisAV keeps for recovery were deleted by something else.
    SnapshotsDeleted,
    /// 3000: ETW dropped events; some decoy accesses may have been missed.
    EtwEventsLost,
    /// 3001: the sensor could not start or stopped unexpectedly.
    SensorError,
    /// 3002: another service problem (vault, pipe, folder permissions, config).
    ServiceProblem,
    /// 4000: watch-only mode: PoisAV would have acted, but didn't.
    WouldHaveActed,
}

impl EventId {
    /// Every id, in order.
    pub const ALL: [EventId; 22] = [
        EventId::ServiceStarted,
        EventId::ServiceStopped,
        EventId::WatchOnlyEnded,
        EventId::DecoysPlanted,
        EventId::DecoyIntegrity,
        EventId::DecoyAccess,
        EventId::DocumentsDamaged,
        EventId::IncidentOpened,
        EventId::ProcessSuspended,
        EventId::NeedsDecision,
        EventId::ProcessKilled,
        EventId::AutostartRemoved,
        EventId::FileQuarantined,
        EventId::ResolvedByAdmin,
        EventId::DecisionTimedOut,
        EventId::MalwareFound,
        EventId::SuspiciousFile,
        EventId::SnapshotsDeleted,
        EventId::EtwEventsLost,
        EventId::SensorError,
        EventId::ServiceProblem,
        EventId::WouldHaveActed,
    ];

    /// The number in the Event Log.
    pub fn code(self) -> u32 {
        match self {
            EventId::ServiceStarted => 1000,
            EventId::ServiceStopped => 1001,
            EventId::WatchOnlyEnded => 1002,
            EventId::DecoysPlanted => 1100,
            EventId::DecoyIntegrity => 1101,
            EventId::DecoyAccess => 2000,
            EventId::DocumentsDamaged => 2001,
            EventId::IncidentOpened => 2100,
            EventId::ProcessSuspended => 2101,
            EventId::NeedsDecision => 2102,
            EventId::ProcessKilled => 2103,
            EventId::AutostartRemoved => 2104,
            EventId::FileQuarantined => 2105,
            EventId::ResolvedByAdmin => 2106,
            EventId::DecisionTimedOut => 2107,
            EventId::MalwareFound => 2200,
            EventId::SuspiciousFile => 2201,
            EventId::SnapshotsDeleted => 2300,
            EventId::EtwEventsLost => 3000,
            EventId::SensorError => 3001,
            EventId::ServiceProblem => 3002,
            EventId::WouldHaveActed => 4000,
        }
    }

    /// The entry type it is written with.
    pub fn severity(self) -> Severity {
        match self {
            EventId::ServiceStarted
            | EventId::ServiceStopped
            | EventId::WatchOnlyEnded
            | EventId::DecoysPlanted
            | EventId::DecoyAccess
            | EventId::ProcessSuspended
            | EventId::AutostartRemoved
            | EventId::FileQuarantined
            | EventId::ResolvedByAdmin => Severity::Information,
            EventId::DecoyIntegrity
            | EventId::DocumentsDamaged
            | EventId::IncidentOpened
            | EventId::NeedsDecision
            | EventId::DecisionTimedOut
            | EventId::SuspiciousFile
            | EventId::SnapshotsDeleted
            | EventId::EtwEventsLost
            | EventId::WouldHaveActed => Severity::Warning,
            EventId::ProcessKilled
            | EventId::MalwareFound
            | EventId::SensorError
            | EventId::ServiceProblem => Severity::Error,
        }
    }
}

/// One event.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// Which event.
    pub id: EventId,
    /// Plain English.
    pub message: String,
    /// Key facts, by name: `incident`, `pid`, `image`, `decoy`, `decision`,
    /// `reasons`, ...
    pub fields: Map<String, Value>,
}

impl Event {
    /// An event with a message and no fields yet.
    pub fn new(id: EventId, message: impl Into<String>) -> Self {
        Event {
            id,
            message: message.into(),
            fields: Map::new(),
        }
    }

    /// Adds a field. Values that can't be turned into JSON are skipped.
    pub fn field(mut self, name: &str, value: impl Serialize) -> Self {
        if let Ok(v) = serde_json::to_value(value) {
            self.fields.insert(name.to_string(), v);
        }
        self
    }

    /// The message followed by one `name: value` line per field, as written to
    /// the Event Log.
    pub fn text(&self) -> String {
        let mut out = self.message.clone();
        if !self.fields.is_empty() {
            out.push_str("\r\n");
        }
        for (k, v) in &self.fields {
            let v = match v {
                Value::String(s) => s.clone(),
                Value::Array(items) => items
                    .iter()
                    .map(|i| match i {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join("; "),
                other => other.to_string(),
            };
            out.push_str(&format!("\r\n{k}: {v}"));
        }
        out
    }

    /// The event as one JSON object, for the JSON-lines log.
    pub fn to_json(&self, unix_ms: u64) -> Value {
        let mut m = Map::new();
        m.insert(
            "time".into(),
            Value::String(crate::format_utc(
                std::time::UNIX_EPOCH + std::time::Duration::from_millis(unix_ms),
            )),
        );
        m.insert("unix_ms".into(), unix_ms.into());
        m.insert("event_id".into(), self.id.code().into());
        m.insert(
            "event".into(),
            serde_json::to_value(self.id).unwrap_or(Value::Null),
        );
        m.insert(
            "severity".into(),
            serde_json::to_value(self.id.severity()).unwrap_or(Value::Null),
        );
        m.insert("message".into(), Value::String(self.message.clone()));
        m.insert("fields".into(), Value::Object(self.fields.clone()));
        Value::Object(m)
    }
}

/// Somewhere events go.
pub trait EventSink: Send + Sync {
    /// Records one event. Failures are swallowed: logging must never stop
    /// PoisAV from protecting the machine.
    fn write(&self, event: &Event);
}

impl<T: EventSink + ?Sized> EventSink for Arc<T> {
    fn write(&self, event: &Event) {
        (**self).write(event)
    }
}

/// Drops every event.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullSink;

impl EventSink for NullSink {
    fn write(&self, _event: &Event) {}
}

/// Keeps events in memory, for tests.
#[derive(Debug, Default)]
pub struct MemorySink {
    events: Mutex<Vec<Event>>,
}

impl MemorySink {
    /// Everything written so far.
    pub fn events(&self) -> Vec<Event> {
        self.events.lock().map(|e| e.clone()).unwrap_or_default()
    }

    /// The ids written so far, in order.
    pub fn codes(&self) -> Vec<u32> {
        self.events().iter().map(|e| e.id.code()).collect()
    }
}

impl EventSink for MemorySink {
    fn write(&self, event: &Event) {
        if let Ok(mut e) = self.events.lock() {
            e.push(event.clone());
        }
    }
}

/// Writes to several sinks.
#[derive(Default)]
pub struct FanOut(pub Vec<Arc<dyn EventSink>>);

impl EventSink for FanOut {
    fn write(&self, event: &Event) {
        for s in &self.0 {
            s.write(event);
        }
    }
}

#[cfg(windows)]
pub use win::{register_source, unregister_source, EventLogSink, MESSAGE_FILE};

#[cfg(windows)]
mod win {
    use std::io;

    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows::Win32::System::EventLog::{
        DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE,
        EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE,
    };

    use super::{Event, EventSink, Severity};

    /// The message file registered for the source: a DLL that ships with the
    /// .NET Framework on every supported Windows version, whose message for
    /// every id is just "%1". So each event shows exactly the text PoisAV
    /// wrote, without PoisAV having to compile its own message table.
    pub const MESSAGE_FILE: &str =
        r"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll";

    const SOURCES_KEY: &str = r"SYSTEM\CurrentControlSet\Services\EventLog\Application";

    /// Writes to the Application log under a source name.
    pub struct EventLogSink {
        handle: isize,
    }

    // The handle is only used through ReportEventW, which is thread-safe.
    unsafe impl Send for EventLogSink {}
    unsafe impl Sync for EventLogSink {}

    impl EventLogSink {
        /// Opens the source. Works without registration (Windows then shows a
        /// "description not found" note before the text) and without admin.
        pub fn open(source: &str) -> io::Result<Self> {
            let h = unsafe { RegisterEventSourceW(None, &HSTRING::from(source)) }
                .map_err(io::Error::from)?;
            Ok(EventLogSink {
                handle: h.0 as isize,
            })
        }
    }

    impl EventSink for EventLogSink {
        fn write(&self, event: &Event) {
            let kind = match event.id.severity() {
                Severity::Information => EVENTLOG_INFORMATION_TYPE,
                Severity::Warning => EVENTLOG_WARNING_TYPE,
                Severity::Error => EVENTLOG_ERROR_TYPE,
            };
            // The Event Log limits one string to 31,839 characters.
            let mut text: String = event.text();
            if text.chars().count() > 31_000 {
                text = text.chars().take(31_000).collect::<String>() + "...";
            }
            let text = HSTRING::from(text);
            let strings = [PCWSTR(text.as_ptr())];
            unsafe {
                let _ = ReportEventW(
                    windows::Win32::Foundation::HANDLE(self.handle as *mut core::ffi::c_void),
                    kind,
                    0,
                    event.id.code(),
                    None,
                    0,
                    Some(&strings),
                    None,
                );
            }
        }
    }

    impl Drop for EventLogSink {
        fn drop(&mut self) {
            unsafe {
                let _ = DeregisterEventSource(windows::Win32::Foundation::HANDLE(
                    self.handle as *mut core::ffi::c_void,
                ));
            }
        }
    }

    fn check(err: windows::Win32::Foundation::WIN32_ERROR) -> io::Result<()> {
        if err.is_ok() {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(err.0 as i32))
        }
    }

    /// Registers `source` in the Application log with [`MESSAGE_FILE`]. Needs
    /// administrator rights.
    pub fn register_source(source: &str) -> io::Result<()> {
        let mut key = HKEY::default();
        let path = HSTRING::from(format!(r"{SOURCES_KEY}\{source}"));
        check(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                &path,
                None,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut key,
                None,
            )
        })?;
        let file: Vec<u8> = MESSAGE_FILE
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let types = 7u32.to_le_bytes(); // error | warning | information
        let result = check(unsafe {
            RegSetValueExW(
                key,
                &HSTRING::from("EventMessageFile"),
                None,
                REG_EXPAND_SZ,
                Some(&file),
            )
        })
        .and_then(|()| {
            check(unsafe {
                RegSetValueExW(
                    key,
                    &HSTRING::from("TypesSupported"),
                    None,
                    REG_DWORD,
                    Some(&types),
                )
            })
        });
        unsafe {
            let _ = RegCloseKey(key);
        }
        result
    }

    /// Removes the registration. Needs administrator rights. Not registered is
    /// fine.
    pub fn unregister_source(source: &str) -> io::Result<()> {
        let path = HSTRING::from(format!(r"{SOURCES_KEY}\{source}"));
        let err = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, &path) };
        if err == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        check(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_are_unique_and_documented_ranges_hold() {
        let codes: HashSet<u32> = EventId::ALL.iter().map(|e| e.code()).collect();
        assert_eq!(codes.len(), EventId::ALL.len());
        for e in EventId::ALL {
            let range = match e.code() {
                1000..=1999 => "service and decoys",
                2000..=2999 => "detections and responses",
                3000..=3999 => "sensor and service problems",
                4000..=4999 => "watch-only",
                _ => panic!("{e:?} is outside the documented ranges"),
            };
            assert!(!range.is_empty());
        }
    }

    #[test]
    fn the_brief_ids_are_fixed() {
        let want = [
            (EventId::ServiceStarted, 1000),
            (EventId::ServiceStopped, 1001),
            (EventId::DecoysPlanted, 1100),
            (EventId::DecoyIntegrity, 1101),
            (EventId::DecoyAccess, 2000),
            (EventId::DocumentsDamaged, 2001),
            (EventId::MalwareFound, 2200),
            (EventId::SuspiciousFile, 2201),
            (EventId::SnapshotsDeleted, 2300),
            (EventId::IncidentOpened, 2100),
            (EventId::ProcessSuspended, 2101),
            (EventId::NeedsDecision, 2102),
            (EventId::ProcessKilled, 2103),
            (EventId::AutostartRemoved, 2104),
            (EventId::FileQuarantined, 2105),
            (EventId::ResolvedByAdmin, 2106),
            (EventId::EtwEventsLost, 3000),
            (EventId::SensorError, 3001),
            (EventId::WouldHaveActed, 4000),
        ];
        for (id, code) in want {
            assert_eq!(id.code(), code, "{id:?}");
        }
    }

    #[test]
    fn text_lists_fields_after_the_message() {
        let e = Event::new(EventId::ProcessKilled, "Killed invoice.exe.")
            .field("incident", 3)
            .field("pid", 2000)
            .field("reasons", ["unsigned", "in Downloads"]);
        assert_eq!(
            e.text(),
            "Killed invoice.exe.\r\n\r\nincident: 3\r\npid: 2000\r\nreasons: unsigned; in Downloads"
        );
    }

    #[test]
    fn json_has_id_name_severity_and_fields() {
        let e = Event::new(EventId::NeedsDecision, "Waiting.").field("incident", 7);
        let j = e.to_json(1_796_202_123_045);
        assert_eq!(j["event_id"], 2102);
        assert_eq!(j["event"], "needs_decision");
        assert_eq!(j["severity"], "warning");
        assert_eq!(j["time"], "2026-12-02 09:02:03.045Z");
        assert_eq!(j["fields"]["incident"], 7);
    }

    #[test]
    fn sinks_fan_out() {
        let a = Arc::new(MemorySink::default());
        let b = Arc::new(MemorySink::default());
        let fan = FanOut(vec![a.clone(), b.clone(), Arc::new(NullSink)]);
        fan.write(&Event::new(EventId::ServiceStarted, "up"));
        assert_eq!(a.codes(), vec![1000]);
        assert_eq!(b.codes(), vec![1000]);
    }
}
