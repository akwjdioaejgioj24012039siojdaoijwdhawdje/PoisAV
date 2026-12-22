//! The admin API: JSON requests and responses sent over the named pipe.
//!
//! One request per connection: the client writes one JSON object and a newline,
//! the service answers with one JSON object and a newline, and closes.
//!
//! ```text
//! > {"request":"decide","id":3,"choice":"kill"}
//! < {"ok":true,"data":{ ...the incident... }}
//! ```

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use poisav_decoys::{DecoyManager, DecoyStatus, PlantOutcome};
use poisav_response::{AutostartStore, ProcessOps, Quarantine};
use poisav_trust::SignatureVerifier;
use poisav_vault::Vault;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::config::SettingView;
use crate::events::{Event, EventId, EventSink};
use crate::incidents::{Incident, Level, State};
use crate::pipeline::{Choice, Pipeline};
use crate::policy::WatchOnlyState;
use crate::scanning::{ScannerStatus, Scanning};
use crate::snapshots::{SnapshotStatus, SnapshotThread};

/// Requests larger than this are refused.
pub const MAX_REQUEST: usize = 64 * 1024;

/// A request to the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case")]
pub enum Request {
    /// Is it running, and how is it set up?
    Status,
    /// Incident summaries. Ignored and watch-only ones only with `all`.
    Incidents {
        /// Include incidents that were only logged.
        #[serde(default)]
        all: bool,
    },
    /// One incident in full, with its evidence.
    Evidence {
        /// Incident id.
        id: u64,
    },
    /// Answer a pending "suspend and ask".
    Decide {
        /// Incident id.
        id: u64,
        /// Kill or resume.
        choice: Choice,
    },
    /// The quarantine vault's contents.
    QuarantineList,
    /// Restore a quarantined file.
    QuarantineRestore {
        /// Vault item id.
        id: String,
        /// Restore here instead of the original path.
        #[serde(default)]
        to: Option<PathBuf>,
        /// Replace an existing file.
        #[serde(default)]
        force: bool,
    },
    /// Plant decoys in a folder. The sensor picks them up straight away.
    DecoysPlant {
        /// The folder.
        dir: PathBuf,
        /// How many.
        count: usize,
    },
    /// Check every decoy is still there and unchanged.
    DecoysVerify,
    /// Turn watch-only mode on or off (until the service restarts).
    SetWatchOnly {
        /// On or off.
        on: bool,
    },
}

/// The service's answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    /// Whether the request worked.
    pub ok: bool,
    /// Why not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The result.
    #[serde(default)]
    pub data: Value,
}

impl Response {
    /// Success.
    pub fn ok(data: Value) -> Self {
        Response {
            ok: true,
            error: None,
            data,
        }
    }

    /// Failure.
    pub fn err(message: impl Into<String>) -> Self {
        Response {
            ok: false,
            error: Some(message.into()),
            data: Value::Null,
        }
    }

    /// The data, or the error as `Err`.
    pub fn into_result(self) -> Result<Value, String> {
        if self.ok {
            Ok(self.data)
        } else {
            Err(self
                .error
                .unwrap_or_else(|| "the service reported an error".into()))
        }
    }
}

/// Parses one request line. Errors are returned as an error response.
pub fn parse_request(line: &[u8]) -> Result<Request, Response> {
    if line.len() > MAX_REQUEST {
        return Err(Response::err("request too large"));
    }
    serde_json::from_slice(line).map_err(|e| Response::err(format!("bad request: {e}")))
}

/// What `status` reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// PoisAV version.
    pub version: String,
    /// The service's process id.
    pub pid: u32,
    /// When it started (Unix ms).
    pub started_unix_ms: u64,
    /// Watch-only mode.
    pub watch_only: bool,
    /// Why it is on or off.
    pub watch_only_reason: String,
    /// While the first-install trial runs: when it ends (Unix ms).
    pub watch_only_trial_ends_unix_ms: Option<u64>,
    /// Set when `poisav watch-only on|off` overrode it until the next restart.
    pub watch_only_overridden: bool,
    /// Every setting, its value and where it came from (policy, config file,
    /// default).
    pub settings: Vec<SettingView>,
    /// Problems applying policy or config.
    pub settings_warnings: Vec<String>,
    /// Whether the ETW sensor is running.
    pub sensor_running: bool,
    /// Why not, if it isn't.
    pub sensor_problem: Option<String>,
    /// Decoys being watched.
    pub decoys: usize,
    /// Events ETW dropped since the sensor started.
    pub lost_events: u64,
    /// Decoy accesses handled.
    pub accesses: u64,
    /// Incidents kept.
    pub incidents: usize,
    /// Incidents waiting for an administrator.
    pub pending: Vec<u64>,
    /// The known-malware scanner, if it is on.
    #[serde(default)]
    pub scanner: Option<ScannerStatus>,
    /// Snapshots for recovering files, if they are on.
    #[serde(default)]
    pub snapshots: Option<SnapshotStatus>,
    /// The data folder.
    pub data_dir: PathBuf,
}

/// One line of `poisav incidents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentSummary {
    /// Incident id.
    pub id: u64,
    /// Process id.
    pub pid: u32,
    /// Program file.
    pub image: Option<PathBuf>,
    /// First access (Unix ms).
    pub first_seen_unix_ms: u64,
    /// Latest access (Unix ms).
    pub last_seen_unix_ms: u64,
    /// Accesses reported.
    pub accesses: u64,
    /// Different decoys touched.
    pub distinct_decoys: u64,
    /// Strongest decision.
    pub level: Level,
    /// Where it stands.
    pub state: State,
    /// When a pending question times out.
    pub deadline_unix_ms: Option<u64>,
    /// The reason that decided it.
    pub reason: Option<String>,
}

impl From<&Incident> for IncidentSummary {
    fn from(i: &Incident) -> Self {
        IncidentSummary {
            id: i.id,
            pid: i.pid,
            image: i.image.clone(),
            first_seen_unix_ms: i.first_seen_unix_ms,
            last_seen_unix_ms: i.last_seen_unix_ms,
            accesses: i.accesses,
            distinct_decoys: i.distinct_decoys,
            level: i.level,
            state: i.state,
            deadline_unix_ms: i.deadline_unix_ms,
            reason: (!i.deciding_reason.is_empty()).then(|| i.deciding_reason.clone()),
        }
    }
}

/// Live facts the sensor loop shares with the API.
#[derive(Debug, Default)]
pub struct Shared {
    /// When the service started (Unix ms).
    pub started_unix_ms: u64,
    /// Sensor running.
    pub sensor_running: AtomicBool,
    /// Why the sensor isn't running.
    pub sensor_problem: Mutex<Option<String>>,
    /// Decoys watched.
    pub decoys: AtomicUsize,
    /// ETW events lost.
    pub lost_events: AtomicU64,
    /// Set when the decoy registry changed and the sensor should reload it.
    pub reload: AtomicBool,
    /// Watch-only mode as policy, config and the trial decide it.
    pub watch_only_state: Mutex<Option<WatchOnlyState>>,
    /// Set by `poisav watch-only on|off`; wins until the service restarts.
    pub watch_only_override: Mutex<Option<bool>>,
    /// The effective settings.
    pub settings: Mutex<Vec<SettingView>>,
    /// Problems applying policy or config.
    pub settings_warnings: Mutex<Vec<String>>,
    /// The known-malware scanner, if it is on.
    pub scanner: Option<Scanning>,
    /// Takes snapshots for recovering files, if that is on.
    pub snapshots: Option<SnapshotThread>,
}

/// Everything a request handler needs besides the pipeline.
pub struct Context<'a> {
    /// Live facts.
    pub shared: &'a Shared,
    /// The decoy registry.
    pub registry: &'a Path,
    /// The data folder.
    pub data_dir: &'a Path,
    /// Opens the quarantine vault.
    pub vault: &'a (dyn Fn() -> Result<Vault, String> + Sync),
    /// Where events go.
    pub events: &'a dyn EventSink,
}

/// Answers one request.
pub fn handle<O, A, Q, V>(
    pipeline: &Mutex<Pipeline<O, A, Q, V>>,
    ctx: &Context<'_>,
    request: Request,
) -> Response
where
    O: ProcessOps,
    A: AutostartStore,
    Q: Quarantine,
    V: SignatureVerifier,
{
    match run(pipeline, ctx, request) {
        Ok(v) => Response::ok(v),
        Err(e) => Response::err(e),
    }
}

fn run<O, A, Q, V>(
    pipeline: &Mutex<Pipeline<O, A, Q, V>>,
    ctx: &Context<'_>,
    request: Request,
) -> Result<Value, String>
where
    O: ProcessOps,
    A: AutostartStore,
    Q: Quarantine,
    V: SignatureVerifier,
{
    let lock = || {
        pipeline
            .lock()
            .map_err(|_| "the pipeline crashed; restart the service".to_string())
    };
    match request {
        Request::Status => {
            let p = lock()?;
            let s = ctx.shared;
            let wo = s.watch_only_state.lock().ok().and_then(|g| g.clone());
            let overridden = s.watch_only_override.lock().ok().and_then(|g| *g).is_some();
            let status = Status {
                version: env!("CARGO_PKG_VERSION").to_string(),
                pid: std::process::id(),
                started_unix_ms: s.started_unix_ms,
                watch_only: p.watch_only(),
                watch_only_reason: if overridden {
                    "set by `poisav watch-only` until the service restarts".to_string()
                } else {
                    wo.as_ref().map_or_else(String::new, |w| w.reason.clone())
                },
                watch_only_trial_ends_unix_ms: wo
                    .as_ref()
                    .filter(|w| w.on && !overridden)
                    .and_then(|w| w.trial_ends_unix_ms),
                watch_only_overridden: overridden,
                settings: s.settings.lock().map(|g| g.clone()).unwrap_or_default(),
                settings_warnings: s
                    .settings_warnings
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default(),
                sensor_running: s.sensor_running.load(Ordering::SeqCst),
                sensor_problem: s.sensor_problem.lock().ok().and_then(|g| g.clone()),
                decoys: s.decoys.load(Ordering::SeqCst),
                lost_events: s.lost_events.load(Ordering::SeqCst),
                accesses: p.accesses(),
                incidents: p.incidents().count(),
                pending: p
                    .incidents()
                    .filter(|i| i.state.is_pending())
                    .map(|i| i.id)
                    .collect(),
                scanner: s.scanner.as_ref().map(Scanning::status),
                snapshots: s.snapshots.as_ref().map(SnapshotThread::status),
                data_dir: ctx.data_dir.to_path_buf(),
            };
            to_json(&status)
        }
        Request::Incidents { all } => {
            let p = lock()?;
            let list: Vec<IncidentSummary> = p
                .incidents()
                .filter(|i| all || !matches!(i.state, State::Logged | State::WatchOnly))
                .map(IncidentSummary::from)
                .collect();
            to_json(&list)
        }
        Request::Evidence { id } => {
            let p = lock()?;
            let inc = p.incident(id).ok_or_else(|| format!("no incident {id}"))?;
            to_json(inc)
        }
        Request::Decide { id, choice } => {
            let mut p = lock()?;
            let inc = p.decide(id, choice)?.clone();
            p.flush();
            to_json(&inc)
        }
        Request::SetWatchOnly { on } => {
            lock()?.set_watch_only(on);
            if let Ok(mut o) = ctx.shared.watch_only_override.lock() {
                *o = Some(on);
            }
            Ok(json!({ "watch_only": on }))
        }
        Request::QuarantineList => {
            let items = (ctx.vault)()?.list().map_err(|e| e.to_string())?;
            to_json(&items)
        }
        Request::QuarantineRestore { id, to, force } => {
            let vault = (ctx.vault)()?;
            let item = vault.get(&id).map_err(|e| e.to_string())?;
            // Accept the file first, or the scanner takes it away again at once.
            let accept = ctx
                .shared
                .scanner
                .as_ref()
                .zip(poisav_scan::parse_sha256(&item.sha256));
            let newly = accept.is_some_and(|(scanner, hash)| scanner.allow(hash));
            let path = match vault.restore(&id, to.as_deref(), force) {
                Ok(path) => path,
                Err(e) => {
                    // An earlier restore of the same file still counts.
                    if let Some((scanner, hash)) = accept.filter(|_| newly) {
                        scanner.disallow(&hash);
                    }
                    return Err(e.to_string());
                }
            };
            if let Some((scanner, hash)) = accept {
                let note = format!("restored to {}", path.display());
                if let Err(e) = scanner.remember_allowed(&hash, &note) {
                    ctx.events.write(&Event::new(
                        EventId::ServiceProblem,
                        format!(
                            "{} was restored, but writing that down failed ({e}), so the scanner may take it again after a restart.",
                            path.display()
                        ),
                    ));
                }
            }
            Ok(json!({ "id": id, "restored_to": path }))
        }
        Request::DecoysPlant { dir, count } => {
            if count == 0 || count > 100 {
                return Err("count must be between 1 and 100".into());
            }
            let mut m = DecoyManager::open(ctx.registry).map_err(|e| e.to_string())?;
            match m.plant(&dir, count).map_err(|e| e.to_string())? {
                PlantOutcome::Planted(records) => {
                    ctx.shared.reload.store(true, Ordering::SeqCst);
                    ctx.events.write(
                        &Event::new(
                            EventId::DecoysPlanted,
                            format!(
                                "An administrator planted {} decoys in {}.",
                                records.len(),
                                dir.display()
                            ),
                        )
                        .field("folder", &dir)
                        .field("count", records.len())
                        .field(
                            "decoys",
                            records.iter().map(|r| &r.path).collect::<Vec<_>>(),
                        ),
                    );
                    Ok(json!({
                        "planted": records.iter().map(|r| &r.path).collect::<Vec<_>>()
                    }))
                }
                PlantOutcome::Skipped(reason) => Err(format!("skipped: {reason}")),
            }
        }
        Request::DecoysVerify => {
            let m = DecoyManager::open(ctx.registry).map_err(|e| e.to_string())?;
            let results = m.verify();
            report_integrity(ctx.events, &results);
            let entries: Vec<Value> = results
                .into_iter()
                .map(|e| {
                    let status = match e.status {
                        DecoyStatus::Intact => "intact".to_string(),
                        DecoyStatus::Missing => "missing".to_string(),
                        DecoyStatus::Modified => "modified".to_string(),
                        DecoyStatus::Unreadable(why) => format!("unreadable: {why}"),
                    };
                    json!({ "path": e.record.path, "status": status })
                })
                .collect();
            Ok(Value::Array(entries))
        }
    }
}

/// Writes one 1101 event per decoy that is missing, changed or unreadable.
pub fn report_integrity(events: &dyn EventSink, results: &[poisav_decoys::VerifyEntry]) {
    for e in results {
        let problem = match &e.status {
            DecoyStatus::Intact => continue,
            DecoyStatus::Missing => "is missing".to_string(),
            DecoyStatus::Modified => "has been changed".to_string(),
            DecoyStatus::Unreadable(why) => format!("can't be read ({why})"),
        };
        events.write(
            &Event::new(
                EventId::DecoyIntegrity,
                format!(
                    "The decoy {} {problem}. If no incident explains it, something changed it while PoisAV wasn't watching.",
                    e.record.path.display()
                ),
            )
            .field("decoy", &e.record.path)
            .field("problem", problem),
        );
    }
}

fn to_json<T: Serialize>(v: &T) -> Result<Value, String> {
    serde_json::to_value(v).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_have_a_stable_wire_format() {
        let cases = [
            (r#"{"request":"status"}"#, Request::Status),
            (
                r#"{"request":"incidents"}"#,
                Request::Incidents { all: false },
            ),
            (
                r#"{"request":"decide","id":3,"choice":"kill"}"#,
                Request::Decide {
                    id: 3,
                    choice: Choice::Kill,
                },
            ),
            (
                r#"{"request":"decide","id":3,"choice":"resume"}"#,
                Request::Decide {
                    id: 3,
                    choice: Choice::Resume,
                },
            ),
            (
                r#"{"request":"quarantine_restore","id":"1-ab"}"#,
                Request::QuarantineRestore {
                    id: "1-ab".into(),
                    to: None,
                    force: false,
                },
            ),
            (
                r#"{"request":"set_watch_only","on":true}"#,
                Request::SetWatchOnly { on: true },
            ),
        ];
        for (text, want) in cases {
            assert_eq!(parse_request(text.as_bytes()).unwrap(), want, "{text}");
            let back = serde_json::to_string(&want).unwrap();
            assert_eq!(parse_request(back.as_bytes()).unwrap(), want);
        }
    }

    #[test]
    fn bad_requests_are_answered_with_errors() {
        for bad in [
            &b"not json"[..],
            br#"{"request":"format_disk"}"#,
            br#"{"request":"decide","id":3,"choice":"maybe"}"#,
        ] {
            let r = parse_request(bad).unwrap_err();
            assert!(!r.ok);
            assert!(r.error.unwrap().starts_with("bad request"));
        }
        let big = vec![b' '; MAX_REQUEST + 1];
        assert_eq!(
            parse_request(&big).unwrap_err().error.as_deref(),
            Some("request too large")
        );
    }

    #[test]
    fn responses_round_trip() {
        let ok = Response::ok(json!({"a": 1}));
        let text = serde_json::to_string(&ok).unwrap();
        assert_eq!(text, r#"{"ok":true,"data":{"a":1}}"#);
        let err: Response = serde_json::from_str(r#"{"ok":false,"error":"nope"}"#).unwrap();
        assert_eq!(err.into_result(), Err("nope".to_string()));
    }
}
