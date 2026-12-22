//! The detection pipeline: sensor event → trust engine → incident dedup →
//! response engine (which hands killed programs to the vault).
//!
//! Everything here goes through traits (`ProcessOps`, `AutostartStore`,
//! `Quarantine`, `SignatureVerifier`), so the whole chain is tested with fakes.
//! The Windows service plugs in the real parts.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use poisav_response::{
    AutostartStore, Outcome, ProcessOps, Quarantine, Responder, ResponseReport, TimeoutAction,
};
use poisav_sensor_etw::{AccessKind, DecoyAccess};
use poisav_trust::{Access, SignatureVerifier, TrustEngine};
use serde::{Deserialize, Serialize};

use crate::damage::Inspection;
use crate::events::{Event, EventId, EventSink, NullSink};
use crate::incidents::{Incident, IncidentLog, Level, Observation, Sighting, State};

/// The trust engine as the pipeline and the responder share it.
pub type SharedTrust<V> = Arc<TrustEngine<V>>;

/// Settings the pipeline needs.
#[derive(Debug, Clone)]
pub struct PipelineSettings {
    /// Accesses from the same process within this time join one incident.
    pub dedup_window: Duration,
    /// Most incidents kept.
    pub max_incidents: usize,
    /// How long a "suspend and ask" waits.
    pub ask_timeout: Duration,
    /// What happens when nobody answers.
    pub on_timeout: TimeoutAction,
    /// Where to write each incident as JSON, if anywhere.
    pub evidence_dir: Option<PathBuf>,
    /// The first incident id.
    pub first_id: u64,
}

/// An administrator's answer to a "suspend and ask".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    /// Kill the process tree and clean up.
    Kill,
    /// Let it continue.
    Resume,
}

/// What happened to one event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handled {
    /// The incident it belongs to.
    pub incident: u64,
    /// New, escalated, tried again or merged.
    pub observation: Observation,
    /// The decision the trust engine made for this access.
    pub level: Level,
    /// The response outcome, if a response ran.
    pub outcome: Option<Outcome>,
}

/// What a process did, from either detector.
struct Touch<'a> {
    pid: u32,
    timestamp: SystemTime,
    access: Access,
    decoy: Option<&'a Path>,
    damaged: &'a [PathBuf],
}

/// The pipeline. One per service.
pub struct Pipeline<O, A, Q, V: SignatureVerifier> {
    trust: SharedTrust<V>,
    responder: Responder<O, A, Q, SharedTrust<V>>,
    incidents: IncidentLog,
    settings: PipelineSettings,
    accesses: u64,
    dirty: std::collections::BTreeSet<u64>,
    events: Arc<dyn EventSink>,
}

impl<O, A, Q, V> Pipeline<O, A, Q, V>
where
    O: ProcessOps,
    A: AutostartStore,
    Q: Quarantine,
    V: SignatureVerifier,
{
    /// A pipeline over a trust engine and a responder that uses the same engine.
    pub fn new(
        trust: SharedTrust<V>,
        responder: Responder<O, A, Q, SharedTrust<V>>,
        settings: PipelineSettings,
    ) -> Self {
        Pipeline {
            trust,
            incidents: IncidentLog::new(
                settings.first_id,
                settings.dedup_window.as_millis() as u64,
                settings.max_incidents,
            ),
            responder,
            settings,
            accesses: 0,
            dirty: Default::default(),
            events: Arc::new(NullSink),
        }
    }

    /// Reports events (see `docs/logging.md`) to `sink`.
    pub fn with_events(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.events = sink;
        self
    }

    /// Handles one decoy access from the sensor.
    pub fn handle(&mut self, event: &DecoyAccess) -> Handled {
        self.accesses += 1;
        self.respond_to(&Touch {
            pid: event.pid,
            timestamp: event.timestamp,
            access: access_of(event.kind),
            decoy: Some(&event.path),
            damaged: &[],
        })
    }

    /// When a process started, if it is still running.
    pub fn process_started(&self, pid: u32) -> Option<u64> {
        self.responder.os().creation_time(pid)
    }

    /// Handles a finished look at the documents a process changed. `None` if they
    /// turned out fine, or if the process id now belongs to another process.
    pub fn handle_damage(&mut self, found: &Inspection) -> Option<Handled> {
        if !found.damage.is_attack() {
            return None;
        }
        let (change, damaged) = (&found.change, &found.damage.damaged);
        let now = self.process_started(change.pid);
        if now.is_some() && now != found.started {
            self.events.write(
                &Event::new(
                    EventId::DocumentsDamaged,
                    format!(
                        "A program that has already exited (process {}) damaged at least {} documents: they no longer look like documents.",
                        change.pid,
                        damaged.len()
                    ),
                )
                .field("pid", change.pid)
                .field("damaged", damaged),
            );
            return None;
        }
        Some(self.respond_to(&Touch {
            pid: change.pid,
            timestamp: change.timestamp,
            access: Access::Damage,
            decoy: None,
            damaged,
        }))
    }

    fn respond_to(&mut self, event: &Touch<'_>) -> Handled {
        let os = self.responder.os();
        let image = os.image_path(event.pid);
        let started = os.creation_time(event.pid);
        let parent = parent_image(os, event.pid);
        let access = event.access;
        let what = match event.decoy {
            Some(_) => "a decoy".to_string(),
            None => format!("at least {} documents", event.damaged.len()),
        };
        let verdict = self
            .trust
            .evaluate(Some(event.pid), image.as_deref(), parent.as_deref(), access)
            .verdict;
        let level = Level::from(verdict.decision);
        let watch_only = self.watch_only();
        let observation = self.incidents.observe(Sighting {
            pid: event.pid,
            started,
            image: image.as_deref(),
            decoy: event.decoy,
            damaged: event.damaged,
            kind: access.to_string(),
            level,
            reasons: &verdict.reasons,
            deciding_reason: &verdict.deciding_reason,
            at: unix_ms(event.timestamp),
            watch_only,
        });
        let id = observation.id();
        let mut outcome = None;
        if observation.needs_response() {
            let inc = self.incidents.get(id).expect("just observed");
            let program = program_name(image.as_deref());
            let seen = match event.decoy {
                Some(decoy) => Event::new(
                    EventId::DecoyAccess,
                    format!(
                        "{program} (process {}) {access} the decoy {}.",
                        event.pid,
                        decoy.display()
                    ),
                )
                .field("decoy", decoy),
                None => Event::new(
                    EventId::DocumentsDamaged,
                    format!(
                        "{program} (process {}) {access} {what}: they no longer look like documents.",
                        event.pid
                    ),
                )
                .field("damaged", event.damaged),
            };
            self.events.write(
                &seen
                    .field("incident", id)
                    .field("pid", event.pid)
                    .field("image", &image)
                    .field("access", access.to_string())
                    .field("decision", level)
                    .field("reasons", &verdict.reasons),
            );
            if level != Level::Ignore {
                let escalated = matches!(observation, Observation::Escalate(_));
                self.events.write(
                    &Event::new(
                        EventId::IncidentOpened,
                        format!(
                            "Incident {id} {}: {program} (process {}) {access} {what}. Decision: {}.{}",
                            match observation {
                                Observation::Escalate(_) => "escalated",
                                Observation::Retry(_) => "acted on again",
                                _ => "opened",
                            },
                            event.pid,
                            poisav_trust::Decision::from(level),
                            match inc.deciding_reason.as_str() {
                                "" => String::new(),
                                r => format!(" Reason: {r}."),
                            }
                        ),
                    )
                    .field("incident", id)
                    .field("pid", event.pid)
                    .field("image", &image)
                    .field("decoy", event.decoy)
                    .field("decision", level)
                    .field("escalated", escalated)
                    .field("accesses", inc.accesses)
                    .field("deciding_reason", &inc.deciding_reason)
                    .field("reasons", &inc.reasons),
                );
            }
            let (pid, level, reasons) = (inc.pid, inc.level, inc.reasons.clone());
            let report = self.responder.respond(pid, level.into(), &reasons);
            outcome = Some(report.outcome.clone());
            self.emit_report(id, level, &report);
            self.record(id, report, now_ms());
        }
        self.save(id);
        Handled {
            incident: id,
            observation,
            level,
            outcome,
        }
    }

    /// Reports what a response did: suspended, waiting, killed, autostarts
    /// removed, quarantined, or (watch-only) what would have happened.
    fn emit_report(&self, id: u64, level: Level, r: &ResponseReport) {
        let image = r.evidence.as_ref().and_then(|e| e.image.clone());
        let program = program_name(image.as_deref());
        let reasons = r
            .evidence
            .as_ref()
            .map(|e| e.reasons.clone())
            .unwrap_or_default();
        let base = |e: Event| {
            e.field("incident", id)
                .field("pid", r.pid)
                .field("image", &image)
        };
        if r.outcome == Outcome::WatchOnly {
            if level != Level::Ignore {
                let would_remove = r
                    .remediation
                    .as_ref()
                    .map(|m| -> Vec<String> {
                        m.would_remove
                            .iter()
                            .map(|e| e.location.to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                self.events.write(
                    &base(Event::new(
                        EventId::WouldHaveActed,
                        format!(
                            "Watch-only: PoisAV would have acted on {program} (process {}): {}. Nothing was done. If this program is legitimate, add it to the allowlist.",
                            r.pid,
                            poisav_trust::Decision::from(level)
                        ),
                    ))
                    .field("decision", level)
                    .field("would_remove_autostarts", would_remove)
                    .field("reasons", &reasons),
                );
            }
            return;
        }
        if !r.suspended.is_empty() || !r.killed.is_empty() {
            let mut tree = r.suspended.clone();
            tree.extend(&r.killed);
            tree.sort_unstable();
            tree.dedup();
            self.events.write(
                &base(Event::new(
                    EventId::ProcessSuspended,
                    format!(
                        "Suspended {program} (process {}) and its child processes while collecting evidence.",
                        r.pid
                    ),
                ))
                .field("processes", tree),
            );
        }
        match &r.outcome {
            Outcome::AwaitingUser => {
                let timeout = self.settings.ask_timeout.as_secs();
                self.events.write(
                    &base(Event::new(
                        EventId::NeedsDecision,
                        format!(
                            "{program} (process {}) is suspended and needs a decision. Run `poisav decide {id} kill` or `poisav decide {id} resume` from an elevated prompt.",
                            r.pid
                        ),
                    ))
                    .field("timeout_secs", timeout)
                    .field("on_timeout", format!("{:?}", self.settings.on_timeout))
                    .field("reasons", &reasons),
                );
            }
            Outcome::Killed => {
                self.events.write(
                    &base(Event::new(
                        EventId::ProcessKilled,
                        format!(
                            "Killed {program} (process {}) and its child processes.",
                            r.pid
                        ),
                    ))
                    .field("killed", &r.killed)
                    .field("sha256", r.evidence.as_ref().and_then(|e| e.sha256.clone()))
                    .field("reasons", &reasons),
                );
                for removal in r.remediation.iter().flat_map(|m| &m.removed) {
                    self.events.write(
                        &base(Event::new(
                            EventId::AutostartRemoved,
                            format!(
                                "Removed an autostart entry that would start {program} again: {}.",
                                removal.entry.location
                            ),
                        ))
                        .field("location", removal.entry.location.to_string())
                        .field("command", &removal.entry.command),
                    );
                }
                if let Some(q) = &r.quarantine {
                    let ok = !q.starts_with("quarantine failed") && !q.starts_with("stub");
                    self.events.write(
                        &base(Event::new(
                            EventId::FileQuarantined,
                            if ok {
                                format!("Quarantined {program}: {q}")
                            } else {
                                format!("Could not quarantine {program}: {q}")
                            },
                        ))
                        .field("ok", ok)
                        .field("result", q),
                    );
                }
            }
            _ => {}
        }
    }

    /// Applies a response report to an incident.
    fn record(&mut self, id: u64, report: ResponseReport, now: u64) {
        let timeout = self.settings.ask_timeout.as_millis() as u64;
        let Some(inc) = self.incidents.get_mut(id) else {
            return;
        };
        inc.state = state_after(&report.outcome);
        inc.deadline_unix_ms = (inc.state == State::AwaitingUser).then(|| now + timeout);
        inc.reports.push(report);
    }

    /// Applies timeouts to unanswered "suspend and ask" incidents. Returns the
    /// incidents that changed.
    pub fn tick(&mut self, now: u64) -> Vec<u64> {
        let due: Vec<u64> = self
            .incidents
            .all()
            .filter(|i| {
                i.state == State::AwaitingUser && i.deadline_unix_ms.is_some_and(|d| now >= d)
            })
            .map(|i| i.id)
            .collect();
        for &id in &due {
            match self.settings.on_timeout {
                TimeoutAction::StaySuspended => {
                    let inc = self.incidents.get_mut(id).expect("listed above");
                    inc.state = State::TimedOutSuspended;
                    inc.deadline_unix_ms = None;
                    inc.notes.push(
                        "nobody answered in time; the process stays suspended until an administrator decides"
                            .into(),
                    );
                    self.events.write(
                        &Event::new(
                            EventId::DecisionTimedOut,
                            format!(
                                "Nobody decided incident {id} in time. Process {} stays suspended until an administrator runs `poisav decide {id} kill|resume`.",
                                inc.pid
                            ),
                        )
                        .field("incident", id)
                        .field("pid", inc.pid)
                        .field("image", &inc.image)
                        .field("action", "stay_suspended"),
                    );
                }
                TimeoutAction::Resume => {
                    let inc = self.incidents.get(id).expect("listed above");
                    let (pid, started) = (inc.pid, inc.process_created);
                    // As in `decide`: the id may belong to another process now.
                    if self.responder.os().creation_time(pid) != started {
                        let inc = self.incidents.get_mut(id).expect("listed above");
                        inc.state = State::Gone;
                        inc.deadline_unix_ms = None;
                        inc.notes
                            .push("the process exited before anyone decided".into());
                        self.save(id);
                        continue;
                    }
                    let report = self.responder.release_tree(pid);
                    let inc = self.incidents.get_mut(id).expect("listed above");
                    inc.notes
                        .push("nobody answered in time; resumed, as configured".into());
                    self.events.write(
                        &Event::new(
                            EventId::DecisionTimedOut,
                            format!(
                                "Nobody decided incident {id} in time. Process {pid} was resumed, as configured."
                            ),
                        )
                        .field("incident", id)
                        .field("pid", pid)
                        .field("image", &inc.image)
                        .field("action", "resume"),
                    );
                    inc.state = resumed_state(&report.outcome);
                    inc.deadline_unix_ms = None;
                    inc.reports.push(report);
                }
            }
            self.save(id);
        }
        due
    }

    /// An administrator's answer to a pending incident.
    pub fn decide(&mut self, id: u64, choice: Choice) -> Result<&Incident, String> {
        let inc = self
            .incidents
            .get(id)
            .ok_or_else(|| format!("no incident {id}"))?;
        if !inc.state.is_pending() {
            return Err(format!(
                "incident {id} is not waiting for a decision (it is {:?})",
                inc.state
            ));
        }
        let (pid, started, mut reasons) = (inc.pid, inc.process_created, inc.reasons.clone());
        // The process id may have been reused by a new, innocent process.
        if self.responder.os().creation_time(pid) != started {
            let inc = self.incidents.get_mut(id).expect("checked");
            inc.state = State::Gone;
            inc.deadline_unix_ms = None;
            inc.notes
                .push("the process exited before an administrator decided".into());
            self.save(id);
            return Err(format!("process {pid} of incident {id} has exited"));
        }
        let report = match choice {
            Choice::Kill => {
                reasons.push("an administrator chose to kill it".into());
                self.responder
                    .respond(pid, poisav_trust::Decision::Kill, &reasons)
            }
            Choice::Resume => self.responder.release_tree(pid),
        };
        self.emit_report(id, Level::Kill, &report);
        let inc = self.incidents.get_mut(id).expect("checked");
        inc.notes.push(format!("an administrator chose {choice:?}"));
        inc.deadline_unix_ms = None;
        inc.state = match choice {
            Choice::Kill => match &report.outcome {
                Outcome::Killed => State::Killed,
                Outcome::ProcessGone => State::Gone,
                Outcome::WatchOnly => State::WatchOnly,
                _ => State::Failed,
            },
            Choice::Resume => resumed_state(&report.outcome),
        };
        inc.reports.push(report);
        let state = inc.state;
        let image = inc.image.clone();
        self.events.write(
            &Event::new(
                EventId::ResolvedByAdmin,
                format!(
                    "An administrator chose {} for incident {id} ({}, process {pid}). It is now {state:?}.",
                    match choice {
                        Choice::Kill => "kill",
                        Choice::Resume => "resume",
                    },
                    program_name(image.as_deref())
                ),
            )
            .field("incident", id)
            .field("pid", pid)
            .field("image", &image)
            .field("choice", choice)
            .field("state", state),
        );
        self.save(id);
        Ok(self.incidents.get(id).expect("checked"))
    }

    /// Marks an incident to be written by the next [`flush`](Self::flush).
    fn save(&mut self, id: u64) {
        self.dirty.insert(id);
    }

    /// Writes changed incidents to the evidence folder, if one is set. Called
    /// after each batch of events rather than per event, so a program hammering
    /// decoys doesn't also cause a write per access. Returns the write errors.
    pub fn flush(&mut self) -> Vec<String> {
        let dirty = std::mem::take(&mut self.dirty);
        let Some(dir) = &self.settings.evidence_dir else {
            return Vec::new();
        };
        dirty
            .into_iter()
            .filter_map(|id| self.incidents.get(id))
            .filter_map(|inc| {
                write_incident(dir, inc)
                    .err()
                    .map(|e| format!("writing incident {}: {e}", inc.id))
            })
            .collect()
    }

    /// Every incident, oldest first.
    pub fn incidents(&self) -> impl Iterator<Item = &Incident> {
        self.incidents.all()
    }

    /// One incident.
    pub fn incident(&self, id: u64) -> Option<&Incident> {
        self.incidents.get(id)
    }

    /// How many decoy accesses were handled.
    pub fn accesses(&self) -> u64 {
        self.accesses
    }

    /// Whether watch-only mode is on.
    pub fn watch_only(&self) -> bool {
        self.responder.options().watch_only
    }

    /// Turns watch-only mode on or off.
    pub fn set_watch_only(&mut self, on: bool) {
        self.responder.set_watch_only(on);
    }

    /// The responder, e.g. to inspect fakes in tests.
    pub fn responder(&self) -> &Responder<O, A, Q, SharedTrust<V>> {
        &self.responder
    }
}

/// The program's file name for messages, e.g. `invoice.exe`.
fn program_name(image: Option<&Path>) -> String {
    image
        .and_then(|p| p.file_name())
        .map_or("an unidentified program".into(), |n| {
            n.to_string_lossy().into_owned()
        })
}

/// Where an incident stands after a response with this outcome.
pub fn state_after(outcome: &Outcome) -> State {
    match outcome {
        Outcome::Ignored => State::Logged,
        Outcome::WatchOnly => State::WatchOnly,
        Outcome::Resumed => State::Warned,
        Outcome::AwaitingUser => State::AwaitingUser,
        Outcome::Killed => State::Killed,
        Outcome::Refused { .. } => State::Refused,
        Outcome::ProcessGone => State::Gone,
        Outcome::Failed { .. } => State::Failed,
    }
}

fn resumed_state(outcome: &Outcome) -> State {
    match outcome {
        Outcome::Resumed => State::Resumed,
        Outcome::ProcessGone => State::Gone,
        Outcome::WatchOnly => State::WatchOnly,
        _ => State::Failed,
    }
}

/// The program that started `pid`, if it is still the same process (a parent
/// must have started before its child, or the id was reused).
fn parent_image<O: ProcessOps>(os: &O, pid: u32) -> Option<PathBuf> {
    let me = os.processes().into_iter().find(|p| p.pid == pid)?;
    if me.parent_pid == 0 || me.parent_pid == pid {
        return None;
    }
    let (child, parent) = (os.creation_time(pid)?, os.creation_time(me.parent_pid)?);
    (parent <= child)
        .then(|| os.image_path(me.parent_pid))
        .flatten()
}

/// The sensor's access kinds, as the trust engine names them.
pub fn access_of(kind: AccessKind) -> Access {
    match kind {
        AccessKind::Open => Access::Open,
        AccessKind::Read => Access::Read,
        AccessKind::Write => Access::Write,
        AccessKind::Rename => Access::Rename,
        AccessKind::Delete => Access::Delete,
    }
}

/// Milliseconds since 1970.
pub fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The current time in Unix ms.
pub fn now_ms() -> u64 {
    unix_ms(SystemTime::now())
}

/// Writes `<dir>\incident-<id>.json` (via a temporary file, so a crash never
/// leaves half a record).
pub fn write_incident(dir: &Path, inc: &Incident) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("incident-{}.json", inc.id));
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec_pretty(inc).map_err(std::io::Error::other)?;
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, &path)
}

/// The id after the highest `incident-<id>.json` in `dir`, so ids keep counting
/// across restarts.
pub fn next_incident_id(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            e.file_name()
                .to_str()?
                .strip_prefix("incident-")?
                .strip_suffix(".json")?
                .parse::<u64>()
                .ok()
        })
        .max()
        .map_or(1, |m| m + 1)
}
