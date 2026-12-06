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
    /// New, escalated or merged.
    pub observation: Observation,
    /// The decision the trust engine made for this access.
    pub level: Level,
    /// The response outcome, if a response ran.
    pub outcome: Option<Outcome>,
}

/// The pipeline. One per service.
pub struct Pipeline<O, A, Q, V: SignatureVerifier> {
    trust: SharedTrust<V>,
    responder: Responder<O, A, Q, SharedTrust<V>>,
    incidents: IncidentLog,
    settings: PipelineSettings,
    accesses: u64,
    dirty: std::collections::BTreeSet<u64>,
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
        }
    }

    /// Handles one decoy access from the sensor.
    pub fn handle(&mut self, event: &DecoyAccess) -> Handled {
        self.accesses += 1;
        let os = self.responder.os();
        let image = os.image_path(event.pid);
        let started = os.creation_time(event.pid);
        let parent = parent_image(os, event.pid);
        let access = access_of(event.kind);
        let verdict = self
            .trust
            .evaluate(Some(event.pid), image.as_deref(), parent.as_deref(), access)
            .verdict;
        let level = Level::from(verdict.decision);
        let observation = self.incidents.observe(Sighting {
            pid: event.pid,
            started,
            image: image.as_deref(),
            decoy: &event.path,
            kind: access.to_string(),
            level,
            reasons: &verdict.reasons,
            deciding_reason: &verdict.deciding_reason,
            at: unix_ms(event.timestamp),
        });
        let id = observation.id();
        let mut outcome = None;
        if observation.needs_response() {
            let inc = self.incidents.get(id).expect("just observed");
            let (pid, level, reasons) = (inc.pid, inc.level, inc.reasons.clone());
            let report = self.responder.respond(pid, level.into(), &reasons);
            outcome = Some(report.outcome.clone());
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
                }
                TimeoutAction::Resume => {
                    let pid = self.incidents.get(id).expect("listed above").pid;
                    let report = self.responder.resume_tree(pid);
                    let inc = self.incidents.get_mut(id).expect("listed above");
                    inc.notes
                        .push("nobody answered in time; resumed, as configured".into());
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
            Choice::Resume => self.responder.resume_tree(pid),
        };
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

/// The `service.log` line for a handled event: one for a new or escalated
/// incident, none for an access that only joined one. Decision and outcome use
/// the incident JSON's names; the reason is the one that decided it.
pub fn log_line(h: &Handled, inc: &Incident) -> Option<String> {
    let what = match h.observation {
        Observation::New(_) => "new incident",
        Observation::Escalate(_) => "incident escalated",
        Observation::Merged(_) => return None,
    };
    let image = inc
        .image
        .as_ref()
        .map_or("<unknown program>".into(), |p| p.display().to_string());
    let outcome = h.outcome.as_ref().map_or("none", |o| state_after(o).name());
    let reason = match inc.deciding_reason.as_str() {
        "" => "-",
        r => r,
    };
    Some(format!(
        "{what} {}: process {} {image}; decision {}; outcome {outcome}; reason: {reason}",
        inc.id,
        inc.pid,
        inc.level.name(),
    ))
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
