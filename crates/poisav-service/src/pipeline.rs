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
use poisav_scan::Confidence;
use poisav_sensor_etw::{AccessKind, DecoyAccess};
use poisav_trust::{Access, SignatureStatus, SignatureVerifier, TrustEngine, Verdict};
use serde::{Deserialize, Serialize};

use crate::damage::Inspection;
use crate::events::{Event, EventId, EventSink, NullSink};
use crate::incidents::{Incident, IncidentLog, Level, Observation, Sighting, State};
use crate::scanning::{action_for, Action, Scanned};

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

/// What a process did or is, from any of the detectors.
struct Touch<'a> {
    pid: u32,
    timestamp: SystemTime,
    cause: Cause<'a>,
}

enum Cause<'a> {
    Decoy(Access, &'a Path),
    Damage(&'a [PathBuf]),
    /// Known malware, described, with what to do about it.
    Malware(String, Verdict),
}

/// How far the times of file events and of process starts may be apart.
const CLOCK_TOLERANCE_MS: u64 = 2000;
/// Findings remembered as reported. When full, all are forgotten.
const MAX_REPORTED: usize = 10_000;

/// The pipeline. One per service.
pub struct Pipeline<O, A, Q, V: SignatureVerifier> {
    trust: SharedTrust<V>,
    responder: Responder<O, A, Q, SharedTrust<V>>,
    incidents: IncidentLog,
    settings: PipelineSettings,
    accesses: u64,
    dirty: std::collections::BTreeSet<u64>,
    /// Malware that watch-only mode left alone.
    left_alone: std::collections::HashSet<PathBuf>,
    /// Files whose finding has been reported.
    reported: std::collections::HashSet<(PathBuf, [u8; 32])>,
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
            left_alone: Default::default(),
            reported: Default::default(),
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
            cause: Cause::Decoy(access_of(event.kind), &event.path),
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
        // Windows reuses process ids. The changes were made by the process that had this
        // one before if the current one started after them.
        let started_later = now
            .and_then(poisav_response::filetime_to_unix_ms)
            .is_some_and(|t| t > unix_ms(change.since) + CLOCK_TOLERANCE_MS);
        if now.is_some() && (now != found.started || started_later) {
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
            cause: Cause::Damage(damaged),
        }))
    }

    /// Acts on something the scanner found in a file. `false` if it isn't dealt with
    /// yet and this should be called again shortly: the file may be in use, or about
    /// to start. `last` says that this is the last time.
    pub fn handle_scan(&mut self, found: &Scanned, last: bool) -> bool {
        let (path, finding) = (&found.path, &found.finding);
        let facts = self
            .trust
            .evaluate(None, Some(path), None, Access::Open)
            .facts;
        let protected = facts.location.as_ref().is_some_and(|l| l.is_protected());
        let signature = facts.signature.unwrap_or(SignatureStatus::Unsigned);
        let signed = matches!(signature, SignatureStatus::Signed { .. });
        let action = action_for(finding.confidence, protected, signed);
        let watch_only = self.watch_only();

        if self.reported.len() >= MAX_REPORTED {
            self.reported.clear();
        }
        let key = PathBuf::from(path.to_string_lossy().to_lowercase());
        let first = self.reported.insert((key, found.sha256));
        if first {
            let (id, what) = if finding.confidence == Confidence::Suspicious {
                (EventId::SuspiciousFile, "Suspicious file")
            } else {
                (EventId::MalwareFound, "Known malware")
            };
            let then = match action {
                Action::Report if finding.confidence == Confidence::Suspicious => {
                    " This is a hint, not proof, so nothing was done."
                }
                Action::Report => {
                    " It is in a protected folder, so it was left alone: check whether the program is damaged or the finding is wrong."
                }
                Action::Ask => {
                    " It is validly signed, so it isn't removed: it is frozen when it runs, and an administrator is asked."
                }
                Action::Quarantine => "",
            };
            self.events.write(
                &Event::new(
                    id,
                    format!("{what}: {} is {finding}.{then}", path.display()),
                )
                .field("file", path)
                .field("sha256", poisav_scan::to_hex(&found.sha256))
                .field("engine", &finding.engine)
                .field("name", &finding.name)
                .field("signature", signature.to_string()),
            );
            if watch_only && action != Action::Report {
                self.events.write(
                    &Event::new(
                        EventId::WouldHaveActed,
                        format!(
                            "Watch-only: PoisAV would have {} {}. Nothing was done.",
                            if action == Action::Ask {
                                "frozen"
                            } else {
                                "stopped and quarantined"
                            },
                            path.display()
                        ),
                    )
                    .field("file", path),
                );
            }
        }
        if watch_only && action != Action::Report && self.left_alone.len() < MAX_REPORTED {
            self.left_alone.insert(path.clone());
        }
        if watch_only || action == Action::Report {
            return true;
        }

        let reason = format!("it is known malware: {finding}");
        let verdict = Verdict {
            decision: if action == Action::Ask {
                poisav_trust::Decision::SuspendAndAsk
            } else {
                poisav_trust::Decision::Kill
            },
            reasons: vec![reason.clone(), format!("the program is {signature}")],
            deciding_reason: reason.clone(),
        };
        let running = self.running(path);
        let mut taken = false;
        for &pid in &running {
            // Already frozen by an earlier finding. Windows counts suspends, so another
            // one would keep it frozen after it is resumed.
            if action == Action::Ask && self.awaits_decision(pid) {
                continue;
            }
            let handled = self.respond_to(&Touch {
                pid,
                timestamp: SystemTime::now(),
                cause: Cause::Malware(format!("known malware ({})", finding.name), verdict.clone()),
            });
            taken |= handled.outcome.is_some()
                && self
                    .incidents
                    .get(handled.incident)
                    .and_then(|i| i.reports.last()?.quarantine.as_deref())
                    .is_some_and(quarantine_worked);
        }
        if action == Action::Ask {
            return last || !running.is_empty();
        }
        if taken {
            return true;
        }
        match self.responder.quarantine().quarantine_exact(
            path,
            &found.sha256,
            &format!("PoisAV's scanner: {reason}"),
        ) {
            Ok(q) => {
                self.quarantined(path, true, &q);
                true
            }
            // Gone, or replaced by another file, which is scanned in its turn.
            Err(_) if !path.exists() => true,
            Err(e) => {
                if last {
                    self.quarantined(path, false, &e);
                }
                last
            }
        }
    }

    /// Malware found while watch-only mode was on, to be scanned again now that it is
    /// off.
    pub fn take_left_alone(&mut self) -> Vec<PathBuf> {
        self.left_alone.drain().collect()
    }

    /// Whether this very process is frozen until an administrator decides.
    fn awaits_decision(&self, pid: u32) -> bool {
        let started = self.process_started(pid);
        self.incidents()
            .any(|i| i.pid == pid && i.process_created == started && i.state.is_pending())
    }

    fn quarantined(&self, path: &Path, ok: bool, result: &str) {
        self.events.write(
            &Event::new(
                EventId::FileQuarantined,
                if ok {
                    format!("Quarantined {}: {result}", path.display())
                } else {
                    format!("Could not quarantine {}: {result}", path.display())
                },
            )
            .field("file", path)
            .field("ok", ok)
            .field("result", result),
        );
    }

    /// Processes running this file.
    fn running(&self, path: &Path) -> Vec<u32> {
        let lower = |p: &Path| p.to_string_lossy().to_lowercase();
        let wanted = lower(path);
        let os = self.responder.os();
        os.processes()
            .into_iter()
            .map(|p| p.pid)
            .filter(|&pid| os.image_path(pid).is_some_and(|i| lower(&i) == wanted))
            .collect()
    }

    fn respond_to(&mut self, event: &Touch<'_>) -> Handled {
        let os = self.responder.os();
        let image = os.image_path(event.pid);
        let started = os.creation_time(event.pid);
        let parent = parent_image(os, event.pid);
        let evaluate = |access| {
            self.trust
                .evaluate(Some(event.pid), image.as_deref(), parent.as_deref(), access)
                .verdict
        };
        let (did, what, verdict) = match &event.cause {
            Cause::Decoy(access, _) => {
                (access.to_string(), "a decoy".to_string(), evaluate(*access))
            }
            Cause::Damage(damaged) => (
                Access::Damage.to_string(),
                format!("at least {} documents", damaged.len()),
                evaluate(Access::Damage),
            ),
            Cause::Malware(what, verdict) => ("is".to_string(), what.clone(), verdict.clone()),
        };
        let (decoy, damaged): (Option<&Path>, &[PathBuf]) = match event.cause {
            Cause::Decoy(_, decoy) => (Some(decoy), &[]),
            Cause::Damage(damaged) => (None, damaged),
            Cause::Malware(..) => (None, &[]),
        };
        let level = Level::from(verdict.decision);
        let watch_only = self.watch_only();
        let observation = self.incidents.observe(Sighting {
            pid: event.pid,
            started,
            image: image.as_deref(),
            decoy,
            damaged,
            kind: match event.cause {
                Cause::Malware(..) => "is known malware".into(),
                _ => did.clone(),
            },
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
            let seen = match event.cause {
                Cause::Decoy(_, decoy) => Some(
                    Event::new(
                        EventId::DecoyAccess,
                        format!(
                            "{program} (process {}) {did} the decoy {}.",
                            event.pid,
                            decoy.display()
                        ),
                    )
                    .field("decoy", decoy),
                ),
                Cause::Damage(damaged) => Some(
                    Event::new(
                        EventId::DocumentsDamaged,
                        format!(
                            "{program} (process {}) {did} {what}: they no longer look like documents.",
                            event.pid
                        ),
                    )
                    .field("damaged", damaged),
                ),
                // The file was reported when it was found.
                Cause::Malware(..) => None,
            };
            if let Some(seen) = seen {
                self.events.write(
                    &seen
                        .field("incident", id)
                        .field("pid", event.pid)
                        .field("image", &image)
                        .field("access", &did)
                        .field("decision", level)
                        .field("reasons", &verdict.reasons),
                );
            }
            if level != Level::Ignore {
                let escalated = matches!(observation, Observation::Escalate(_));
                self.events.write(
                    &Event::new(
                        EventId::IncidentOpened,
                        format!(
                            "Incident {id} {}: {program} (process {}) {did} {what}. Decision: {}.{}",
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
                    .field("decoy", decoy)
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
                    let ok = quarantine_worked(q);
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
        Outcome::Warned | Outcome::Resumed => State::Warned,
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

/// Whether what a response said about quarantine means that the file was taken.
fn quarantine_worked(result: &str) -> bool {
    !result.starts_with("quarantine failed") && !result.starts_with("stub")
}
