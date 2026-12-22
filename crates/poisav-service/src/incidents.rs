//! Incidents: decoy accesses grouped per process, so one program touching 50
//! decoys is one incident and one response, not fifty.
//!
//! An access joins an existing incident when it comes from the same process
//! (same process id *and* the same start time, because Windows reuses process
//! ids) within the dedup window of that incident's last access. A joined access
//! only updates counters, unless the trust engine now asks for a *stronger*
//! decision than before (for example the program read a decoy, then started
//! writing to one). Then the incident escalates and the stronger response runs,
//! still as the same incident.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use poisav_response::ResponseReport;
use poisav_trust::Decision;
use serde::{Deserialize, Serialize};

/// Most decoy paths listed in one incident. The count goes on past this.
pub const MAX_LISTED_DECOYS: usize = 64;

/// How often a response that failed is tried again for one incident.
pub const MAX_RETRIES: u32 = 5;

/// Least time between those tries (ms), so a busy process doesn't cause a try
/// per file access.
pub const RETRY_INTERVAL_MS: u64 = 1000;

/// A decision, in a form that can be written to JSON. Ordered mildest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Log only.
    Ignore,
    /// Freeze briefly for evidence, then let it run, and tell the user.
    Warn,
    /// Freeze and ask.
    SuspendAndAsk,
    /// Stop it.
    Kill,
}

impl Level {
    /// Its name, as written to JSON ("kill", "suspend_and_ask", ...).
    pub fn name(self) -> &'static str {
        match self {
            Level::Ignore => "ignore",
            Level::Warn => "warn",
            Level::SuspendAndAsk => "suspend_and_ask",
            Level::Kill => "kill",
        }
    }
}

impl From<Decision> for Level {
    fn from(d: Decision) -> Self {
        match d {
            Decision::Ignore => Level::Ignore,
            Decision::Warn => Level::Warn,
            Decision::SuspendAndAsk => Level::SuspendAndAsk,
            Decision::Kill => Level::Kill,
        }
    }
}

impl From<Level> for Decision {
    fn from(l: Level) -> Self {
        match l {
            Level::Ignore => Decision::Ignore,
            Level::Warn => Decision::Warn,
            Level::SuspendAndAsk => Decision::SuspendAndAsk,
            Level::Kill => Decision::Kill,
        }
    }
}

/// Where an incident stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Not acted on yet.
    New,
    /// Logged only (decision Ignore).
    Logged,
    /// Watch-only mode: what would have happened was logged.
    WatchOnly,
    /// Frozen for evidence, then resumed; the user was warned.
    Warned,
    /// Frozen, waiting for an administrator to decide.
    AwaitingUser,
    /// Nobody decided in time; still frozen (the default).
    TimedOutSuspended,
    /// Resumed, by an administrator or after the timeout.
    Resumed,
    /// The process tree was killed.
    Killed,
    /// The process was protected; nothing was done.
    Refused,
    /// The process had already exited.
    Gone,
    /// Something went wrong; see the reports.
    Failed,
}

impl State {
    /// Its name, as written to JSON ("killed", "awaiting_user", ...).
    pub fn name(self) -> &'static str {
        match self {
            State::New => "new",
            State::Logged => "logged",
            State::WatchOnly => "watch_only",
            State::Warned => "warned",
            State::AwaitingUser => "awaiting_user",
            State::TimedOutSuspended => "timed_out_suspended",
            State::Resumed => "resumed",
            State::Killed => "killed",
            State::Refused => "refused",
            State::Gone => "gone",
            State::Failed => "failed",
        }
    }

    /// Whether the incident is waiting for an administrator.
    pub fn is_pending(self) -> bool {
        matches!(self, State::AwaitingUser | State::TimedOutSuspended)
    }

    /// Whether nothing more can be done to the process.
    pub fn is_final(self) -> bool {
        matches!(self, State::Killed | State::Gone)
    }
}

/// One process's run-in with the decoys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    /// Short number, for `poisav decide <ID>`.
    pub id: u64,
    /// The process.
    pub pid: u32,
    /// When the process started (Windows FILETIME ticks), to tell it apart
    /// from a later process that reuses the id.
    pub process_created: Option<u64>,
    /// Its program file, if known.
    pub image: Option<PathBuf>,
    /// First access.
    pub first_seen_unix_ms: u64,
    /// Latest access.
    pub last_seen_unix_ms: u64,
    /// How many accesses were reported.
    pub accesses: u64,
    /// How many different decoys were touched.
    pub distinct_decoys: u64,
    /// The decoys touched (the first [`MAX_LISTED_DECOYS`]).
    pub decoys: Vec<PathBuf>,
    /// Documents found damaged that are not decoys (the first
    /// [`MAX_LISTED_DECOYS`]).
    #[serde(default)]
    pub damaged: Vec<PathBuf>,
    /// What was done to them: "read", "wrote to", ...
    pub kinds: BTreeSet<String>,
    /// The strongest decision so far.
    pub level: Level,
    /// The trust engine's reasons for it.
    pub reasons: Vec<String>,
    /// The one of those that decided it (see [`poisav_trust::Verdict`]).
    #[serde(default)]
    pub deciding_reason: String,
    /// Where it stands.
    pub state: State,
    /// When a response last ran (time of the access that caused it, Unix ms).
    #[serde(default)]
    pub last_response_unix_ms: u64,
    /// How often a failed response was tried again.
    #[serde(default)]
    pub retries: u32,
    /// When an unanswered "suspend and ask" times out (Unix ms).
    pub deadline_unix_ms: Option<u64>,
    /// Plain-language notes: escalations, administrator choices, timeouts.
    pub notes: Vec<String>,
    /// Every response that was carried out, with its evidence.
    pub reports: Vec<ResponseReport>,
}

impl Incident {
    /// The newest evidence record, if any response took one.
    pub fn evidence(&self) -> Option<&poisav_response::Evidence> {
        self.reports.iter().rev().find_map(|r| r.evidence.as_ref())
    }
}

/// What [`IncidentLog::observe`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    /// A new incident; respond with its level.
    New(u64),
    /// An existing incident now needs a stronger response.
    Escalate(u64),
    /// An existing incident whose response didn't stop the process; run it again.
    Retry(u64),
    /// Joined an existing incident; nothing more to do.
    Merged(u64),
}

impl Observation {
    /// The incident id.
    pub fn id(self) -> u64 {
        match self {
            Observation::New(id)
            | Observation::Escalate(id)
            | Observation::Retry(id)
            | Observation::Merged(id) => id,
        }
    }

    /// Whether a response should run.
    pub fn needs_response(self) -> bool {
        !matches!(self, Observation::Merged(_))
    }
}

/// One access, as the dedup layer sees it.
#[derive(Debug, Clone)]
pub struct Sighting<'a> {
    /// Process id.
    pub pid: u32,
    /// Process start time, if known.
    pub started: Option<u64>,
    /// Program file, if known.
    pub image: Option<&'a Path>,
    /// The decoy.
    pub decoy: Option<&'a Path>,
    /// Damaged documents, if that is what this is about.
    pub damaged: &'a [PathBuf],
    /// What was done, in words ("read", "wrote to", ...).
    pub kind: String,
    /// What the trust engine decided for this access.
    pub level: Level,
    /// Its reasons.
    pub reasons: &'a [String],
    /// The reason that decided it.
    pub deciding_reason: &'a str,
    /// When (Unix ms).
    pub at: u64,
    /// Whether watch-only mode is on now.
    pub watch_only: bool,
}

/// All incidents, with the dedup rules.
#[derive(Debug)]
pub struct IncidentLog {
    incidents: BTreeMap<u64, Incident>,
    next_id: u64,
    window_ms: u64,
    max: usize,
}

impl IncidentLog {
    /// An empty log. Ids start at `first_id`; accesses within `window_ms` of an
    /// incident's last access join it; at most `max` incidents are kept.
    pub fn new(first_id: u64, window_ms: u64, max: usize) -> Self {
        IncidentLog {
            incidents: BTreeMap::new(),
            next_id: first_id.max(1),
            window_ms,
            max: max.max(1),
        }
    }

    /// Records an access and says whether it needs a response.
    pub fn observe(&mut self, s: Sighting<'_>) -> Observation {
        let window = self.window_ms;
        let existing = self
            .incidents
            .values_mut()
            .rev()
            .find(|i| {
                // No start time means the process is no longer visible, usually
                // because PoisAV just killed it and its last events are still
                // arriving. Those belong to the latest incident for that id.
                i.pid == s.pid
                    && (i.process_created == s.started || s.started.is_none())
                    && s.at.saturating_sub(i.last_seen_unix_ms) <= window
            })
            .map(|i| i.id);
        if let Some(id) = existing {
            let inc = self.incidents.get_mut(&id).expect("found above");
            inc.last_seen_unix_ms = inc.last_seen_unix_ms.max(s.at);
            inc.accesses += 1;
            add_files(inc, &s);
            inc.kinds.insert(s.kind.clone());
            if inc.image.is_none() {
                inc.image = s.image.map(Path::to_path_buf);
            }
            // Escalate only on facts about a live process: a process that can no
            // longer be seen says nothing new.
            if s.level > inc.level && !inc.state.is_final() && s.started.is_some() {
                inc.notes.push(format!(
                    "escalated from {:?} to {:?}: the process {} {}",
                    inc.level,
                    s.level,
                    s.kind,
                    s.decoy
                        .map_or("many documents".to_string(), |d| d.display().to_string())
                ));
                inc.level = s.level;
                inc.reasons = s.reasons.to_vec();
                inc.deciding_reason = s.deciding_reason.to_string();
                inc.last_response_unix_ms = s.at;
                return Observation::Escalate(id);
            }
            // The process is still at it, and the last response didn't stop it.
            if inc.level > Level::Ignore && s.started.is_some() {
                let retry = match inc.state {
                    State::WatchOnly if !s.watch_only => {
                        inc.notes.push(
                            "watch-only mode has ended and the process touched a decoy again; acting on it now".into(),
                        );
                        true
                    }
                    State::Failed
                        if inc.retries < MAX_RETRIES
                            && s.at.saturating_sub(inc.last_response_unix_ms)
                                >= RETRY_INTERVAL_MS =>
                    {
                        inc.retries += 1;
                        inc.notes.push(format!(
                            "the last response failed and the process touched a decoy again; trying again ({} of {MAX_RETRIES})",
                            inc.retries
                        ));
                        true
                    }
                    _ => false,
                };
                if retry {
                    inc.last_response_unix_ms = s.at;
                    return Observation::Retry(id);
                }
            }
            return Observation::Merged(id);
        }

        let id = self.next_id;
        self.next_id += 1;
        let mut inc = Incident {
            id,
            pid: s.pid,
            process_created: s.started,
            image: s.image.map(Path::to_path_buf),
            first_seen_unix_ms: s.at,
            last_seen_unix_ms: s.at,
            accesses: 1,
            distinct_decoys: 0,
            decoys: Vec::new(),
            damaged: Vec::new(),
            kinds: BTreeSet::from([s.kind.clone()]),
            level: s.level,
            reasons: s.reasons.to_vec(),
            deciding_reason: s.deciding_reason.to_string(),
            state: State::New,
            last_response_unix_ms: s.at,
            retries: 0,
            deadline_unix_ms: None,
            notes: Vec::new(),
            reports: Vec::new(),
        };
        add_files(&mut inc, &s);
        self.incidents.insert(id, inc);
        self.evict();
        Observation::New(id)
    }

    /// Drops the oldest incidents past the limit, never one that is waiting for
    /// an administrator (unless every incident is).
    fn evict(&mut self) {
        while self.incidents.len() > self.max {
            let victim = self
                .incidents
                .values()
                .find(|i| !i.state.is_pending() && i.state != State::New)
                .or_else(|| self.incidents.values().next())
                .map(|i| i.id);
            match victim {
                Some(id) => {
                    self.incidents.remove(&id);
                }
                None => break,
            }
        }
    }

    /// One incident.
    pub fn get(&self, id: u64) -> Option<&Incident> {
        self.incidents.get(&id)
    }

    /// One incident, to update.
    pub fn get_mut(&mut self, id: u64) -> Option<&mut Incident> {
        self.incidents.get_mut(&id)
    }

    /// Every incident, oldest first.
    pub fn all(&self) -> impl Iterator<Item = &Incident> {
        self.incidents.values()
    }

    /// How many incidents are kept.
    pub fn len(&self) -> usize {
        self.incidents.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.incidents.is_empty()
    }

    /// The id the next incident will get.
    pub fn next_id(&self) -> u64 {
        self.next_id
    }
}

fn add_files(inc: &mut Incident, s: &Sighting<'_>) {
    for d in s.damaged {
        if inc.damaged.len() < MAX_LISTED_DECOYS && !inc.damaged.contains(d) {
            inc.damaged.push(d.clone());
        }
    }
    if let Some(decoy) = s.decoy {
        add_decoy(inc, decoy);
    }
}

fn add_decoy(inc: &mut Incident, decoy: &Path) {
    if inc.decoys.iter().any(|d| d == decoy) {
        return;
    }
    // Past the listing cap the set of seen paths is not kept, so a decoy touched
    // again after that may be counted twice. The count is "at least".
    inc.distinct_decoys += 1;
    if inc.decoys.len() < MAX_LISTED_DECOYS {
        inc.decoys.push(decoy.to_path_buf());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sight<'a>(
        pid: u32,
        started: u64,
        decoy: &'a Path,
        level: Level,
        at: u64,
        reasons: &'a [String],
    ) -> Sighting<'a> {
        Sighting {
            pid,
            started: Some(started),
            image: None,
            decoy: Some(decoy),
            damaged: &[],
            kind: "read".into(),
            level,
            reasons,
            deciding_reason: reasons.last().map_or("", String::as_str),
            at,
            watch_only: false,
        }
    }

    #[test]
    fn fifty_decoys_from_one_process_make_one_incident() {
        let mut log = IncidentLog::new(1, 60_000, 100);
        let paths: Vec<PathBuf> = (0..50)
            .map(|i| PathBuf::from(format!(r"C:\Users\u\Documents\decoy{i}.docx")))
            .collect();
        let r = vec!["unsigned".to_string()];
        let mut responses = 0;
        for (n, p) in paths.iter().enumerate() {
            let o = log.observe(sight(100, 5, p, Level::Kill, 1000 + n as u64, &r));
            if o.needs_response() {
                responses += 1;
            }
        }
        assert_eq!(responses, 1);
        assert_eq!(log.len(), 1);
        let inc = log.get(1).unwrap();
        assert_eq!(inc.accesses, 50);
        assert_eq!(inc.distinct_decoys, 50);
        assert_eq!(inc.decoys.len(), 50);
        assert_eq!(inc.first_seen_unix_ms, 1000);
        assert_eq!(inc.last_seen_unix_ms, 1049);
    }

    #[test]
    fn same_decoy_twice_counts_once() {
        let mut log = IncidentLog::new(1, 60_000, 100);
        let p = PathBuf::from(r"C:\d.docx");
        log.observe(sight(1, 5, &p, Level::Warn, 0, &[]));
        log.observe(sight(1, 5, &p, Level::Warn, 1, &[]));
        let inc = log.get(1).unwrap();
        assert_eq!((inc.accesses, inc.distinct_decoys), (2, 1));
    }

    #[test]
    fn listing_is_capped_but_counting_goes_on() {
        let mut log = IncidentLog::new(1, 60_000, 100);
        for i in 0..(MAX_LISTED_DECOYS + 10) {
            let p = PathBuf::from(format!("C:\\d{i}"));
            log.observe(sight(1, 5, &p, Level::Warn, i as u64, &[]));
        }
        let inc = log.get(1).unwrap();
        assert_eq!(inc.decoys.len(), MAX_LISTED_DECOYS);
        assert_eq!(inc.distinct_decoys, MAX_LISTED_DECOYS as u64 + 10);
    }

    #[test]
    fn different_processes_and_reused_ids_are_separate() {
        let mut log = IncidentLog::new(1, 60_000, 100);
        let p = PathBuf::from(r"C:\d.docx");
        assert_eq!(
            log.observe(sight(1, 5, &p, Level::Warn, 0, &[])),
            Observation::New(1)
        );
        assert_eq!(
            log.observe(sight(2, 5, &p, Level::Warn, 0, &[])),
            Observation::New(2)
        );
        // Same id, different start time: a new process that reused the id.
        assert_eq!(
            log.observe(sight(1, 9, &p, Level::Warn, 0, &[])),
            Observation::New(3)
        );
    }

    #[test]
    fn a_quiet_spell_longer_than_the_window_starts_a_new_incident() {
        let mut log = IncidentLog::new(1, 1000, 100);
        let p = PathBuf::from(r"C:\d.docx");
        log.observe(sight(1, 5, &p, Level::Warn, 0, &[]));
        assert_eq!(
            log.observe(sight(1, 5, &p, Level::Warn, 1000, &[])),
            Observation::Merged(1)
        );
        // The window runs from the *last* access.
        assert_eq!(
            log.observe(sight(1, 5, &p, Level::Warn, 1900, &[])),
            Observation::Merged(1)
        );
        assert_eq!(
            log.observe(sight(1, 5, &p, Level::Warn, 3000, &[])),
            Observation::New(2)
        );
    }

    #[test]
    fn a_stronger_decision_escalates_the_same_incident_once() {
        let mut log = IncidentLog::new(1, 60_000, 100);
        let p = PathBuf::from(r"C:\d.docx");
        let read = vec!["read".to_string()];
        let write = vec!["wrote".to_string()];
        log.observe(sight(1, 5, &p, Level::Warn, 0, &read));
        assert_eq!(
            log.observe(sight(1, 5, &p, Level::Kill, 1, &write)),
            Observation::Escalate(1)
        );
        assert_eq!(
            log.observe(sight(1, 5, &p, Level::Kill, 2, &write)),
            Observation::Merged(1)
        );
        // A milder one never downgrades.
        assert_eq!(
            log.observe(sight(1, 5, &p, Level::Ignore, 3, &read)),
            Observation::Merged(1)
        );
        let inc = log.get(1).unwrap();
        assert_eq!(inc.level, Level::Kill);
        assert_eq!(inc.reasons, write);
        assert_eq!(inc.deciding_reason, "wrote");
        assert_eq!(inc.notes.len(), 1);
    }

    #[test]
    fn late_events_from_a_killed_process_join_its_incident() {
        let mut log = IncidentLog::new(1, 60_000, 100);
        let p = PathBuf::from(r"C:\d.docx");
        log.observe(sight(1, 5, &p, Level::Warn, 0, &[]));
        // The process is gone, so its start time can't be read any more.
        let mut late = sight(1, 5, &p, Level::SuspendAndAsk, 1, &[]);
        late.started = None;
        assert_eq!(log.observe(late), Observation::Merged(1));
        assert_eq!(log.get(1).unwrap().level, Level::Warn);
    }

    #[test]
    fn nothing_escalates_after_a_kill() {
        let mut log = IncidentLog::new(1, 60_000, 100);
        let p = PathBuf::from(r"C:\d.docx");
        log.observe(sight(1, 5, &p, Level::Warn, 0, &[]));
        log.get_mut(1).unwrap().state = State::Killed;
        // Events still in flight from the dead process.
        assert_eq!(
            log.observe(sight(1, 5, &p, Level::Kill, 1, &[])),
            Observation::Merged(1)
        );
    }

    #[test]
    fn eviction_keeps_pending_incidents() {
        let mut log = IncidentLog::new(1, 60_000, 2);
        let p = PathBuf::from(r"C:\d.docx");
        log.observe(sight(1, 1, &p, Level::SuspendAndAsk, 0, &[]));
        log.get_mut(1).unwrap().state = State::AwaitingUser;
        log.observe(sight(2, 1, &p, Level::Warn, 0, &[]));
        log.get_mut(2).unwrap().state = State::Warned;
        log.observe(sight(3, 1, &p, Level::Warn, 0, &[]));
        let ids: Vec<u64> = log.all().map(|i| i.id).collect();
        assert_eq!(ids, vec![1, 3]);
        assert_eq!(log.next_id(), 4);
    }

    #[test]
    fn levels_round_trip_and_order() {
        for d in [
            Decision::Ignore,
            Decision::Warn,
            Decision::SuspendAndAsk,
            Decision::Kill,
        ] {
            assert_eq!(Decision::from(Level::from(d)), d);
        }
        assert!(Level::Kill > Level::SuspendAndAsk && Level::Warn > Level::Ignore);
        assert_eq!(
            serde_json::to_string(&Level::SuspendAndAsk).unwrap(),
            "\"suspend_and_ask\""
        );
    }

    #[test]
    fn names_match_the_json() {
        for l in [
            Level::Ignore,
            Level::Warn,
            Level::SuspendAndAsk,
            Level::Kill,
        ] {
            assert_eq!(
                serde_json::to_string(&l).unwrap(),
                format!("\"{}\"", l.name())
            );
        }
        for s in [
            State::New,
            State::Logged,
            State::WatchOnly,
            State::Warned,
            State::AwaitingUser,
            State::TimedOutSuspended,
            State::Resumed,
            State::Killed,
            State::Refused,
            State::Gone,
            State::Failed,
        ] {
            assert_eq!(
                serde_json::to_string(&s).unwrap(),
                format!("\"{}\"", s.name())
            );
        }
    }
}
