//! The whole chain with fakes: sensor events → trust engine (real decision table,
//! fake signatures) → incident dedup → response engine (fake processes and
//! autostarts) → quarantine (a real vault in a temp folder, or a recorder).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use poisav_response::{
    AutostartEntry, AutostartLocation, AutostartStore, Guard, Hive, OsError, ProcessEntry,
    ProcessOps, Quarantine, Responder, ResponseOptions, TcpConnection, TimeoutAction, Undo,
};
use poisav_scan::{Confidence, Finding};
use poisav_sensor_etw::{AccessKind, DecoyAccess, MassChange};
use poisav_service::api::{self, Context, Request, Shared};
use poisav_service::damage::{Damage, Inspection};
use poisav_service::events::{Event, MemorySink};
use poisav_service::incidents::{Level, Observation, State};
use poisav_service::pipeline::{next_incident_id, Choice, Pipeline, PipelineSettings};
use poisav_service::scanning::Scanned;
use poisav_trust::{
    Allowlist, Locations, SignatureSource, SignatureStatus, SignatureVerifier, TrustEngine,
};
use poisav_vault::Vault;
use serde_json::Value;

// ---------- fakes ----------

#[derive(Clone)]
struct Proc {
    parent: u32,
    name: String,
    created: u64,
    image: PathBuf,
    suspended: i32,
    alive: bool,
    unkillable: bool,
}

#[derive(Default)]
struct FakeOs {
    procs: Mutex<BTreeMap<u32, Proc>>,
}

impl FakeOs {
    fn add(&self, pid: u32, parent: u32, image: &str, created: u64) {
        let name = image.rsplit('\\').next().unwrap().to_string();
        self.procs.lock().unwrap().insert(
            pid,
            Proc {
                parent,
                name,
                created,
                image: PathBuf::from(image),
                suspended: 0,
                alive: true,
                unkillable: false,
            },
        );
    }
    fn suspended(&self, pid: u32) -> i32 {
        self.procs.lock().unwrap()[&pid].suspended
    }
    fn alive(&self, pid: u32) -> bool {
        self.procs.lock().unwrap()[&pid].alive
    }
    fn exit(&self, pid: u32) {
        self.procs.lock().unwrap().get_mut(&pid).unwrap().alive = false;
    }
    fn with<R>(&self, pid: u32, f: impl FnOnce(&mut Proc) -> R) -> Result<R, OsError> {
        let mut procs = self.procs.lock().unwrap();
        match procs.get_mut(&pid) {
            Some(p) if p.alive => Ok(f(p)),
            _ => Err(OsError::Gone(pid)),
        }
    }
}

impl ProcessOps for FakeOs {
    fn processes(&self) -> Vec<ProcessEntry> {
        self.procs
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, p)| p.alive)
            .map(|(&pid, p)| ProcessEntry {
                pid,
                parent_pid: p.parent,
                name: p.name.clone(),
            })
            .collect()
    }
    fn creation_time(&self, pid: u32) -> Option<u64> {
        self.with(pid, |p| p.created).ok()
    }
    fn image_path(&self, pid: u32) -> Option<PathBuf> {
        self.with(pid, |p| p.image.clone()).ok()
    }
    fn suspend(&self, pid: u32) -> Result<(), OsError> {
        self.with(pid, |p| p.suspended += 1)
    }
    fn resume(&self, pid: u32) -> Result<(), OsError> {
        self.with(pid, |p| p.suspended -= 1)
    }
    fn terminate(&self, pid: u32) -> Result<(), OsError> {
        self.with(pid, |p| p.alive = p.unkillable)
    }
    fn is_running(&self, pid: u32) -> bool {
        self.with(pid, |_| ()).is_ok()
    }
    fn command_line(&self, pid: u32) -> Option<String> {
        self.image_path(pid).map(|p| format!("\"{}\"", p.display()))
    }
    fn user(&self, _pid: u32) -> Option<String> {
        Some(r"PC\user".into())
    }
    fn session_id(&self, _pid: u32) -> Option<u32> {
        Some(1)
    }
    fn tcp_connections(&self, _pid: u32) -> Vec<TcpConnection> {
        Vec::new()
    }
}

/// Shares one FakeOs between the responder and the test.
#[derive(Clone, Default)]
struct SharedOs(Arc<FakeOs>);

impl ProcessOps for SharedOs {
    fn processes(&self) -> Vec<ProcessEntry> {
        self.0.processes()
    }
    fn creation_time(&self, pid: u32) -> Option<u64> {
        self.0.creation_time(pid)
    }
    fn image_path(&self, pid: u32) -> Option<PathBuf> {
        self.0.image_path(pid)
    }
    fn suspend(&self, pid: u32) -> Result<(), OsError> {
        self.0.suspend(pid)
    }
    fn resume(&self, pid: u32) -> Result<(), OsError> {
        self.0.resume(pid)
    }
    fn terminate(&self, pid: u32) -> Result<(), OsError> {
        self.0.terminate(pid)
    }
    fn is_running(&self, pid: u32) -> bool {
        self.0.is_running(pid)
    }
    fn command_line(&self, pid: u32) -> Option<String> {
        self.0.command_line(pid)
    }
    fn user(&self, pid: u32) -> Option<String> {
        self.0.user(pid)
    }
    fn session_id(&self, pid: u32) -> Option<u32> {
        self.0.session_id(pid)
    }
    fn tcp_connections(&self, pid: u32) -> Vec<TcpConnection> {
        self.0.tcp_connections(pid)
    }
}

#[derive(Clone, Default)]
struct FakeAutostarts {
    entries: Arc<Mutex<Vec<AutostartEntry>>>,
}

impl AutostartStore for FakeAutostarts {
    fn entries(&self) -> Vec<AutostartEntry> {
        self.entries.lock().unwrap().clone()
    }
    fn remove(&self, entry: &AutostartEntry) -> Result<Undo, String> {
        let mut e = self.entries.lock().unwrap();
        let before = e.len();
        e.retain(|x| x != entry);
        if e.len() == before {
            return Err("changed".into());
        }
        let AutostartLocation::RegistryValue {
            hive,
            wow64_32,
            key,
            value,
        } = entry.location.clone()
        else {
            return Err("unsupported in fake".into());
        };
        Ok(Undo::RegistryValue {
            hive,
            wow64_32,
            key,
            value,
            kind: 1,
            data: entry.command.clone().into_bytes(),
        })
    }
    fn restore(&self, _undo: &Undo) -> Result<(), String> {
        Ok(())
    }
}

/// Records what was quarantined.
#[derive(Clone, Default)]
struct Recorder(
    Arc<Mutex<Vec<(PathBuf, String)>>>,
    /// Set to make it fail.
    Arc<std::sync::atomic::AtomicBool>,
);

impl Quarantine for Recorder {
    fn quarantine(&self, image: &Path, reason: &str) -> Result<String, String> {
        if self.1.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("in use".into());
        }
        self.0
            .lock()
            .unwrap()
            .push((image.to_path_buf(), reason.to_string()));
        Ok("recorded".into())
    }
    fn quarantine_exact(
        &self,
        file: &Path,
        sha256: &[u8; 32],
        reason: &str,
    ) -> Result<String, String> {
        assert_eq!(sha256, &[7; 32]);
        self.quarantine(file, &format!("exact: {reason}"))
    }
}

/// Signed if installed under Windows or Program Files.
struct FakeSigner;

impl SignatureVerifier for FakeSigner {
    fn verify(&self, path: &Path) -> SignatureStatus {
        let p = path.to_string_lossy().to_ascii_lowercase();
        if p.starts_with(r"c:\windows\")
            || p.starts_with(r"c:\program files\")
            || p == SIGNED_IN_APPDATA.to_ascii_lowercase()
        {
            SignatureStatus::Signed {
                signer: "Test Publisher".into(),
                source: SignatureSource::Embedded,
                revocation_unchecked: false,
            }
        } else {
            SignatureStatus::Unsigned
        }
    }
}

// ---------- fixture ----------

const EXPLORER: &str = r"C:\Windows\explorer.exe";
const RANSOM: &str = r"C:\Users\user\Downloads\invoice.exe";
const SIGNED_IN_APPDATA: &str = r"C:\Users\user\AppData\Local\Chat\chat.exe";
const EDITOR: &str = r"C:\Program Files\Editor\editor.exe";

type TestPipeline = Pipeline<SharedOs, FakeAutostarts, Recorder, FakeSigner>;

struct Fixture {
    os: Arc<FakeOs>,
    autostarts: FakeAutostarts,
    quarantined: Recorder,
    pipeline: TestPipeline,
    evidence: tempfile::TempDir,
    events: Arc<MemorySink>,
}

fn fixture(watch_only: bool, on_timeout: TimeoutAction) -> Fixture {
    let os = Arc::new(FakeOs::default());
    os.add(1000, 4, EXPLORER, 10);
    os.add(500, 4, r"C:\Windows\System32\svchost.exe", 5);
    let autostarts = FakeAutostarts::default();
    let quarantined = Recorder::default();
    let trust = Arc::new(TrustEngine::new(
        FakeSigner,
        Allowlist::parse("", |_| None).unwrap(),
        Locations::new(
            r"C:\Windows",
            &[r"C:\Program Files"],
            &[(r"C:\Users\user\Downloads", "Downloads")],
            &[],
        ),
        Path::new(EXPLORER),
    ));
    let responder = Responder::new(
        SharedOs(os.clone()),
        autostarts.clone(),
        quarantined.clone(),
        trust.clone(),
        ResponseOptions {
            watch_only,
            ask_timeout: Duration::from_secs(60),
            on_timeout,
            autostart_cleanup: true,
        },
    )
    // The test process isn't in the fake process table.
    .with_guard(Guard::new(1, None));
    let evidence = tempfile::tempdir().unwrap();
    let events = Arc::new(MemorySink::default());
    let pipeline = Pipeline::new(
        trust,
        responder,
        PipelineSettings {
            dedup_window: Duration::from_secs(600),
            max_incidents: 100,
            ask_timeout: Duration::from_secs(60),
            on_timeout,
            evidence_dir: Some(evidence.path().to_path_buf()),
            first_id: 1,
        },
    )
    .with_events(events.clone());
    Fixture {
        os,
        autostarts,
        quarantined,
        pipeline,
        evidence,
        events,
    }
}

fn access(pid: u32, decoy: usize, kind: AccessKind) -> DecoyAccess {
    DecoyAccess {
        pid,
        tid: pid + 1,
        path: PathBuf::from(format!(r"C:\Users\user\Documents\!decoy-{decoy}.docx")),
        kind,
        timestamp: SystemTime::now(),
    }
}

/// A finished check that found `n` damaged documents.
fn damage(pid: u32, started: u64, n: usize) -> Inspection {
    let documents: Vec<PathBuf> = (0..n)
        .map(|i| PathBuf::from(format!(r"C:\Users\user\Documents\{i}.docx.locked")))
        .collect();
    Inspection {
        change: MassChange {
            pid,
            tid: pid + 1,
            changed: 10,
            documents: documents.clone(),
            since: SystemTime::now(),
            timestamp: SystemTime::now(),
        },
        started: Some(started),
        damage: Damage {
            checked: 10,
            damaged: documents,
        },
    }
}

// ---------- tests ----------

#[test]
fn a_program_damaging_documents_is_frozen_without_touching_a_decoy() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    let h = f.pipeline.handle_damage(&damage(2000, 20, 8)).unwrap();
    assert_eq!(h.level, Level::SuspendAndAsk);
    assert_eq!(f.os.suspended(2000), 1);
    assert!(f.os.alive(2000), "frozen, not killed");
    let inc = f.pipeline.incident(h.incident).unwrap();
    assert_eq!(inc.state, State::AwaitingUser);
    assert_eq!((inc.damaged.len(), inc.distinct_decoys), (8, 0));
    assert_eq!(f.events.codes(), vec![2001, 2100, 2101, 2102]);
    assert!(opened_event(&f.events.events())
        .message
        .contains("damaged at least 8 documents"));
    f.pipeline.decide(h.incident, Choice::Kill).unwrap();
    assert!(!f.os.alive(2000));
}

#[test]
fn too_little_damage_is_ignored() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    assert_eq!(f.pipeline.handle_damage(&damage(2000, 20, 4)), None);
    assert!(f.events.codes().is_empty());
}

#[test]
fn damage_and_then_a_decoy_is_one_incident_and_a_kill() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    f.pipeline.handle_damage(&damage(2000, 20, 8)).unwrap();
    let h = f.pipeline.handle(&access(2000, 1, AccessKind::Write));
    assert_eq!(h.observation, Observation::Escalate(1));
    assert!(!f.os.alive(2000));
}

#[test]
fn damage_found_late_never_freezes_a_process_that_reused_the_id() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, EDITOR, 99);
    assert_eq!(f.pipeline.handle_damage(&damage(2000, 20, 8)), None);
    assert_eq!(f.os.suspended(2000), 0);
    assert_eq!(f.events.codes(), vec![2001], "still reported");
}

/// The last incident-opened (2100) event.
fn opened_event(events: &[Event]) -> Event {
    events
        .iter()
        .rev()
        .find(|e| e.id.code() == 2100)
        .expect("an incident_opened event")
        .clone()
}

#[test]
fn ransomware_writing_fifty_decoys_is_one_incident_killed_once() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    f.os.add(2001, 2000, r"C:\Windows\System32\cmd.exe", 21);
    f.autostarts.entries.lock().unwrap().push(AutostartEntry {
        location: AutostartLocation::RegistryValue {
            hive: Hive::CurrentUser,
            wow64_32: false,
            key: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
            value: "invoice".into(),
        },
        command: format!("\"{RANSOM}\" --quiet"),
    });

    let mut responses = 0;
    for i in 0..50 {
        let h = f.pipeline.handle(&access(2000, i, AccessKind::Write));
        assert_eq!(h.incident, 1);
        if i == 0 {
            assert_eq!(h.level, Level::Kill);
            let opened = opened_event(&f.events.events());
            assert!(
                opened.message.contains("Decision: kill the process. Reason: the program is not digitally signed; it runs from a user-writable location"),
                "{}",
                opened.message
            );
        }
        // Later events arrive after the kill, like ETW events still in flight,
        // when the process can no longer be identified. They join incident 1.
        if h.observation.needs_response() {
            responses += 1;
        }
    }
    assert_eq!(responses, 1, "fifty accesses, one response");

    let inc = f.pipeline.incident(1).unwrap();
    assert_eq!(inc.state, State::Killed);
    assert_eq!((inc.accesses, inc.distinct_decoys), (50, 50));
    assert_eq!(inc.image.as_deref(), Some(Path::new(RANSOM)));
    assert!(inc
        .reasons
        .iter()
        .any(|r| r.contains("not digitally signed")));
    assert!(
        !f.os.alive(2000) && !f.os.alive(2001),
        "the whole tree is gone"
    );
    assert!(f.os.alive(1000), "its parent, Explorer, is untouched");
    // Cleanup ran: the Run entry for the same file is gone, and the file was
    // quarantined exactly once, with a reason that links to the evidence.
    assert!(f.autostarts.entries.lock().unwrap().is_empty());
    let q = f.quarantined.0.lock().unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].0, PathBuf::from(RANSOM));
    assert!(q[0].1.contains("process 2000"), "{}", q[0].1);
    // The evidence shows the parent chain.
    let ev = inc.evidence().unwrap();
    assert_eq!(ev.parents[0].name, "explorer.exe");
}

#[test]
fn incidents_are_written_to_the_evidence_folder() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    for i in 0..3 {
        f.pipeline.handle(&access(2000, i, AccessKind::Write));
    }
    assert!(f.pipeline.flush().is_empty());
    let path = f.evidence.path().join("incident-1.json");
    let saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(saved["state"], "killed");
    assert_eq!(saved["accesses"], 3);
    assert_eq!(saved["reports"][0]["outcome"], "Killed");
    // Ids carry on after a restart.
    assert_eq!(next_incident_id(f.evidence.path()), 2);
    assert_eq!(next_incident_id(Path::new(r"C:\does\not\exist")), 1);
}

#[test]
fn signed_program_writing_a_decoy_is_frozen_until_an_admin_decides() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(3000, 500, EDITOR, 30);
    let h = f.pipeline.handle(&access(3000, 1, AccessKind::Write));
    assert_eq!(h.level, Level::SuspendAndAsk);
    let inc = f.pipeline.incident(h.incident).unwrap();
    assert_eq!(inc.state, State::AwaitingUser);
    assert!(inc.deadline_unix_ms.is_some());
    assert_eq!(f.os.suspended(3000), 1);

    // More writes don't suspend it again.
    f.pipeline.handle(&access(3000, 2, AccessKind::Write));
    assert_eq!(f.os.suspended(3000), 1);

    let inc = f.pipeline.decide(h.incident, Choice::Resume).unwrap();
    assert_eq!(inc.state, State::Resumed);
    assert_eq!(f.os.suspended(3000), 0);
    assert!(f.os.alive(3000));
    // It can't be decided twice.
    assert!(f.pipeline.decide(h.incident, Choice::Kill).is_err());
    assert!(f.pipeline.decide(99, Choice::Kill).is_err());
}

#[test]
fn an_admin_can_choose_kill() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(3000, 500, EDITOR, 30);
    let id = f
        .pipeline
        .handle(&access(3000, 1, AccessKind::Delete))
        .incident;
    let inc = f.pipeline.decide(id, Choice::Kill).unwrap();
    assert_eq!(inc.state, State::Killed);
    assert!(inc
        .reasons
        .iter()
        .all(|r| !r.contains("administrator chose")));
    assert!(inc.notes.iter().any(|n| n.contains("Kill")));
    assert!(!f.os.alive(3000));
    // Installed in Program Files (protected): killed, but not quarantined and its
    // autostarts left alone.
    assert!(f.quarantined.0.lock().unwrap().is_empty());
}

#[test]
fn deciding_after_the_process_exited_fails_cleanly() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(3000, 500, EDITOR, 30);
    let id = f
        .pipeline
        .handle(&access(3000, 1, AccessKind::Write))
        .incident;
    f.os.exit(3000);
    let err = f.pipeline.decide(id, Choice::Kill).unwrap_err();
    assert!(err.contains("exited"), "{err}");
    assert_eq!(f.pipeline.incident(id).unwrap().state, State::Gone);
}

#[test]
fn reused_process_id_is_not_killed_by_an_old_decision() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(3000, 500, EDITOR, 30);
    let id = f
        .pipeline
        .handle(&access(3000, 1, AccessKind::Write))
        .incident;
    // The process exits and an unrelated one gets the same id.
    f.os.exit(3000);
    f.os.add(3000, 500, r"C:\Windows\System32\notepad.exe", 99);
    assert!(f.pipeline.decide(id, Choice::Kill).is_err());
    assert!(f.os.alive(3000));
}

#[test]
fn unanswered_question_stays_frozen_by_default() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(3000, 500, EDITOR, 30);
    let id = f
        .pipeline
        .handle(&access(3000, 1, AccessKind::Write))
        .incident;
    let deadline = f.pipeline.incident(id).unwrap().deadline_unix_ms.unwrap();
    assert!(f.pipeline.tick(deadline - 1).is_empty());
    assert_eq!(f.pipeline.tick(deadline), vec![id]);
    let inc = f.pipeline.incident(id).unwrap();
    assert_eq!(inc.state, State::TimedOutSuspended);
    assert_eq!(f.os.suspended(3000), 1);
    // An admin can still decide later.
    assert_eq!(
        f.pipeline.decide(id, Choice::Resume).unwrap().state,
        State::Resumed
    );
}

#[test]
fn unanswered_question_resumes_when_configured() {
    let mut f = fixture(false, TimeoutAction::Resume);
    f.os.add(3000, 500, EDITOR, 30);
    let id = f
        .pipeline
        .handle(&access(3000, 1, AccessKind::Write))
        .incident;
    let deadline = f.pipeline.incident(id).unwrap().deadline_unix_ms.unwrap();
    f.pipeline.tick(deadline);
    assert_eq!(f.pipeline.incident(id).unwrap().state, State::Resumed);
    assert_eq!(f.os.suspended(3000), 0);
}

#[test]
fn reading_then_writing_escalates_the_same_incident() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    // Started from Explorer: reading is only a warning.
    f.os.add(3000, 1000, EDITOR, 30);
    let h = f.pipeline.handle(&access(3000, 1, AccessKind::Read));
    assert_eq!(h.level, Level::Warn);
    let inc = f.pipeline.incident(1).unwrap();
    assert_eq!(inc.state, State::Warned);
    assert!(inc
        .deciding_reason
        .contains("started from Windows Explorer"));
    let opened = opened_event(&f.events.events());
    assert_eq!(opened.fields["decision"], "warn");
    assert!(
        opened
            .message
            .contains("Reason: it was started from Windows Explorer"),
        "{}",
        opened.message
    );
    assert_eq!(f.os.suspended(3000), 0, "warned and resumed");

    let h = f.pipeline.handle(&access(3000, 2, AccessKind::Write));
    assert_eq!(h.observation, Observation::Escalate(1));
    let inc = f.pipeline.incident(1).unwrap();
    assert_eq!(inc.state, State::AwaitingUser);
    assert_eq!(inc.reports.len(), 2);
    assert_eq!(f.os.suspended(3000), 1);
    // The escalation brings its own deciding reason, not the signature (which
    // is the first reason for any signed program).
    assert!(inc.reasons[0].contains("signed by"), "{:?}", inc.reasons);
    assert_eq!(
        inc.deciding_reason,
        "changing, renaming or deleting a decoy is never normal"
    );
    let opened = opened_event(&f.events.events());
    assert!(
        opened.message.starts_with("Incident 1 escalated:"),
        "{}",
        opened.message
    );
    assert_eq!(opened.fields["decision"], "suspend_and_ask");
    assert_eq!(
        opened.fields["deciding_reason"],
        "changing, renaming or deleting a decoy is never normal"
    );
    // An access that only joins the incident reports nothing.
    let before = f.events.events().len();
    f.pipeline.handle(&access(3000, 3, AccessKind::Write));
    assert_eq!(f.events.events().len(), before);
}

#[test]
fn watch_only_acts_on_nothing_and_can_be_switched_off() {
    let mut f = fixture(true, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    let h = f.pipeline.handle(&access(2000, 1, AccessKind::Write));
    assert_eq!(h.level, Level::Kill);
    assert_eq!(f.pipeline.incident(1).unwrap().state, State::WatchOnly);
    assert!(f.os.alive(2000));
    assert_eq!(f.os.suspended(2000), 0);
    assert!(f.quarantined.0.lock().unwrap().is_empty());

    f.pipeline.set_watch_only(false);
    assert!(!f.pipeline.watch_only());
    f.os.add(2100, 1000, RANSOM, 40);
    f.pipeline.handle(&access(2100, 1, AccessKind::Write));
    assert!(!f.os.alive(2100));
}

#[test]
fn a_program_seen_during_the_trial_is_stopped_once_protection_is_on() {
    let mut f = fixture(true, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    f.pipeline.handle(&access(2000, 1, AccessKind::Write));
    f.pipeline.handle(&access(2000, 2, AccessKind::Write));
    assert!(f.os.alive(2000));

    f.pipeline.set_watch_only(false);
    let h = f.pipeline.handle(&access(2000, 3, AccessKind::Write));
    assert_eq!(h.observation, Observation::Retry(1));
    assert!(!f.os.alive(2000));
    assert_eq!(f.pipeline.incident(1).unwrap().state, State::Killed);
}

#[test]
fn a_failed_kill_is_tried_again_but_not_forever() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    f.os.with(2000, |p| p.unkillable = true).unwrap();
    let start = SystemTime::now();
    let at = |ms: u64| DecoyAccess {
        timestamp: start + Duration::from_millis(ms),
        ..access(2000, 1, AccessKind::Write)
    };
    f.pipeline.handle(&at(0));
    assert_eq!(f.pipeline.incident(1).unwrap().state, State::Failed);
    // A burst straight after the failure doesn't hammer the process.
    assert_eq!(
        f.pipeline.handle(&at(10)).observation,
        Observation::Merged(1)
    );
    // Later accesses try again, a limited number of times.
    let retries = (1..=20)
        .filter(|i| f.pipeline.handle(&at(i * 2000)).observation == Observation::Retry(1))
        .count();
    assert_eq!(retries, 5);

    // And a retry that works finishes the job.
    f.os.add(2001, 1000, RANSOM, 21);
    f.os.with(2001, |p| p.unkillable = true).unwrap();
    let other = |ms: u64| DecoyAccess {
        pid: 2001,
        ..at(ms)
    };
    f.pipeline.handle(&other(0));
    f.os.with(2001, |p| p.unkillable = false).unwrap();
    f.pipeline.handle(&other(2000));
    assert_eq!(f.pipeline.incident(2).unwrap().state, State::Killed);
}

#[test]
fn a_timeout_never_resumes_a_process_that_reused_the_id() {
    let mut f = fixture(false, TimeoutAction::Resume);
    f.os.add(3000, 500, EDITOR, 30);
    let id = f
        .pipeline
        .handle(&access(3000, 1, AccessKind::Write))
        .incident;
    let deadline = f.pipeline.incident(id).unwrap().deadline_unix_ms.unwrap();
    f.os.add(3000, 500, EDITOR, 99);
    f.os.with(3000, |p| p.suspended = 1).unwrap();
    f.pipeline.tick(deadline);
    assert_eq!(f.os.suspended(3000), 1, "someone else suspended this one");
    assert_eq!(f.pipeline.incident(id).unwrap().state, State::Gone);
}

#[test]
fn a_frozen_program_can_still_be_resumed_after_switching_to_watch_only() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(3000, 500, EDITOR, 30);
    let id = f
        .pipeline
        .handle(&access(3000, 1, AccessKind::Write))
        .incident;
    f.pipeline.set_watch_only(true);
    let state = f.pipeline.decide(id, Choice::Resume).unwrap().state;
    assert_eq!(state, State::Resumed);
    assert_eq!(f.os.suspended(3000), 0, "really running again");
    assert!(!f.events.codes().contains(&4000), "{:?}", f.events.codes());
}

#[test]
fn a_process_that_started_after_the_damage_is_not_blamed_for_it() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    let filetime = |t: SystemTime| {
        let since_1970 = t.duration_since(std::time::UNIX_EPOCH).unwrap();
        11_644_473_600 * 10_000_000 + since_1970.as_nanos() as u64 / 100
    };
    let now = SystemTime::now();
    // It got the id of the program that changed the first documents.
    f.os.add(2000, 1000, RANSOM, filetime(now));
    let mut found = damage(2000, filetime(now), 6);
    found.change.since = now - Duration::from_secs(5);
    assert_eq!(f.pipeline.handle_damage(&found), None);
    assert_eq!(f.os.suspended(2000), 0);
    assert_eq!(f.events.codes(), vec![2001]);
    // Within what the clocks can differ, it is the same process.
    found.change.since = now - Duration::from_secs(1);
    assert!(f.pipeline.handle_damage(&found).is_some());
    assert_eq!(f.os.suspended(2000), 1);
}

#[test]
fn a_program_that_exited_is_recorded_without_acting() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    // pid 7777 isn't in the process table: it has already exited.
    let h = f.pipeline.handle(&access(7777, 1, AccessKind::Write));
    // Unidentified program: suspend-and-ask, but it is gone.
    assert_eq!(h.level, Level::SuspendAndAsk);
    assert_eq!(f.pipeline.incident(h.incident).unwrap().state, State::Gone);
}

#[test]
fn the_api_drives_the_pipeline() {
    let f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(3000, 500, EDITOR, 30);
    let os = f.os.clone();
    let f_events = f.events.clone();
    let pipeline = Mutex::new(f.pipeline);
    pipeline
        .lock()
        .unwrap()
        .handle(&access(3000, 1, AccessKind::Write));

    let vault_dir = tempfile::tempdir().unwrap();
    let registry_dir = tempfile::tempdir().unwrap();
    let registry = registry_dir.path().join("decoys.json");
    let vd = vault_dir.path().to_path_buf();
    let open_vault = move || Ok(Vault::with_key(&vd, [7u8; 32]));
    let shared = Shared {
        started_unix_ms: 1,
        ..Default::default()
    };
    shared.decoys.store(5, Ordering::SeqCst);
    let ctx = Context {
        shared: &shared,
        registry: &registry,
        data_dir: Path::new(r"C:\ProgramData\PoisAV"),
        vault: &open_vault,
        events: &*f_events,
    };
    let call = |r: Request| api::handle(&pipeline, &ctx, r).into_result();

    let status = call(Request::Status).unwrap();
    assert_eq!(status["decoys"], 5);
    assert_eq!(status["accesses"], 1);
    assert_eq!(status["pending"], serde_json::json!([1]));
    assert_eq!(status["watch_only"], false);

    let list = call(Request::Incidents { all: false }).unwrap();
    assert_eq!(list[0]["id"], 1);
    assert_eq!(list[0]["state"], "awaiting_user");
    assert_eq!(list[0]["level"], "suspend_and_ask");
    assert_eq!(
        list[0]["reason"],
        "changing, renaming or deleting a decoy is never normal"
    );

    let full = call(Request::Evidence { id: 1 }).unwrap();
    assert_eq!(full["reports"][0]["evidence"]["pid"], 3000);
    assert!(call(Request::Evidence { id: 42 }).is_err());

    let decided = call(Request::Decide {
        id: 1,
        choice: Choice::Kill,
    })
    .unwrap();
    assert_eq!(decided["state"], "killed");
    assert!(!os.alive(3000));

    assert_eq!(
        call(Request::SetWatchOnly { on: true }).unwrap()["watch_only"],
        true
    );
    assert!(pipeline.lock().unwrap().watch_only());

    // Quarantine goes to the vault.
    let file = vault_dir.path().join("sample.bin");
    std::fs::write(&file, b"sample").unwrap();
    let item = Vault::with_key(vault_dir.path(), [7u8; 32])
        .quarantine(&file, "test")
        .unwrap();
    let items = call(Request::QuarantineList).unwrap();
    assert_eq!(items[0]["id"], item.id.as_str());
    let restored = call(Request::QuarantineRestore {
        id: item.id.clone(),
        to: None,
        force: false,
    })
    .unwrap();
    assert_eq!(restored["id"], item.id.as_str());
    assert_eq!(std::fs::read(&file).unwrap(), b"sample");

    // Decoys: plant into a folder, the sensor is told to reload, verify sees them.
    let folder = tempfile::tempdir().unwrap();
    let planted = call(Request::DecoysPlant {
        dir: folder.path().to_path_buf(),
        count: 2,
    });
    match planted {
        Ok(v) => {
            assert_eq!(v["planted"].as_array().unwrap().len(), 2);
            assert!(shared.reload.load(Ordering::SeqCst));
            assert_eq!(f_events.codes().last(), Some(&1100));
            let verify = call(Request::DecoysVerify).unwrap();
            assert_eq!(verify.as_array().unwrap().len(), 2);
            assert!(verify
                .as_array()
                .unwrap()
                .iter()
                .all(|e| e["status"] == "intact"));
        }
        // The temp folder may be inside a cloud-synced profile on a dev machine.
        Err(e) => assert!(e.starts_with("skipped"), "{e}"),
    }
    assert!(call(Request::DecoysPlant {
        dir: folder.path().to_path_buf(),
        count: 0,
    })
    .is_err());
}

// ---------- events ----------

#[test]
fn a_kill_reports_each_step_once_with_fixed_ids() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    f.autostarts.entries.lock().unwrap().push(AutostartEntry {
        location: AutostartLocation::RegistryValue {
            hive: Hive::CurrentUser,
            wow64_32: false,
            key: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
            value: "invoice".into(),
        },
        command: format!("\"{RANSOM}\""),
    });
    for i in 0..50 {
        f.pipeline.handle(&access(2000, i, AccessKind::Write));
    }
    // 50 accesses: access, incident opened, suspended, killed, autostart
    // removed, quarantined. Once each.
    assert_eq!(f.events.codes(), vec![2000, 2100, 2101, 2103, 2104, 2105]);
    let events = f.events.events();
    let opened = &events[1];
    assert_eq!(opened.fields["incident"], 1);
    assert_eq!(opened.fields["pid"], 2000);
    assert_eq!(opened.fields["decision"], "kill");
    assert!(opened.fields["image"]
        .as_str()
        .unwrap()
        .ends_with("invoice.exe"));
    assert!(opened.fields["decoy"]
        .as_str()
        .unwrap()
        .contains("!decoy-0"));
    assert!(opened.message.contains("invoice.exe"), "{}", opened.message);
    assert!(opened.text().contains("reasons: "));
    assert!(events[3].message.starts_with("Killed invoice.exe"));
    assert_eq!(events[5].fields["ok"], true);
}

#[test]
fn a_question_and_its_answer_are_reported() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(3000, 500, EDITOR, 30);
    let id = f
        .pipeline
        .handle(&access(3000, 1, AccessKind::Write))
        .incident;
    assert_eq!(f.events.codes(), vec![2000, 2100, 2101, 2102]);
    let ask = &f.events.events()[3];
    assert!(ask.message.contains(&format!("poisav decide {id} kill")));
    f.pipeline.decide(id, Choice::Resume).unwrap();
    let codes = f.events.codes();
    assert_eq!(codes.last(), Some(&2106));
    let resolved = f.events.events().pop().unwrap();
    assert_eq!(resolved.fields["choice"], "resume");
    assert_eq!(resolved.fields["state"], "resumed");
}

#[test]
fn a_timeout_is_reported() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(3000, 500, EDITOR, 30);
    let id = f
        .pipeline
        .handle(&access(3000, 1, AccessKind::Write))
        .incident;
    let deadline = f.pipeline.incident(id).unwrap().deadline_unix_ms.unwrap();
    f.pipeline.tick(deadline);
    let last = f.events.events().pop().unwrap();
    assert_eq!(last.id.code(), 2107);
    assert_eq!(last.fields["action"], "stay_suspended");
}

#[test]
fn watch_only_reports_what_it_would_have_done_and_nothing_else() {
    let mut f = fixture(true, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    f.pipeline.handle(&access(2000, 1, AccessKind::Write));
    assert_eq!(f.events.codes(), vec![2000, 2100, 4000]);
    let would = f.events.events().pop().unwrap();
    assert_eq!(would.fields["decision"], "kill");
    assert!(would.message.contains("Nothing was done"));
    assert!(would.message.contains("allowlist"));
}

// ---------- known malware ----------

fn scanned(path: &str, confidence: Confidence) -> Scanned {
    Scanned {
        path: PathBuf::from(path),
        sha256: [7; 32],
        finding: Finding {
            engine: "hash list".into(),
            name: "Test.Malware".into(),
            confidence,
            description: None,
        },
    }
}

#[test]
fn running_malware_is_killed_with_its_children_and_quarantined() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    f.os.add(2001, 2000, r"C:\Windows\System32\cmd.exe", 21);
    f.os.add(3000, 1000, EDITOR, 22);
    // The sensor reports paths in lower case.
    let settled = f
        .pipeline
        .handle_scan(&scanned(&RANSOM.to_lowercase(), Confidence::Exact), false);
    assert!(settled);
    assert!(!f.os.alive(2000) && !f.os.alive(2001));
    assert!(f.os.alive(3000));
    assert_eq!(f.quarantined.0.lock().unwrap().len(), 1, "once, not twice");
    assert_eq!(f.events.codes(), vec![2200, 2100, 2101, 2103, 2105]);
    let inc = f.pipeline.incidents().next().unwrap();
    assert_eq!(inc.state, State::Killed);
    assert!(inc.deciding_reason.contains("Test.Malware"), "{inc:?}");
    assert_eq!(inc.distinct_decoys, 0);
}

#[test]
fn malware_that_does_not_run_is_quarantined_by_its_exact_contents() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    assert!(f
        .pipeline
        .handle_scan(&scanned(RANSOM, Confidence::Known), false));
    let q = f.quarantined.0.lock().unwrap().clone();
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].0, PathBuf::from(RANSOM));
    assert!(
        q[0].1.contains("Test.Malware") && q[0].1.starts_with("exact"),
        "{q:?}"
    );
    assert_eq!(f.events.codes(), vec![2200, 2105]);
    assert_eq!(f.pipeline.incidents().count(), 0);
}

#[test]
fn malware_that_cannot_be_quarantined_yet_is_tried_again_quietly() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    // A real file, so it is still there after quarantine failed.
    let file = f.evidence.path().join("evil.exe");
    std::fs::write(&file, "x").unwrap();
    let path = file.to_string_lossy().into_owned();
    f.quarantined
        .1
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let found = scanned(&path, Confidence::Exact);
    assert!(!f.pipeline.handle_scan(&found, false));
    assert!(!f.pipeline.handle_scan(&found, false));
    assert_eq!(f.events.codes(), vec![2200], "reported once");
    // It started in the meantime: now it is stopped.
    f.os.add(2000, 1000, &path, 20);
    assert!(f.pipeline.handle_scan(&found, false) || !f.os.alive(2000));
    assert!(!f.os.alive(2000));
    // The last try says that it is still there.
    assert!(f.pipeline.handle_scan(&found, true));
    let last = f.events.events().pop().unwrap();
    assert_eq!((last.id.code(), &last.fields["ok"]), (2105, &false.into()));
}

#[test]
fn nothing_in_a_protected_folder_is_touched_by_a_finding() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(3000, 1000, EDITOR, 22);
    assert!(f
        .pipeline
        .handle_scan(&scanned(EDITOR, Confidence::Exact), false));
    assert!(f.os.alive(3000));
    assert!(f.quarantined.0.lock().unwrap().is_empty());
    assert_eq!(f.events.codes(), vec![2200]);
    assert!(f.events.events()[0].message.contains("left alone"));
}

#[test]
fn something_suspicious_is_reported_once() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    for _ in 0..3 {
        assert!(f
            .pipeline
            .handle_scan(&scanned(RANSOM, Confidence::Suspicious), false));
    }
    assert!(f.os.alive(2000) && f.os.suspended(2000) == 0);
    assert_eq!(f.events.codes(), vec![2201]);
}

#[test]
fn a_signed_program_a_signature_matches_is_frozen_and_not_removed() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, SIGNED_IN_APPDATA, 20);
    assert!(f
        .pipeline
        .handle_scan(&scanned(SIGNED_IN_APPDATA, Confidence::Known), false));
    assert!(f.os.alive(2000));
    assert_eq!(f.os.suspended(2000), 1);
    assert!(f.quarantined.0.lock().unwrap().is_empty());
    let id = f.pipeline.incidents().next().unwrap().id;
    f.pipeline.decide(id, Choice::Kill).unwrap();
    assert_eq!(f.quarantined.0.lock().unwrap().len(), 1);
}

#[test]
fn watch_only_reports_malware_and_does_nothing() {
    let mut f = fixture(true, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, RANSOM, 20);
    for _ in 0..2 {
        assert!(f
            .pipeline
            .handle_scan(&scanned(RANSOM, Confidence::Exact), false));
    }
    assert!(f.os.alive(2000));
    assert!(f.quarantined.0.lock().unwrap().is_empty());
    assert_eq!(f.events.codes(), vec![2200, 4000]);
    // When the trial ends it is scanned again, and stopped.
    f.pipeline.set_watch_only(false);
    assert_eq!(f.pipeline.take_left_alone(), [PathBuf::from(RANSOM)]);
    assert!(f.pipeline.take_left_alone().is_empty());
}

#[test]
fn a_frozen_program_is_not_frozen_twice() {
    let mut f = fixture(false, TimeoutAction::StaySuspended);
    f.os.add(2000, 1000, SIGNED_IN_APPDATA, 20);
    let found = scanned(SIGNED_IN_APPDATA, Confidence::Known);
    // Frozen a day ago for damaging documents, and nobody has decided yet.
    let mut before = damage(2000, 20, 6);
    before.change.timestamp = SystemTime::now() - Duration::from_secs(24 * 3600);
    f.pipeline.handle_damage(&before).unwrap();
    assert_eq!(f.os.suspended(2000), 1);
    assert!(f.pipeline.handle_scan(&found, false));
    assert_eq!(f.os.suspended(2000), 1);
    assert_eq!(f.pipeline.incidents().count(), 1);
}
