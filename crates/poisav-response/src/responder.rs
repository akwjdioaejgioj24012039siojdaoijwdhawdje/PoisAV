//! Turns a trust decision into action: suspend, collect evidence, then resume,
//! wait for the user, or kill and clean up.

use std::path::PathBuf;
use std::time::Duration;

use poisav_trust::Decision;
use serde::{Deserialize, Serialize};

use crate::autostart::{remediate, AutostartStore, RemediationReport};
use crate::evidence::{capture, Evidence, ImageTrust};
use crate::os::{OsError, ProcessOps};
use crate::quarantine::Quarantine;
use crate::safety::Guard;
use crate::tree::descendants_from;

/// What happens when the user doesn't answer a "suspend and ask" in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TimeoutAction {
    /// Leave the process frozen until someone decides. The default: a frozen
    /// program can't do harm, and nothing is lost by waiting.
    #[default]
    StaySuspended,
    /// Let it continue.
    Resume,
}

/// Settings for the responder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseOptions {
    /// Never suspend, resume, kill or remove anything; only log what would happen.
    pub watch_only: bool,
    /// How long to wait for the user after "suspend and ask".
    pub ask_timeout: Duration,
    /// What to do when that time runs out. There is deliberately no "kill" option.
    pub on_timeout: TimeoutAction,
    /// After a kill, remove autostart entries that run the same file. On by
    /// default; an administrator can turn it off by policy.
    pub autostart_cleanup: bool,
}

impl Default for ResponseOptions {
    fn default() -> Self {
        ResponseOptions {
            watch_only: false,
            ask_timeout: Duration::from_secs(120),
            on_timeout: TimeoutAction::StaySuspended,
            autostart_cleanup: true,
        }
    }
}

/// How a response ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// Decision was Ignore: logged only.
    Ignored,
    /// The process is protected; nothing was done.
    Refused {
        /// Why.
        reason: String,
    },
    /// The process had already exited.
    ProcessGone,
    /// Watch-only mode: nothing was done.
    WatchOnly,
    /// Evidence taken, and left running (Warn).
    Warned,
    /// Let go after being frozen.
    Resumed,
    /// Left suspended, waiting for the user (SuspendAndAsk).
    AwaitingUser,
    /// The tree was terminated (Kill).
    Killed,
    /// The process couldn't be suspended or stopped.
    Failed {
        /// Why.
        reason: String,
    },
}

/// Emitted when the user has to decide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDecisionRequest {
    /// The process that touched the decoy.
    pub pid: u32,
    /// Everything that was suspended.
    pub suspended: Vec<u32>,
    /// How long to wait for an answer.
    pub timeout_secs: u64,
    /// What happens after that.
    pub on_timeout: TimeoutAction,
}

/// Everything that happened, for the log and the user's report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseReport {
    /// The process acted on.
    pub pid: u32,
    /// The decision that was applied.
    pub decision: String,
    /// Whether watch-only mode was on.
    pub watch_only: bool,
    /// How it ended.
    pub outcome: Outcome,
    /// Each step, in order, in plain words.
    pub log: Vec<String>,
    /// The evidence record, if one was taken.
    pub evidence: Option<Evidence>,
    /// Processes suspended (and still suspended, unless resumed or killed).
    pub suspended: Vec<u32>,
    /// Processes confirmed terminated.
    pub killed: Vec<u32>,
    /// Autostart cleanup, after a kill (or what would be cleaned, in watch-only).
    pub remediation: Option<RemediationReport>,
    /// What quarantine said.
    pub quarantine: Option<String>,
    /// Set when the user must decide.
    pub user_decision: Option<UserDecisionRequest>,
}

/// Applies decisions. All OS access goes through the four parts, so the logic is
/// tested with fakes.
pub struct Responder<O, A, Q, T> {
    os: O,
    autostarts: A,
    quarantine: Q,
    trust: T,
    guard: Guard,
    options: ResponseOptions,
    env: fn(&str) -> Option<String>,
}

fn real_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

impl<O: ProcessOps, A: AutostartStore, Q: Quarantine, T: ImageTrust> Responder<O, A, Q, T> {
    /// A responder that protects the current process and its parent.
    pub fn new(os: O, autostarts: A, quarantine: Q, trust: T, options: ResponseOptions) -> Self {
        let guard = Guard::for_current_process(&os);
        Responder {
            os,
            autostarts,
            quarantine,
            trust,
            guard,
            options,
            env: real_env,
        }
    }

    /// Replaces the safety guard (tests use this to pretend to be another process).
    pub fn with_guard(mut self, guard: Guard) -> Self {
        self.guard = guard;
        self
    }

    /// Replaces how `%VARIABLES%` in autostart commands are expanded.
    pub fn with_env(mut self, env: fn(&str) -> Option<String>) -> Self {
        self.env = env;
        self
    }

    /// The current options.
    pub fn options(&self) -> &ResponseOptions {
        &self.options
    }

    /// Turns watch-only mode on or off while running.
    pub fn set_watch_only(&mut self, on: bool) {
        self.options.watch_only = on;
    }

    /// Turns autostart cleanup after a kill on or off.
    pub fn set_autostart_cleanup(&mut self, on: bool) {
        self.options.autostart_cleanup = on;
    }

    /// The process operations, e.g. for checking results.
    pub fn os(&self) -> &O {
        &self.os
    }

    /// The quarantine, e.g. to see what it recorded.
    pub fn quarantine(&self) -> &Q {
        &self.quarantine
    }

    /// The autostart store, e.g. to undo removals.
    pub fn autostarts(&self) -> &A {
        &self.autostarts
    }

    /// Applies `decision` to `pid`. `reasons` come from the trust engine.
    pub fn respond(&self, pid: u32, decision: Decision, reasons: &[String]) -> ResponseReport {
        let mut r = ResponseReport {
            pid,
            decision: format!("{decision:?}"),
            watch_only: self.options.watch_only,
            outcome: Outcome::Ignored,
            log: vec![format!("decision for process {pid}: {decision}")],
            evidence: None,
            suspended: vec![],
            killed: vec![],
            remediation: None,
            quarantine: None,
            user_decision: None,
        };
        r.log.extend(reasons.iter().map(|x| format!("reason: {x}")));

        if decision == Decision::Ignore {
            r.log.push("ignored: logged only".into());
            return r;
        }

        let snapshot = self.os.processes();
        let Some(name) = snapshot
            .iter()
            .find(|p| p.pid == pid)
            .map(|p| p.name.clone())
        else {
            r.log.push(format!("process {pid} has already exited"));
            r.outcome = Outcome::ProcessGone;
            return r;
        };
        if let Err(reason) = self
            .guard
            .check(pid, &name, self.os.image_path(pid).as_deref())
        {
            r.log.push(format!("refused: {reason}"));
            r.outcome = Outcome::Refused { reason };
            return r;
        }

        if self.options.watch_only {
            let tree = self.allowed(&descendants_from(&self.os, &snapshot, &[pid]), &mut r.log);
            if decision != Decision::Warn {
                r.log.push(format!("watch-only: would suspend {tree:?}"));
            }
            let evidence = capture(
                &self.os,
                &self.trust,
                pid,
                &snapshot,
                &tree,
                &r.decision,
                reasons,
            );
            match decision {
                Decision::Warn => r.log.push("watch-only: would leave it running".into()),
                Decision::SuspendAndAsk => r.log.push("watch-only: would then ask the user".into()),
                Decision::Kill => {
                    r.log.push(format!("watch-only: would terminate {tree:?}"));
                    if evidence.location_protected == Some(true) {
                        r.log.push(
                            "watch-only: executable is in a protected folder; no autostart cleanup or quarantine".into(),
                        );
                    } else if let Some(image) = &evidence.image {
                        let rem = if self.options.autostart_cleanup {
                            remediate(&self.autostarts, image, true, self.env)
                        } else {
                            RemediationReport::default()
                        };
                        for e in &rem.would_remove {
                            r.log
                                .push(format!("watch-only: would remove {}", e.location));
                        }
                        r.log
                            .push(format!("watch-only: would quarantine {}", image.display()));
                        r.remediation = Some(rem);
                    }
                }
                Decision::Ignore => {}
            }
            r.evidence = Some(evidence);
            r.outcome = Outcome::WatchOnly;
            return r;
        }

        // A warned program keeps running anyway, so freezing it would only be in the
        // way: this may be Explorer, and its descendants are everything the person has
        // open.
        if decision == Decision::Warn {
            r.evidence = Some(capture(
                &self.os,
                &self.trust,
                pid,
                &snapshot,
                &descendants_from(&self.os, &snapshot, &[pid]),
                &r.decision,
                reasons,
            ));
            r.log.push("evidence captured; left running".into());
            r.outcome = Outcome::Warned;
            return r;
        }

        // Freeze first, then look. The root goes first so it can't start new
        // children while the tree is being listed; then each pass suspends the
        // children found so far, until a pass finds nothing new.
        let mut suspended = Vec::new();
        match self.os.suspend(pid) {
            Ok(()) => {
                suspended.push(pid);
                r.log.push(format!("suspended {name} (process {pid})"));
            }
            Err(OsError::Gone(_)) => {
                r.log
                    .push(format!("process {pid} exited before it could be suspended"));
                r.outcome = Outcome::ProcessGone;
                return r;
            }
            Err(e) => {
                r.log.push(format!("could not suspend process {pid}: {e}"));
                if decision != Decision::Kill {
                    r.outcome = Outcome::Failed {
                        reason: e.to_string(),
                    };
                    return r;
                }
            }
        }
        let mut tree = vec![pid];
        for _ in 0..4 {
            let snapshot = self.os.processes();
            let found = self.allowed(&descendants_from(&self.os, &snapshot, &tree), &mut r.log);
            let new: Vec<u32> = found.into_iter().filter(|p| !tree.contains(p)).collect();
            if new.is_empty() {
                break;
            }
            for child in new {
                match self.os.suspend(child) {
                    Ok(()) => {
                        suspended.push(child);
                        r.log.push(format!("suspended child process {child}"));
                    }
                    Err(e) => r
                        .log
                        .push(format!("could not suspend child process {child}: {e}")),
                }
                tree.push(child);
            }
        }
        r.suspended = suspended.clone();

        let snapshot = self.os.processes();
        let evidence = capture(
            &self.os,
            &self.trust,
            pid,
            &snapshot,
            &tree,
            &r.decision,
            reasons,
        );
        r.log.push("evidence captured".into());
        let image = evidence.image.clone();
        r.evidence = Some(evidence);

        match decision {
            Decision::SuspendAndAsk => {
                r.log.push(format!(
                    "left suspended; waiting up to {}s for the user (then: {:?})",
                    self.options.ask_timeout.as_secs(),
                    self.options.on_timeout
                ));
                r.user_decision = Some(UserDecisionRequest {
                    pid,
                    suspended,
                    timeout_secs: self.options.ask_timeout.as_secs(),
                    on_timeout: self.options.on_timeout,
                });
                r.outcome = Outcome::AwaitingUser;
            }
            Decision::Kill => self.kill(&tree, image, &mut r),
            Decision::Ignore | Decision::Warn => unreachable!("handled above"),
        }
        r
    }

    fn kill(&self, tree: &[u32], image: Option<PathBuf>, r: &mut ResponseReport) {
        // Children first, so nothing is left orphaned and running if the root
        // goes but a child can't be stopped.
        for &p in tree.iter().rev() {
            match self.os.terminate(p) {
                Ok(()) if !self.os.is_running(p) => {
                    r.killed.push(p);
                    r.log.push(format!("terminated process {p}"));
                }
                Ok(()) => r
                    .log
                    .push(format!("process {p} is still running after terminate")),
                Err(OsError::Gone(_)) => r.log.push(format!("process {p} had already exited")),
                Err(e) => r.log.push(format!("could not terminate process {p}: {e}")),
            }
        }
        r.suspended.retain(|p| !r.killed.contains(p));
        let root_gone = !self.os.is_running(r.pid);
        if !root_gone {
            r.outcome = Outcome::Failed {
                reason: format!("process {} is still running", r.pid),
            };
            return;
        }
        r.outcome = Outcome::Killed;
        let Some(image) = image else {
            r.log
                .push("executable unknown: skipped autostart cleanup and quarantine".into());
            return;
        };
        if r.evidence.as_ref().and_then(|e| e.location_protected) == Some(true) {
            r.log.push(format!(
                "{} is in a protected system folder, so it is a legitimate program that was misused; its autostart entries belong to Windows or installed software and it is not quarantined",
                image.display()
            ));
            return;
        }
        let rem = if self.options.autostart_cleanup {
            remediate(&self.autostarts, &image, false, self.env)
        } else {
            r.log
                .push("autostart cleanup is turned off by policy; entries were left alone".into());
            RemediationReport::default()
        };
        for x in &rem.removed {
            r.log
                .push(format!("removed autostart: {}", x.entry.location));
        }
        for (e, why) in &rem.failed {
            r.log
                .push(format!("could not remove autostart {}: {why}", e.location));
        }
        if self.options.autostart_cleanup && rem.removed.is_empty() && rem.failed.is_empty() {
            r.log
                .push(format!("no autostart entries run {}", image.display()));
        }
        r.remediation = Some(rem);
        let reason = match &r.evidence {
            Some(e) => format!(
                "killed by PoisAV (process {}, evidence captured at {} ms): {}",
                e.pid,
                e.captured_unix_ms,
                e.reasons.join("; ")
            ),
            None => format!("killed by PoisAV (process {})", r.pid),
        };
        let q = match self.quarantine.quarantine(&image, &reason) {
            Ok(s) => s,
            Err(e) => format!("quarantine failed: {e}"),
        };
        r.log.push(q.clone());
        r.quarantine = Some(q);
    }

    /// Resumes `pid` and its descendants (after the user lets it continue).
    /// In watch-only mode it only reports what it would do.
    pub fn resume_tree(&self, pid: u32) -> ResponseReport {
        self.resume_with(pid, !self.options.watch_only)
    }

    /// Resumes a tree PoisAV froze earlier, also in watch-only mode: switching to
    /// watch-only must not leave a program frozen for good.
    pub fn release_tree(&self, pid: u32) -> ResponseReport {
        self.resume_with(pid, true)
    }

    fn resume_with(&self, pid: u32, act: bool) -> ResponseReport {
        let mut r = ResponseReport {
            pid,
            decision: "Resume".into(),
            watch_only: self.options.watch_only,
            outcome: Outcome::Resumed,
            log: vec![],
            evidence: None,
            suspended: vec![],
            killed: vec![],
            remediation: None,
            quarantine: None,
            user_decision: None,
        };
        let snapshot = self.os.processes();
        let Some(name) = snapshot
            .iter()
            .find(|p| p.pid == pid)
            .map(|p| p.name.clone())
        else {
            r.outcome = Outcome::ProcessGone;
            return r;
        };
        if let Err(reason) = self
            .guard
            .check(pid, &name, self.os.image_path(pid).as_deref())
        {
            r.log.push(format!("refused: {reason}"));
            r.outcome = Outcome::Refused { reason };
            return r;
        }
        let tree = self.allowed(&descendants_from(&self.os, &snapshot, &[pid]), &mut r.log);
        for &p in tree.iter().rev() {
            if !act {
                r.log.push(format!("watch-only: would resume process {p}"));
                continue;
            }
            match self.os.resume(p) {
                Ok(()) => r.log.push(format!("resumed process {p}")),
                Err(e) => r.log.push(format!("could not resume process {p}: {e}")),
            }
        }
        r
    }

    /// Drops tree members the guard protects, logging each.
    fn allowed(&self, pids: &[u32], log: &mut Vec<String>) -> Vec<u32> {
        let snapshot = self.os.processes();
        pids.iter()
            .copied()
            .filter(|&p| {
                let name = snapshot
                    .iter()
                    .find(|e| e.pid == p)
                    .map(|e| e.name.as_str())
                    .unwrap_or("");
                match self.guard.check(p, name, self.os.image_path(p).as_deref()) {
                    Ok(()) => true,
                    Err(why) => {
                        log.push(format!("skipping process {p}: {why}"));
                        false
                    }
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autostart::fake::FakeStore;
    use crate::evidence::{FnTrust, ImageFacts};
    use crate::os::fake::FakeOs;
    use crate::quarantine::StubQuarantine;
    use std::path::Path;

    type Trust = FnTrust<fn(&Path) -> ImageFacts>;
    fn trust() -> Trust {
        FnTrust(|p| ImageFacts {
            signature: "unsigned".into(),
            location: "user-writable".into(),
            protected: p.starts_with(r"C:\Windows"),
        })
    }
    fn env(_: &str) -> Option<String> {
        None
    }

    const SYS32_LSASS: &str = r"C:\Windows\System32\lsass.exe";

    /// evil (10) -> cmd (11) -> vssadmin (12); unrelated 20.
    fn setup(watch_only: bool) -> Responder<FakeOs, FakeStore, StubQuarantine, Trust> {
        let os = FakeOs::default();
        os.add(1, 0, "explorer.exe", 1)
            .add(10, 1, "evil.exe", 100)
            .add(11, 10, "cmd.exe", 110)
            .add(12, 11, "vssadmin.exe", 120)
            .add(20, 1, "notepad.exe", 50)
            .add(600, 1, "lsass.exe", 2);
        os.set_image(600, Some(SYS32_LSASS));
        let store = FakeStore::default();
        store.run_key("Evil", r"C:\Users\x\Downloads\evil.exe /persist");
        store.run_key("Other", r"C:\Users\x\Downloads\notepad.exe");
        let options = ResponseOptions {
            watch_only,
            ..Default::default()
        };
        Responder::new(os, store, StubQuarantine::default(), trust(), options)
            .with_guard(Guard::new(9999, Some(9998)).with_system32(r"C:\Windows\System32"))
            .with_env(env)
    }

    #[test]
    fn ignore_only_logs() {
        let r = setup(false);
        let rep = r.respond(10, Decision::Ignore, &[]);
        assert_eq!(rep.outcome, Outcome::Ignored);
        assert!(r.os().calls.borrow().is_empty());
    }

    #[test]
    fn warn_captures_evidence_and_never_freezes() {
        let r = setup(false);
        let rep = r.respond(10, Decision::Warn, &["parent is Explorer".into()]);
        assert_eq!(rep.outcome, Outcome::Warned);
        assert_eq!(r.os().count("suspend"), 0);
        let ev = rep.evidence.unwrap();
        assert_eq!(ev.tree, vec![10, 11, 12]);
        assert_eq!(ev.reasons, vec!["parent is Explorer"]);
    }

    #[test]
    fn ask_leaves_tree_suspended_with_no_auto_kill() {
        let r = setup(false);
        let rep = r.respond(10, Decision::SuspendAndAsk, &[]);
        assert_eq!(rep.outcome, Outcome::AwaitingUser);
        for p in [10, 11, 12] {
            assert_eq!(r.os().suspended(p), 1);
        }
        assert_eq!(r.os().suspended(20), 0);
        let req = rep.user_decision.unwrap();
        assert_eq!(req.on_timeout, TimeoutAction::StaySuspended);
        assert_eq!(req.suspended, vec![10, 11, 12]);
        assert_eq!(r.os().count("terminate"), 0);

        let resumed = r.resume_tree(10);
        assert_eq!(resumed.outcome, Outcome::Resumed);
        for p in [10, 11, 12] {
            assert_eq!(r.os().suspended(p), 0);
        }
    }

    #[test]
    fn kill_terminates_tree_and_cleans_up() {
        let r = setup(false);
        let rep = r.respond(10, Decision::Kill, &[]);
        assert_eq!(rep.outcome, Outcome::Killed, "{:#?}", rep.log);
        for p in [10, 11, 12] {
            assert!(!r.os().alive(p));
        }
        assert!(r.os().alive(20));
        let rem = rep.remediation.unwrap();
        assert_eq!(rem.removed.len(), 1);
        assert_eq!(r.autostarts().entries().len(), 1);
        assert_eq!(
            r.quarantine().recorded(),
            vec![PathBuf::from(r"C:\Users\x\Downloads\evil.exe")]
        );
        // Children are terminated before the root.
        let calls = r.os().calls.borrow().clone();
        let order: Vec<&String> = calls
            .iter()
            .filter(|c| c.starts_with("terminate"))
            .collect();
        assert_eq!(order, vec!["terminate 12", "terminate 11", "terminate 10"]);
    }

    #[test]
    fn kill_without_autostart_cleanup_leaves_entries_alone() {
        let mut r = setup(false);
        r.set_autostart_cleanup(false);
        let rep = r.respond(10, Decision::Kill, &[]);
        assert_eq!(rep.outcome, Outcome::Killed);
        assert!(rep.remediation.unwrap().removed.is_empty());
        assert_eq!(r.autostarts().entries().len(), 2);
        assert!(rep.log.iter().any(|l| l.contains("turned off by policy")));
        // Quarantine still happens.
        assert_eq!(r.quarantine().recorded().len(), 1);
    }

    #[test]
    fn watch_only_never_touches_anything() {
        for d in [Decision::Warn, Decision::SuspendAndAsk, Decision::Kill] {
            let r = setup(true);
            let rep = r.respond(10, d, &[]);
            assert_eq!(rep.outcome, Outcome::WatchOnly);
            assert!(r.os().calls.borrow().is_empty(), "{d:?}");
            assert_eq!(r.autostarts().entries().len(), 2);
            assert!(r.quarantine().recorded().is_empty());
            assert!(rep.evidence.is_some());
            if d == Decision::Kill {
                assert_eq!(rep.remediation.unwrap().would_remove.len(), 1);
            }
        }
    }

    #[test]
    fn refuses_protected_processes() {
        let r = setup(false);
        for pid in [4, 600, 9999, 9998] {
            r.os()
                .add(9999, 1, "poisav.exe", 5)
                .add(9998, 1, "cmd.exe", 4);
            r.os().add(4, 0, "System", 0);
            let rep = r.respond(pid, Decision::Kill, &[]);
            assert!(matches!(rep.outcome, Outcome::Refused { .. }), "{pid}");
        }
        assert!(r.os().calls.borrow().is_empty());
    }

    #[test]
    fn protected_child_is_skipped() {
        let r = setup(false);
        // A critical process listed as a child of the target (spoofed parent pid).
        r.os().add(13, 10, "csrss.exe", 130);
        r.os().set_image(13, Some(r"C:\Windows\System32\csrss.exe"));
        let rep = r.respond(10, Decision::Kill, &[]);
        assert!(r.os().alive(13));
        assert!(rep.log.iter().any(|l| l.contains("skipping process 13")));
    }

    #[test]
    fn malware_named_like_a_critical_process_is_stopped() {
        let r = setup(false);
        // csrss.exe saved in Downloads is just malware with a borrowed name.
        r.os().add(30, 1, "csrss.exe", 300);
        let rep = r.respond(30, Decision::Kill, &[]);
        assert!(
            !matches!(rep.outcome, Outcome::Refused { .. }),
            "{:?}",
            rep.log
        );
        assert!(!r.os().alive(30));
    }

    #[test]
    fn child_named_like_a_critical_process_outside_system32_is_stopped() {
        let r = setup(false);
        r.os().add(13, 10, "lsass.exe", 130);
        let rep = r.respond(10, Decision::Kill, &[]);
        assert!(!r.os().alive(13), "{:?}", rep.log);
    }

    #[test]
    fn critical_name_with_unreadable_image_is_refused() {
        let r = setup(false);
        r.os().add(31, 1, "services.exe", 310);
        r.os().set_image(31, None);
        let rep = r.respond(31, Decision::Kill, &[]);
        assert!(matches!(rep.outcome, Outcome::Refused { .. }));
        assert!(r.os().alive(31));
    }

    #[test]
    fn killing_a_system_binary_leaves_its_autostarts_alone() {
        let r = setup(false);
        r.os().add(30, 1, "cmd.exe", 300);
        r.os().procs.borrow_mut().get_mut(&30).unwrap().image =
            Some(PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        r.autostarts()
            .run_key("Legit", r"C:\Windows\System32\cmd.exe /c backup.bat");
        let rep = r.respond(30, Decision::Kill, &[]);
        assert_eq!(rep.outcome, Outcome::Killed);
        assert!(rep.remediation.is_none());
        assert_eq!(r.autostarts().entries().len(), 3);
        assert!(r.quarantine().recorded().is_empty());
    }

    #[test]
    fn gone_process_is_reported() {
        let r = setup(false);
        let rep = r.respond(4242, Decision::Kill, &[]);
        assert_eq!(rep.outcome, Outcome::ProcessGone);
    }

    #[test]
    fn suspend_denied_fails_unless_killing() {
        let r = setup(false);
        r.os().deny(10);
        let rep = r.respond(10, Decision::SuspendAndAsk, &[]);
        assert!(matches!(rep.outcome, Outcome::Failed { .. }));
        let rep = r.respond(10, Decision::Kill, &[]);
        // Terminate is also denied for the root, so the kill fails, but the
        // children were still stopped.
        assert!(matches!(rep.outcome, Outcome::Failed { .. }));
        assert!(!r.os().alive(11));
        assert!(r.quarantine().recorded().is_empty());
    }
}
