//! Real process and registry tests. No admin needed: they only act on processes
//! this test starts, and on registry values it creates under HKCU.
#![cfg(windows)]

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use poisav_response::autostart::remediate;
use poisav_response::{
    AutostartEntry, AutostartLocation, AutostartStore, Guard, Hive, Outcome, ProcessOps, Responder,
    ResponseOptions, StubQuarantine, Undo, WindowsAutostarts, WindowsOps,
};
use poisav_trust::{system_engine, Decision};

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// An autostart store with nothing in it, so process tests never touch the real
/// autostart locations.
struct NoAutostarts;

impl AutostartStore for NoAutostarts {
    fn entries(&self) -> Vec<AutostartEntry> {
        vec![]
    }
    fn remove(&self, _: &AutostartEntry) -> Result<Undo, String> {
        Err("not used".into())
    }
    fn restore(&self, _: &Undo) -> Result<(), String> {
        Ok(())
    }
}

/// Kills the test's process tree even if an assertion fails.
struct Spawned(Child);

impl Drop for Spawned {
    fn drop(&mut self) {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &self.0.id().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = self.0.wait();
    }
}

/// `cmd` -> `cmd` -> busy loop. The inner loop burns CPU forever, so a frozen
/// process is easy to see: its CPU time stops going up.
fn spawn_busy_tree() -> Spawned {
    let child = Command::new("cmd.exe")
        .raw_arg(r#"/d /c cmd.exe /d /c "for /l %i in (1,0,2) do @rem""#)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn cmd");
    Spawned(child)
}

fn wait_for_tree(os: &WindowsOps, root: u32, size: usize) -> Vec<u32> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let tree = poisav_response::tree::process_tree(os, root);
        let cmds = tree
            .iter()
            .filter(|&&p| {
                os.image_path(p)
                    .is_some_and(|i| i.to_string_lossy().to_lowercase().ends_with("cmd.exe"))
            })
            .count();
        if cmds >= size || Instant::now() > deadline {
            return tree;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn cpu(os: &WindowsOps, pids: &[u32]) -> Duration {
    pids.iter().filter_map(|&p| os.cpu_time(p)).sum()
}

fn responder(
    watch_only: bool,
) -> Responder<
    WindowsOps,
    NoAutostarts,
    StubQuarantine,
    poisav_trust::TrustEngine<poisav_trust::WindowsVerifier>,
> {
    Responder::new(
        WindowsOps,
        NoAutostarts,
        StubQuarantine::default(),
        system_engine(None),
        ResponseOptions {
            watch_only,
            ..Default::default()
        },
    )
}

#[test]
fn suspend_capture_and_kill_a_process_tree() {
    let os = WindowsOps;
    let spawned = spawn_busy_tree();
    let root = spawned.0.id();
    let tree = wait_for_tree(&os, root, 2);
    assert!(tree.len() >= 2, "expected cmd -> cmd, got {tree:?}");

    // Running: CPU time goes up.
    let before = cpu(&os, &tree);
    std::thread::sleep(Duration::from_millis(400));
    assert!(cpu(&os, &tree) > before, "busy loop isn't using CPU");

    // Suspend and ask: the tree stays frozen.
    let r = responder(false);
    let rep = r.respond(root, Decision::SuspendAndAsk, &["test".into()]);
    assert_eq!(rep.outcome, Outcome::AwaitingUser, "{:#?}", rep.log);
    for p in &tree {
        assert!(
            rep.suspended.contains(p),
            "{p} not suspended: {:#?}",
            rep.log
        );
    }
    std::thread::sleep(Duration::from_millis(100));
    let frozen = cpu(&os, &tree);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(cpu(&os, &tree), frozen, "CPU time moved while suspended");

    // Evidence was captured while frozen.
    let ev = rep.evidence.expect("evidence");
    assert!(ev
        .image
        .as_ref()
        .unwrap()
        .to_string_lossy()
        .to_lowercase()
        .ends_with(r"system32\cmd.exe"));
    assert_eq!(ev.sha256.as_ref().map(String::len), Some(64));
    assert!(ev.signature.as_ref().unwrap().contains("Microsoft"));
    assert_eq!(ev.location_protected, Some(true));
    assert!(ev.command_line.as_ref().unwrap().contains("for /l"));
    assert_eq!(ev.parents.first().map(|p| p.pid), Some(std::process::id()));
    assert!(ev.user.is_some() && ev.session_id.is_some());
    let json = serde_json::to_string_pretty(&ev).unwrap();
    assert!(json.contains("\"sha256\""));

    // Kill: the whole tree goes. cmd.exe is a protected system binary, so there
    // is no autostart cleanup or quarantine.
    let rep = r.respond(root, Decision::Kill, &["test".into()]);
    assert_eq!(rep.outcome, Outcome::Killed, "{:#?}", rep.log);
    for p in &tree {
        assert!(!os.is_running(*p), "{p} still running");
    }
    assert!(rep.remediation.is_none());
    assert!(r.quarantine().recorded().is_empty());
}

#[test]
fn watch_only_does_not_suspend() {
    let os = WindowsOps;
    let spawned = spawn_busy_tree();
    let root = spawned.0.id();
    let tree = wait_for_tree(&os, root, 2);
    let rep = responder(true).respond(root, Decision::Kill, &[]);
    assert_eq!(rep.outcome, Outcome::WatchOnly);
    assert!(rep.evidence.is_some());
    let before = cpu(&os, &tree);
    std::thread::sleep(Duration::from_millis(400));
    assert!(
        cpu(&os, &tree) > before,
        "watch-only must not freeze anything"
    );
    assert!(tree.iter().all(|&p| os.is_running(p)));
}

#[test]
fn refuses_own_process_and_critical_ones() {
    let os = WindowsOps;
    let r = responder(false);
    let me = std::process::id();
    assert!(matches!(
        r.respond(me, Decision::Kill, &[]).outcome,
        Outcome::Refused { .. }
    ));
    assert!(matches!(
        r.respond(4, Decision::Kill, &[]).outcome,
        Outcome::Refused { .. }
    ));
    if let Some(lsass) = os
        .processes()
        .into_iter()
        .find(|p| p.name.eq_ignore_ascii_case("lsass.exe"))
    {
        assert!(matches!(
            r.respond(lsass.pid, Decision::Kill, &[]).outcome,
            Outcome::Refused { .. }
        ));
    }
    // A guard for another pid still protects that pid's parent.
    assert!(Guard::new(1, Some(me)).check(me, "x.exe", None).is_err());
}

/// Adds HKCU Run values and deletes them again on drop, even after a panic.
struct RunValues(Vec<String>);

impl RunValues {
    fn add(&mut self, name: &str, data: &str) {
        let ok = Command::new("reg")
            .args([
                "add",
                &format!(r"HKCU\{RUN}"),
                "/v",
                name,
                "/t",
                "REG_SZ",
                "/d",
                data,
                "/f",
            ])
            .stdout(Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "reg add {name}");
        self.0.push(name.to_string());
    }
}

impl Drop for RunValues {
    fn drop(&mut self) {
        for name in &self.0 {
            let _ = Command::new("reg")
                .args(["delete", &format!(r"HKCU\{RUN}"), "/v", name, "/f"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn hkcu_run(store: &WindowsAutostarts) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = store
        .entries()
        .into_iter()
        .filter_map(|e| match e.location {
            AutostartLocation::RegistryValue {
                hive: Hive::CurrentUser,
                key,
                value,
                ..
            } if key == RUN => Some((value, e.command)),
            _ => None,
        })
        .collect();
    v.sort();
    v
}

/// The simulator if it has been built, otherwise this test binary. Only the path
/// matters: nothing is run.
fn simulator() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let built = exe
        .parent()
        .and_then(Path::parent)
        .map(|d| d.join("poisav-simulator.exe"));
    built.filter(|p| p.is_file()).unwrap_or(exe)
}

#[test]
fn removes_exactly_the_matching_run_entry_and_can_undo() {
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("poisav-simulator.exe");
    std::fs::copy(simulator(), &image).unwrap();
    let other_dir = dir.path().join("other");
    std::fs::create_dir(&other_dir).unwrap();
    let other = other_dir.join("poisav-simulator.exe");

    let tag = format!("PoisAVTest-{}", std::process::id());
    let target_name = format!("{tag}-target");
    let other_name = format!("{tag}-other");
    let target_cmd = format!("\"{}\" --persist", image.display());
    let other_cmd = format!("\"{}\"", other.display());

    let store = WindowsAutostarts::new(dir.path().join("undo"));
    let before = hkcu_run(&store);
    let mut values = RunValues(vec![]);
    values.add(&target_name, &target_cmd);
    values.add(&other_name, &other_cmd);
    let with_both = hkcu_run(&store);
    assert_eq!(with_both.len(), before.len() + 2);

    let env = |n: &str| std::env::var(n).ok();
    let report = remediate(&store, &image, false, env);
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.removed.len(), 1, "{:#?}", report.removed);
    let removed = &report.removed[0];
    assert!(matches!(
        &removed.entry.location,
        AutostartLocation::RegistryValue { value, .. } if *value == target_name
    ));

    // Everything else in HKCU\...\Run is untouched, including the same file name
    // in a different folder.
    let mut expected: Vec<(String, String)> = with_both
        .iter()
        .filter(|(n, _)| *n != target_name)
        .cloned()
        .collect();
    expected.sort();
    assert_eq!(hkcu_run(&store), expected);

    // Undo puts it back exactly.
    store.restore(&removed.undo).unwrap();
    assert_eq!(hkcu_run(&store), with_both);

    drop(values);
    assert_eq!(hkcu_run(&store), before, "test values were not cleaned up");
}
