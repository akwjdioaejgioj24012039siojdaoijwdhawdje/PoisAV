//! End-to-end tests: the real service loop (`host::run`, exactly what
//! `poisav-service --console` runs) with the real ETW sensor, trust engine,
//! response engine and vault, against the harmless simulator.
//!
//! They need an elevated prompt (ETW, suspending and killing, the machine
//! vault key), so they are `#[ignore]`d. Build the simulator first with the
//! same profile, then run them one at a time:
//!
//! ```text
//! cargo build --release -p poisav-simulator
//! cargo test --release -p poisav-service --test e2e -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Stop an installed PoisAV service first (`poisav service stop`): both use
//! the same ETW session name. Everything else lives in a temporary folder.
//! See docs/testing.md.

#![cfg(windows)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use poisav_decoys::Registry;
use poisav_service::config::Config;
use poisav_service::host::{run, Logger};
use poisav_service::jsonlog::Limits;
use serde_json::Value;

/// One pipeline at a time: they share the ETW session name.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

const MARKER: &str = ".poisav-test-folder";
const ORDINARY_FILES: usize = 60;
/// Pause between the simulator's files, so it is still running when PoisAV
/// reacts and the number of files lost is a meaningful measurement.
const SIM_DELAY_MS: u64 = 50;
/// The promise: the simulator stops within this long of its first decoy.
const MAX_STOP_MS: u128 = 1000;

fn require_admin() {
    assert!(
        poisav_sensor_etw::is_elevated(),
        "the end-to-end tests need an elevated (administrator) prompt"
    );
    let out = Command::new("sc.exe")
        .args(["query", "PoisAV"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    assert!(
        !out.contains("RUNNING"),
        "the PoisAV service is running; stop it first with `poisav service stop` (both use the same ETW session)"
    );
}

/// `target/<profile>/poisav-simulator.exe`: the nearest one in a folder above
/// this test (newer Cargo puts tests deeper, under `build/`).
fn built_simulator() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .map(|d| d.join("poisav-simulator.exe"))
        .find(|p| p.exists())
        .unwrap_or_else(|| {
            panic!(
                "poisav-simulator.exe not found above {}: run `cargo build -p poisav-simulator` with the same profile (--release or not) first",
                exe.display()
            )
        })
}

/// A running pipeline in a temporary data folder, with a marked test
/// folder full of ordinary files and five decoys.
struct Env {
    _root: tempfile::TempDir,
    folder: PathBuf,
    attacker_dir: PathBuf,
    config: Config,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), String>>>,
    ordinary: Vec<(PathBuf, Vec<u8>)>,
}

impl Env {
    fn start(tag: &str) -> Env {
        Env::start_with(tag, true)
    }

    /// `decoys`: whether the service plants decoys in the test folder.
    fn start_with(tag: &str, decoys: bool) -> Env {
        // Only the recovery test needs snapshots of the whole drive.
        Env::start_config(tag, decoys, "snapshot_hours = 0\n")
    }

    fn start_config(tag: &str, decoys: bool, more: &str) -> Env {
        let root = tempfile::Builder::new()
            .prefix(&format!("poisav-e2e-{tag}-"))
            .tempdir()
            .unwrap();
        // The long, real path: %TEMP% can be a short 8.3 name (it is on
        // GitHub's runners), and every path below is compared as text.
        let base = long_path(root.path());
        let data = base.join("data");
        let folder = base.join("test-folder");
        let attacker_dir = base.join("attacker");
        for d in [&data, &folder, &attacker_dir] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(folder.join(MARKER), b"").unwrap();
        let ordinary: Vec<(PathBuf, Vec<u8>)> = (0..ORDINARY_FILES)
            .map(|i| {
                let path = folder.join(format!("Report {i:03}.docx"));
                let content = format!("Ordinary document {i}\n")
                    .repeat(200 + i)
                    .into_bytes();
                fs::write(&path, &content).unwrap();
                (path, content)
            })
            .collect();

        let pipe = format!(r"\\.\pipe\PoisAV-e2e-{}-{tag}", std::process::id());
        let text = format!(
            "watch_only = false\npipe_name = '{pipe}'\ndecoy_folders = [{}]\nask_timeout_secs = 30\n{more}",
            if decoys {
                format!("'{}'", folder.display())
            } else {
                String::new()
            }
        );
        let config = Config::parse(&text, &data).unwrap();
        let log = Arc::new(Logger::open(&config.log_dir, Limits::default(), true));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (config, stop) = (config.clone(), stop.clone());
            std::thread::spawn(move || run(config, Vec::new(), stop, log))
        };
        let env = Env {
            _root: root,
            folder,
            attacker_dir,
            config,
            stop,
            thread: Some(thread),
            ordinary,
        };
        env.wait_for(Duration::from_secs(60), |lines| {
            lines.iter().any(|l| {
                l["note"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("sensor started"))
            })
        })
        .expect("the sensor didn't start within 60 s; see the log above");
        // Let the kernel session settle before the first access.
        std::thread::sleep(Duration::from_secs(1));
        env
    }

    /// Every line of the JSON logs so far.
    fn lines(&self) -> Vec<Value> {
        let mut files: Vec<PathBuf> = fs::read_dir(&self.config.log_dir)
            .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).collect())
            .unwrap_or_default();
        files.sort();
        files
            .iter()
            .filter_map(|f| fs::read_to_string(f).ok())
            .flat_map(|t| {
                t.lines()
                    .filter_map(|l| serde_json::from_str(l).ok())
                    .collect::<Vec<Value>>()
            })
            .collect()
    }

    fn events(&self) -> Vec<Value> {
        self.lines()
            .into_iter()
            .filter(|l| l.get("event_id").is_some())
            .collect()
    }

    fn wait_for(&self, limit: Duration, done: impl Fn(&[Value]) -> bool) -> Option<Vec<Value>> {
        let start = Instant::now();
        while start.elapsed() < limit {
            let lines = self.lines();
            if done(&lines) {
                return Some(lines);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        None
    }

    fn decoys(&self) -> BTreeSet<String> {
        Registry::load(&self.config.registry)
            .unwrap()
            .decoys
            .iter()
            .map(|d| key(&d.path))
            .collect()
    }

    /// A fresh copy of the simulator in a user-writable folder, as malware
    /// would be.
    fn attacker(&self) -> PathBuf {
        let exe = self.attacker_dir.join("poisav-simulator.exe");
        fs::copy(built_simulator(), &exe).unwrap();
        exe
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            t.join().unwrap().unwrap();
        }
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn long_path(p: &Path) -> PathBuf {
    let full = fs::canonicalize(p).unwrap();
    let s = full.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => full,
    }
}

fn key(p: &Path) -> String {
    p.to_string_lossy().to_lowercase()
}

/// One printed step of the simulator: `<unix ms> <verb> <bytes> <path>`.
struct Step {
    ms: u128,
    verb: String,
    path: String,
}

fn steps(stdout: &str) -> Vec<Step> {
    stdout
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut parts = l.splitn(4, ' ');
            Some(Step {
                ms: parts.next()?.parse().ok()?,
                verb: parts.next()?.to_string(),
                path: parts.nth(1)?.to_lowercase(),
            })
        })
        .collect()
}

/// Runs the simulator with a time limit and returns (success, stdout).
fn run_simulator(exe: &Path, args: &[&str], folder: &Path) -> (bool, String) {
    let mut child = Command::new(exe)
        .args(args)
        .arg("--target")
        .arg(folder)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        s
    });
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > Duration::from_secs(120) {
            let _ = child.kill();
            panic!("the simulator was still running after 120 s: PoisAV didn't stop it");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    (status.success(), reader.join().unwrap())
}

fn codes(events: &[Value]) -> Vec<u64> {
    events
        .iter()
        .filter_map(|e| e["event_id"].as_u64())
        .collect()
}

/// Runs one attack and checks PoisAV's response.
fn attack(mode: &str) {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    require_admin();
    let mut env = Env::start(mode);
    let decoys = env.decoys();
    assert_eq!(decoys.len(), 5, "the service plants five decoys");
    let attacker = env.attacker();

    let delay = SIM_DELAY_MS.to_string();
    let (finished, stdout) = run_simulator(
        &attacker,
        &["--mode", mode, "--delay-ms", &delay],
        &env.folder,
    );
    print!("{stdout}");
    assert!(
        !finished,
        "the simulator ran to the end: PoisAV didn't stop it"
    );

    // Wait for the quarantine step, the last one of a kill.
    let lines = env
        .wait_for(Duration::from_secs(30), |l| {
            l.iter().any(|v| v["event_id"] == 2105)
        })
        .expect("no 2105 (quarantine) event within 30 s");
    env.stop();
    let events: Vec<Value> = lines
        .into_iter()
        .filter(|l| l.get("event_id").is_some())
        .collect();
    let codes = codes(&events);
    println!("events: {codes:?}");

    // The fixed ids of a kill.
    for id in [2000, 2100, 2101, 2103, 2105] {
        assert!(codes.contains(&id), "no event {id} in {codes:?}");
    }
    // One incident, however many decoys it touched.
    let incidents: BTreeSet<u64> = events
        .iter()
        .filter_map(|e| e["fields"]["incident"].as_u64())
        .collect();
    assert_eq!(incidents.len(), 1, "expected one incident: {incidents:?}");
    let killed = events.iter().find(|e| e["event_id"] == 2103).unwrap();
    assert!(
        killed["fields"]["image"]
            .as_str()
            .is_some_and(|i| i.to_lowercase().ends_with("poisav-simulator.exe")),
        "{killed}"
    );
    // Quarantined: the vault took the file away.
    let quarantined = events.iter().find(|e| e["event_id"] == 2105).unwrap();
    assert_eq!(quarantined["fields"]["ok"], true, "{quarantined}");
    assert!(!attacker.exists(), "the simulator exe is still on disk");

    // Timing, from the simulator's own clock and the service's.
    let steps = steps(&stdout);
    let first_decoy = steps
        .iter()
        .find(|s| decoys.contains(&s.path))
        .expect("the simulator never reached a decoy");
    let last = steps.last().unwrap();
    let kept_going_ms = last.ms - first_decoy.ms;
    let detected = events.iter().find(|e| e["event_id"] == 2000).unwrap();
    let detected_ms = detected["unix_ms"]
        .as_u64()
        .map_or(0, |d| u128::from(d).saturating_sub(first_decoy.ms));
    let killed_ms = killed["unix_ms"]
        .as_u64()
        .map_or(0, |d| u128::from(d).saturating_sub(first_decoy.ms));

    // Files lost: ordinary files the simulator started on, and (encrypt)
    // ordinary files actually scrambled.
    let ordinary_keys: BTreeSet<String> = env.ordinary.iter().map(|(p, _)| key(p)).collect();
    let started_on = steps
        .iter()
        .filter(|s| s.verb != "note" && ordinary_keys.contains(&s.path))
        .count();
    let scrambled = env.ordinary.iter().filter(|(p, _)| !p.exists()).count();
    let decoys_before = steps
        .iter()
        .take_while(|s| !decoys.contains(&s.path))
        .count();
    println!(
        "E2E METRIC mode={mode} ordinary_files={ORDINARY_FILES} ordinary_files_touched={started_on} ordinary_files_scrambled={scrambled} files_before_first_decoy={decoys_before} detect_ms={detected_ms} kill_done_ms={killed_ms} kept_going_ms={kept_going_ms} delay_ms={SIM_DELAY_MS}"
    );
    assert!(
        kept_going_ms <= MAX_STOP_MS,
        "the simulator kept working for {kept_going_ms} ms after its first decoy"
    );

    if mode == "encrypt" {
        // Put everything back with the simulator's own undo, after the
        // pipeline has stopped, and check every byte.
        let (ok, out) = run_simulator(&built_simulator(), &["--undo"], &env.folder);
        print!("{out}");
        assert!(ok, "undo failed");
        for (p, content) in &env.ordinary {
            assert_eq!(&fs::read(p).unwrap(), content, "{}", p.display());
        }
    }
}

#[test]
#[ignore = "needs administrator rights and a built simulator; see docs/testing.md"]
fn e2e_steal_is_stopped_within_a_second() {
    attack("steal");
}

#[test]
#[ignore = "needs administrator rights and a built simulator; see docs/testing.md"]
fn e2e_encrypt_is_stopped_within_a_second() {
    attack("encrypt");
}

/// Ransomware in a folder without a single decoy: only the damage gives it away.
#[test]
#[ignore = "needs administrator rights and a built simulator; see docs/testing.md"]
fn e2e_encrypt_without_decoys_is_frozen() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    require_admin();
    let mut env = Env::start_with("nodecoys", false);
    let mut child = Command::new(env.attacker())
        .args(["--mode", "encrypt", "--delay-ms", &SIM_DELAY_MS.to_string()])
        .arg("--target")
        .arg(&env.folder)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let frozen = env.wait_for(Duration::from_secs(30), |l| {
        l.iter().any(|v| v["event_id"] == 2102)
    });
    let frozen_ms = start.elapsed().as_millis();
    let lost = || env.ordinary.iter().filter(|(p, _)| !p.exists()).count();
    let at_freeze = lost();
    std::thread::sleep(Duration::from_secs(1));
    let a_second_later = lost();
    let running = child.try_wait().unwrap().is_none();
    let _ = child.kill();
    let _ = child.wait();
    env.stop();
    let lines = frozen.expect("the simulator was not frozen within 30 s");
    println!(
        "E2E METRIC mode=encrypt-no-decoys ordinary_files={ORDINARY_FILES} ordinary_files_scrambled={a_second_later} frozen_ms={frozen_ms} delay_ms={SIM_DELAY_MS}"
    );
    assert!(running, "it finished before PoisAV reacted");
    assert_eq!(at_freeze, a_second_later, "it kept going after the freeze");
    assert!(
        a_second_later < ORDINARY_FILES / 2,
        "{a_second_later} files were lost"
    );
    let codes = codes(&lines);
    assert!(codes.contains(&2001) && !codes.contains(&2000), "{codes:?}");

    let (ok, _) = run_simulator(&built_simulator(), &["--undo"], &env.folder);
    assert!(ok, "undo failed");
    for (p, content) in &env.ordinary {
        assert_eq!(&fs::read(p).unwrap(), content, "{}", p.display());
    }
}

/// Programs that change many documents without damaging them.
#[test]
#[ignore = "needs administrator rights; see docs/testing.md"]
fn e2e_copying_and_zipping_documents_is_left_alone() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    require_admin();
    let mut env = Env::start_with("busy", false);
    let (from, to) = (env.folder.display(), env.attacker_dir.display());
    let work = format!(
        "$ErrorActionPreference = 'Stop'; \
         Copy-Item -LiteralPath (Get-ChildItem -LiteralPath '{from}' -Filter *.docx).FullName -Destination '{to}'; \
         Get-ChildItem -LiteralPath '{to}' -Filter *.docx | ForEach-Object {{ \
           Compress-Archive -LiteralPath $_.FullName -DestinationPath ($_.FullName + '.zip'); \
           Rename-Item -LiteralPath $_.FullName -NewName ('Old ' + $_.Name) }}"
    );
    let status = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &work])
        .status()
        .unwrap();
    std::thread::sleep(Duration::from_secs(2));
    let events = env.events();
    env.stop();
    assert!(status.success());
    let codes = codes(&events);
    assert!(
        codes.iter().all(|c| ![2000, 2001, 2100].contains(c)),
        "{codes:?}"
    );
}

/// The service takes a snapshot, ransomware scrambles some files before it is frozen,
/// and they come back from the snapshot without the simulator's own undo.
#[test]
#[ignore = "needs administrator rights and a built simulator; see docs/testing.md"]
fn e2e_scrambled_files_are_recovered_from_a_snapshot() {
    use poisav_recovery::find::{find, put_back};
    use poisav_recovery::{keeper, Snapshots, WindowsSnapshots};

    /// Whatever happens, leaves no snapshot behind.
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            println!(
                "deleted: {:?}",
                keeper::delete_all(&WindowsSnapshots, &self.0)
            );
        }
    }

    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    require_admin();
    let drive = long_path(&std::env::temp_dir());
    let drive = &drive.to_string_lossy()[..2];
    let settings = format!("snapshot_hours = 6\nsnapshot_drives = ['{drive}']\n");
    let mut env = Env::start_config("recover", false, &settings);
    let list = env.config.data_dir.join("snapshots.json");
    let _cleanup = Cleanup(list);
    let start = Instant::now();
    env.wait_for(Duration::from_secs(120), |l| {
        l.iter().any(|v| {
            v["note"]
                .as_str()
                .is_some_and(|n| n.starts_with("took a snapshot"))
        })
    })
    .expect("no snapshot within 120 s");
    let snapshot_ms = start.elapsed().as_millis();

    let mut child = Command::new(env.attacker())
        .args(["--mode", "encrypt", "--delay-ms", &SIM_DELAY_MS.to_string()])
        .arg("--target")
        .arg(&env.folder)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let frozen = env.wait_for(Duration::from_secs(30), |l| {
        l.iter().any(|v| v["event_id"] == 2102)
    });
    let _ = child.kill();
    let _ = child.wait();
    env.stop();
    assert!(frozen.is_some(), "not frozen within 30 s");
    let intact = |(p, content): &&(PathBuf, Vec<u8>)| fs::read(p).ok().as_ref() == Some(content);
    let lost = ORDINARY_FILES - env.ordinary.iter().filter(intact).count();
    assert!(lost > 0, "nothing to recover");

    let start = Instant::now();
    let found = find(&env.folder, &WindowsSnapshots.list().unwrap());
    assert_eq!(found.problems, Vec::<String>::new());
    for d in &found.documents {
        put_back(d).unwrap();
    }
    println!(
        "E2E METRIC mode=recover ordinary_files={ORDINARY_FILES} lost={lost} put_back={} snapshot_within_ms={snapshot_ms} recovery_ms={}",
        found.documents.len(),
        start.elapsed().as_millis()
    );
    for (p, content) in &env.ordinary {
        assert_eq!(&fs::read(p).unwrap(), content, "{}", p.display());
    }
    assert_eq!(found.documents.len(), lost);
}

/// A copy of the simulator with a few bytes added, so it has a hash of its own, and
/// that hash.
fn marked_copy(to: &Path, mark: &str) -> String {
    let mut bytes = fs::read(built_simulator()).unwrap();
    bytes.extend_from_slice(mark.as_bytes());
    fs::write(to, &bytes).unwrap();
    poisav_scan::to_hex(&poisav_scan::hash_file(to).unwrap())
}

fn list_as_malware(env: &Env, hash: &str) {
    fs::create_dir_all(&env.config.rules_dir).unwrap();
    fs::write(
        env.config.rules_dir.join("e2e.sha256"),
        format!("{hash}  E2E.Harmless\n"),
    )
    .unwrap();
}

/// Known malware that is already running when its hash becomes known, and then
/// another copy of it that arrives: written under a harmless name and renamed, as
/// browsers do.
#[test]
#[ignore = "needs administrator rights and a built simulator; see docs/testing.md"]
fn e2e_known_malware_is_stopped_and_quarantined() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    require_admin();
    let mut env = Env::start_with("known", false);
    let exe = env.attacker_dir.join("Listed.exe");
    let hash = marked_copy(&exe, "listed");
    let harmless = env.attacker_dir.join("Harmless.exe");
    marked_copy(&harmless, "harmless");
    // Reads a file every two seconds: slow, and nothing that looks like an attack.
    let mut child = Command::new(&exe)
        .args(["--mode", "steal", "--delay-ms", "2000", "--target"])
        .arg(&env.folder)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert!(child.try_wait().unwrap().is_none(), "it isn't running");
    assert!(!codes(&env.events()).contains(&2200), "not known yet");

    let start = Instant::now();
    list_as_malware(&env, &hash);
    let quarantined = |n: usize| {
        move |l: &[Value]| {
            l.iter()
                .filter(|v| v["event_id"] == 2105 && v["fields"]["ok"] == true)
                .count()
                >= n
        }
    };
    let first = env.wait_for(Duration::from_secs(60), quarantined(1));
    let known_ms = start.elapsed().as_millis();
    let stopped = child.try_wait().unwrap().is_some();
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        first.is_some(),
        "not quarantined: {:?}",
        codes(&env.events())
    );
    assert!(stopped, "it still ran");
    assert!(!exe.exists());

    // This test's own process is PoisAV here, and its file activity is ignored, so
    // another one does the renaming.
    let copy = env.attacker_dir.join("download.dat");
    assert_eq!(marked_copy(&copy, "listed"), hash);
    let start = Instant::now();
    let ok = Command::new("cmd.exe")
        .args(["/c", "ren"])
        .arg(&copy)
        .arg("Listed.exe")
        .status()
        .unwrap()
        .success();
    assert!(ok, "rename failed");
    let second = env.wait_for(Duration::from_secs(30), quarantined(2));
    let arrived_ms = start.elapsed().as_millis();
    let events = env.events();
    env.stop();
    println!(
        "E2E METRIC mode=known-malware running_stopped_ms={known_ms} arriving_quarantined_ms={arrived_ms}"
    );
    assert!(second.is_some(), "not quarantined: {:?}", codes(&events));
    assert!(!exe.exists());
    assert!(harmless.exists(), "a harmless program was taken");
    let codes = codes(&events);
    for id in [2200, 2100, 2103, 2105] {
        assert!(codes.contains(&id), "no event {id} in {codes:?}");
    }
    let restored_name = events
        .iter()
        .rfind(|e| e["event_id"] == 2105)
        .and_then(|e| e["fields"]["file"].as_str())
        .unwrap();
    assert!(restored_name.ends_with("Listed.exe"), "{restored_name}");
}

/// Ordinary things people and Windows do to a folder with decoys in it.
#[test]
#[ignore = "needs administrator rights; see docs/testing.md"]
fn e2e_normal_activity_is_not_treated_as_an_attack() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    require_admin();
    let mut env = Env::start("fp");
    let decoys: Vec<PathBuf> = Registry::load(&env.config.registry)
        .unwrap()
        .decoys
        .into_iter()
        .map(|d| d.path)
        .collect();
    let dir = env.folder.display().to_string();
    let sh = |program: &str, args: &[&str]| {
        let out = Command::new(program).args(args).output();
        match out {
            Ok(o) => println!(
                "> {program} {}: exit {:?}\n{}",
                args.join(" "),
                o.status.code(),
                String::from_utf8_lossy(&o.stdout)
            ),
            Err(e) => println!("> {program}: not run ({e})"),
        }
    };

    // A folder listing, the way a command prompt and Explorer do it. These
    // run in their own processes: the pipeline ignores this test's own pid.
    sh("cmd.exe", &["/c", "dir", "/a", &dir]);
    let ps = format!(
        "$d = '{dir}'; \
         Get-ChildItem -Force -LiteralPath $d | Select-Object Name, Length, Attributes, LastWriteTime | Format-Table -AutoSize | Out-String -Width 200; \
         $ns = (New-Object -ComObject Shell.Application).NameSpace($d); \
         foreach ($i in $ns.Items()) {{ '{{0}}  {{1}}  {{2}}' -f $i.Name, $i.Size, $i.ModifyDate }}"
    );
    sh(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &ps],
    );
    // Reading the decoys' attributes.
    for d in &decoys {
        sh("attrib.exe", &[&d.display().to_string()]);
    }
    // A Microsoft Defender custom scan of the folder, if Defender is there.
    let mpcmdrun = PathBuf::from(std::env::var("ProgramFiles").unwrap_or_default())
        .join("Windows Defender")
        .join("MpCmdRun.exe");
    if mpcmdrun.exists() {
        sh(
            &mpcmdrun.display().to_string(),
            &[
                "-Scan",
                "-ScanType",
                "3",
                "-File",
                &dir,
                "-DisableRemediation",
            ],
        );
    } else {
        println!("Microsoft Defender's MpCmdRun.exe not found; skipping the scan");
    }
    // Windows Search: decoys are marked "not content indexed", so the
    // indexer doesn't read them.
    for d in &decoys {
        let meta = fs::metadata(d).unwrap();
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_NOT_CONTENT_INDEXED: u32 = 0x2000;
        assert!(
            meta.file_attributes() & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED != 0,
            "{} can be indexed by Windows Search",
            d.display()
        );
    }

    // Give the sensor time to deliver anything late.
    std::thread::sleep(Duration::from_secs(3));
    let events = env.events();
    env.stop();
    let codes = codes(&events);
    println!("events: {codes:?}");
    for bad in [2101, 2102, 2103, 2104, 2105, 4000] {
        assert!(
            !codes.contains(&bad),
            "normal activity caused event {bad}: {codes:?}"
        );
    }
    for e in events.iter().filter(|e| e["event_id"] == 2100) {
        let decision = e["fields"]["decision"].as_str().unwrap_or("");
        assert!(
            decision == "ignore" || decision == "warn",
            "normal activity was judged {decision}: {e}"
        );
    }
    let opened = events.iter().filter(|e| e["event_id"] == 2100).count();
    println!("E2E METRIC mode=false_positive incidents_opened={opened} (all warn or ignore)");
}
