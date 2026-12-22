//! Running the pipeline for real: as a Windows service, or in the foreground
//! with `--console`. Both use [`run`]; only how it is told to stop differs.

#![cfg(windows)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use poisav_decoys::{DecoyManager, PlantOutcome, Registry};
use poisav_recovery::keeper::{self, KeeperOptions, Notice};
use poisav_recovery::WindowsSnapshots;
use poisav_response::{
    ProcessOps, Quarantine, Responder, ResponseOptions, StubQuarantine, WindowsAutostarts,
    WindowsOps,
};
use poisav_sensor_etw::{
    ChangeOptions, ChangeTracker, DecoySet, Detectors, EtwSource, ProgramOptions, ProgramTracker,
    Sensor, SensorEvent, SensorOptions, Tracker, VolumeMap,
};
use poisav_trust::{Allowlist, WindowsVerifier};
use poisav_vault::{Dpapi, Scope, Vault};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

use crate::api::{self, Context, Shared};
use crate::clock::{Clock, SystemClock};
use crate::config::Config;
use crate::damage::Inspector;
use crate::events::{Event, EventId, EventLogSink, EventSink};
use crate::incidents::Level;
use crate::jsonlog::{JsonLog, Limits};
use crate::pipe::{PipeServer, SERVICE_PIPE_SDDL};
use crate::pipeline::{next_incident_id, now_ms, unix_ms, Pipeline, PipelineSettings};
use crate::policy::{watch_only_state, watch_only_update, InstallState, RegistryPolicy};
use crate::scanning::{ScanSettings, Scanned, Scanning};
use crate::snapshots::{self, SnapshotThread, SNAPSHOTS_FILE};
use crate::{format_utc, SERVICE_NAME};

/// The pipeline with the real Windows parts.
pub type WindowsPipeline =
    Pipeline<WindowsOps, WindowsAutostarts, Box<dyn Quarantine + Send>, WindowsVerifier>;

/// How long to wait between attempts to (re)start the sensor.
const SENSOR_RETRY: Duration = Duration::from_secs(30);
/// At most one "ETW events lost" event this often.
const LOST_EVENTS_EVERY: Duration = Duration::from_secs(60);
/// Decoys planted in each policy folder that has none.
const DECOYS_PER_FOLDER: usize = 5;
/// Tries to deal with malware that is in use or about to start, and the time between.
const SCAN_TRIES: u32 = 6;
const SCAN_RETRY: Duration = Duration::from_secs(1);

/// Where everything is reported: the Event Log, the JSON-lines log, and the
/// console in `--console` mode.
pub struct Logger {
    event_log: Option<EventLogSink>,
    json: JsonLog<SystemClock>,
    console: bool,
}

impl Logger {
    /// Opens the event source `PoisAV` and the JSON log in `dir`.
    pub fn open(dir: &Path, limits: Limits, console: bool) -> Logger {
        Logger {
            event_log: EventLogSink::open(SERVICE_NAME).ok(),
            json: JsonLog::new(dir, limits, SystemClock),
            console,
        }
    }

    /// A diagnostic line: JSON log and console only, no event id.
    pub fn note(&self, message: &str) {
        if self.console {
            println!("{}  {message}", format_utc(std::time::SystemTime::now()));
        }
        let _ = self.json.write_value(&serde_json::json!({
            "time": format_utc(std::time::SystemTime::now()),
            "unix_ms": now_ms(),
            "note": message,
        }));
    }
}

impl EventSink for Logger {
    fn write(&self, event: &Event) {
        if self.console {
            println!(
                "{}  [{}] {}",
                format_utc(std::time::SystemTime::now()),
                event.id.code(),
                event.text().replace("\r\n", "\n      ")
            );
        }
        self.json.write(event);
        if let Some(e) = &self.event_log {
            e.write(event);
        }
    }
}

fn problem(log: &Logger, message: String) {
    log.write(&Event::new(EventId::ServiceProblem, message));
}

/// Loads `config.toml`, then applies machine policy over it. The warnings are
/// ready to log.
pub fn effective_config(path: &Path) -> Result<(Config, Vec<String>), String> {
    let config = Config::load(path).map_err(|e| e.to_string())?;
    Ok(with_policy(config))
}

fn with_policy(mut config: Config) -> (Config, Vec<String>) {
    let warnings = crate::policy::apply(&mut config, &RegistryPolicy)
        .into_iter()
        .map(|w| format!("Policy: {w}"))
        .collect();
    (config, warnings)
}

/// Like [`effective_config`], but only uses `config.toml` if no one other than
/// SYSTEM and Administrators can have written it (its folder is locked down and
/// owned by them, and so is the file). Otherwise the file is ignored: the
/// defaults are used with watch-only off, so a planted config can't switch
/// protection off, and a warning says why. Used by the service and by
/// `uninstall --purge`, which run with more rights than whoever could write there.
pub fn service_config(path: &Path) -> Result<(Config, Vec<String>), String> {
    let Some(why) = crate::acl::config_trust_problem_at(path) else {
        return effective_config(path);
    };
    let data_dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(Config::default_data_dir);
    let mut config = Config::defaults(&data_dir);
    config.watch_only = Some(false);
    let (config, mut warnings) = with_policy(config);
    warnings.insert(
        0,
        format!(
            "Ignored {}: {why}. Running with the default settings and protection on.",
            path.display()
        ),
    );
    Ok((config, warnings))
}

fn load_allowlist(path: &Path) -> Result<Allowlist, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("reading allowlist {}: {e}", path.display()))?;
    Allowlist::parse(&text, |v| std::env::var(v).ok())
        .map_err(|e| format!("allowlist {}: {e}", path.display()))
}

/// Builds the pipeline from the config.
fn build_pipeline(
    config: &Config,
    watch_only: bool,
    log: &Arc<Logger>,
) -> Result<WindowsPipeline, String> {
    let mut allowlist = match &config.allowlist {
        Some(path) => load_allowlist(path)?,
        None => Allowlist::default_rules(),
    };
    if let Some(extra) = &config.extra_allowlist {
        match load_allowlist(extra) {
            Ok(rules) => allowlist.extend(rules),
            // A broken extra list (often on a network share) must not stop
            // protection; the built-in rules still apply.
            Err(e) => problem(log, format!("Extra allowlist ignored: {e}")),
        }
    }
    let trust =
        Arc::new(poisav_trust::system_engine(Some(allowlist)).with_own_programs(&own_programs()));
    let quarantine: Box<dyn Quarantine + Send> = match Vault::open(
        &config.vault_dir,
        &Dpapi {
            scope: Scope::Machine,
        },
    ) {
        Ok(v) => Box::new(v),
        Err(e) => {
            problem(
                log,
                format!(
                    "Could not open the quarantine vault {}: {e}. Killed programs will not be quarantined.",
                    config.vault_dir.display()
                ),
            );
            Box::new(StubQuarantine::default())
        }
    };
    let responder = Responder::new(
        WindowsOps,
        WindowsAutostarts::new(config.undo_dir.clone()),
        quarantine,
        trust.clone(),
        ResponseOptions {
            watch_only,
            ask_timeout: config.ask_timeout,
            on_timeout: config.on_timeout,
            autostart_cleanup: config.autostart_cleanup,
        },
    );
    Ok(Pipeline::new(
        trust,
        responder,
        PipelineSettings {
            dedup_window: config.dedup_window,
            max_incidents: config.max_incidents,
            ask_timeout: config.ask_timeout,
            on_timeout: config.on_timeout,
            evidence_dir: Some(config.evidence_dir.clone()),
            first_id: next_incident_id(&config.evidence_dir),
        },
    )
    .with_events(log.clone()))
}

/// Plants decoys in each policy/config folder that has none yet, and checks
/// the existing ones.
fn keep_decoy_folders(config: &Config, log: &Logger) {
    let mut manager = match DecoyManager::open(&config.registry) {
        Ok(m) => m,
        Err(e) => {
            problem(
                log,
                format!(
                    "Could not open the decoy registry {}: {e}",
                    config.registry.display()
                ),
            );
            return;
        }
    };
    api::report_integrity(log, &manager.verify());
    for folder in &config.decoy_folders {
        let has_decoys = manager
            .list()
            .iter()
            .any(|r| r.path.parent() == Some(folder.as_path()));
        if has_decoys {
            continue;
        }
        match manager.plant(folder, DECOYS_PER_FOLDER) {
            Ok(PlantOutcome::Planted(records)) => log.write(
                &Event::new(
                    EventId::DecoysPlanted,
                    format!(
                        "Planted {} decoys in {} (decoy_folders, from {}).",
                        records.len(),
                        folder.display(),
                        config.origin("decoy_folders")
                    ),
                )
                .field("folder", folder)
                .field("count", records.len())
                .field(
                    "decoys",
                    records.iter().map(|r| &r.path).collect::<Vec<_>>(),
                ),
            ),
            Ok(PlantOutcome::Skipped(reason)) => problem(
                log,
                format!("Did not plant decoys in {}: {reason}", folder.display()),
            ),
            Err(e) => problem(
                log,
                format!("Could not plant decoys in {}: {e}", folder.display()),
            ),
        }
    }
}

/// Folders where programs are not checked, or only when they change.
fn program_options(data_dir: &Path) -> ProgramOptions {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let windows = var("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let protected: Vec<String> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .into_iter()
        .filter_map(var)
        .chain([
            format!(r"{windows}\System32"),
            format!(r"{windows}\SysWOW64"),
        ])
        .collect();
    ProgramOptions::new(&windows, &protected, &data_dir.to_string_lossy())
}

/// Whether the connection from `ours` to `port` ends at a clamd that an administrator
/// set up. Any user's program can listen on a free port, or start clamd itself with
/// made-up signatures, and could then have harmless files quarantined. So the other end
/// must be `clamd.exe` from a protected folder, running as a service (session 0).
/// Looking at the connection, not at who listens, leaves no moment to slip in.
fn check_clamd(ours: std::net::SocketAddr, port: u16) -> Result<(), String> {
    let theirs = format!("127.0.0.1:{port}");
    let owner = WindowsOps.processes().into_iter().find(|p| {
        p.name.eq_ignore_ascii_case("clamd.exe")
            && WindowsOps
                .tcp_connections(p.pid)
                .iter()
                .any(|c| c.local == theirs && c.remote == ours.to_string())
    });
    let Some(owner) = owner else {
        return Err(format!(
            "the program listening on {theirs} is not clamd.exe"
        ));
    };
    let protected = WindowsOps.image_path(owner.pid).is_some_and(|i| {
        poisav_trust::Locations::from_env()
            .classify(&i)
            .is_protected()
    });
    if !protected {
        return Err(
            "clamd.exe is not in a protected folder such as Program Files, so it isn't trusted"
                .into(),
        );
    }
    if WindowsOps.session_id(owner.pid) != Some(0) {
        return Err("clamd.exe doesn't run as a Windows service, so it isn't trusted".into());
    }
    Ok(())
}

/// The service and the command-line tool next to it.
fn own_programs() -> Vec<PathBuf> {
    std::env::current_exe().map_or(Vec::new(), |p| vec![p.with_file_name("poisav.exe"), p])
}

/// The files of all running programs, as the sensor writes paths.
fn running_programs() -> Vec<PathBuf> {
    let files: std::collections::BTreeSet<String> = WindowsOps
        .processes()
        .iter()
        .filter_map(|p| WindowsOps.image_path(p.pid))
        .map(|p| p.to_string_lossy().to_lowercase())
        .collect();
    files.into_iter().map(PathBuf::from).collect()
}

/// Starts the known-malware scanner, if it is on.
fn start_scanning(
    config: &Config,
    results: std::sync::mpsc::Sender<Scanned>,
    log: &Logger,
) -> Option<Scanning> {
    if !config.scan_programs {
        return None;
    }
    let settings = ScanSettings {
        rules_dir: config.rules_dir.clone(),
        clamd_port: config.clamd_port,
        clamd_check: Some(check_clamd),
        max_bytes: config.scan_max_mb.saturating_mul(1024 * 1024),
        own_programs: own_programs(),
        running: Some(running_programs),
    };
    let scanning = match Scanning::start(settings, results) {
        Ok(s) => s,
        Err(e) => {
            problem(
                log,
                format!("The known-malware scanner could not start: {e}"),
            );
            return None;
        }
    };
    let status = scanning.status();
    for p in &status.problems {
        problem(log, format!("Scanner rules: {p}"));
    }
    log.note(&format!(
        "scanner started with {} hashes and {} YARA rules",
        status.hashes, status.yara_rules
    ));
    Some(scanning)
}

type Running = (Sensor<EtwSource>, Receiver<SensorEvent>);

/// Loads the decoy registry and starts ETW. `None` (with the reason recorded in
/// `shared`) if there is nothing to watch or ETW won't start.
/// Starts taking snapshots for recovering files, if that is on.
fn start_snapshots(config: &Config, log: &Arc<Logger>) -> Option<SnapshotThread> {
    let file = config.data_dir.join(SNAPSHOTS_FILE);
    if config.snapshot_hours == 0 {
        // Nothing would ever replace the ones taken before.
        if file.exists() {
            let to = log.clone();
            let _ = std::thread::Builder::new()
                .name("poisav-snapshots".into())
                .spawn(move || match keeper::delete_all(&WindowsSnapshots, &file) {
                    Ok(0) => {}
                    Ok(n) => to.note(&format!("snapshots are off; deleted the {n} from before")),
                    Err(e) => problem(&to, format!("Old snapshots could not be deleted: {e}")),
                });
        }
        return None;
    }
    let options = KeeperOptions {
        drives: config.snapshot_drives.clone(),
        every: Duration::from_secs(u64::from(config.snapshot_hours) * 3600),
        kept: config.snapshots_kept,
    };
    let to = log.clone();
    let report = move |notice: Notice| match snapshots::event(&notice) {
        Some(e) => to.write(&e),
        None => {
            if let Notice::Took(drive) = notice {
                to.note(&format!("took a snapshot of {}", drive.display()));
            }
        }
    };
    SnapshotThread::start(WindowsSnapshots, options, file, report)
        .map_err(|e| problem(log, format!("Snapshots could not start: {e}")))
        .ok()
}

fn start_sensor(config: &Config, shared: &Shared, log: &Logger) -> Option<Running> {
    let fail = |msg: String, event: bool| {
        if event {
            log.write(&Event::new(EventId::SensorError, msg.clone()));
        } else {
            log.note(&msg);
        }
        if let Ok(mut p) = shared.sensor_problem.lock() {
            *p = Some(msg);
        }
        shared.sensor_running.store(false, Ordering::SeqCst);
        None
    };
    let registry = if config.registry.exists() {
        match Registry::load(&config.registry) {
            Ok(r) => r,
            Err(e) => return fail(format!("reading {}: {e}", config.registry.display()), true),
        }
    } else {
        Registry::default()
    };
    let decoys = DecoySet::from_registry(&registry);
    shared.decoys.store(decoys.len(), Ordering::SeqCst);
    if decoys.is_empty() && !config.watch_documents && !config.scan_programs {
        return fail(
            format!(
                "no decoys in {}; plant some with `poisav decoys plant --service --dir <folder>` or set DecoyFolders",
                config.registry.display()
            ),
            false,
        );
    }
    let count = decoys.len();
    let options = SensorOptions {
        report_opens: config.report_opens,
        ignore_pids: vec![std::process::id()],
        ..Default::default()
    };
    let volumes = VolumeMap::from_system();
    let changes = config
        .watch_documents
        .then(|| ChangeTracker::new(volumes.clone(), ChangeOptions::default()));
    let programs = config
        .scan_programs
        .then(|| ProgramTracker::new(volumes.clone(), program_options(&config.data_dir)));
    let tracker = Tracker::new(decoys, volumes, options);
    let detectors = Detectors { changes, programs };
    match Sensor::start_with(EtwSource::new(), tracker, detectors) {
        Ok(running) => {
            log.note(&format!(
                "sensor started, watching {count} decoys{}",
                if config.watch_documents {
                    " and all documents"
                } else {
                    ""
                }
            ));
            if let Ok(mut p) = shared.sensor_problem.lock() {
                *p = None;
            }
            shared.sensor_running.store(true, Ordering::SeqCst);
            Some(running)
        }
        Err(e) => fail(format!("The ETW sensor could not start: {e}"), true),
    }
}

fn stop_sensor(running: Option<Running>, shared: &Shared, log: &Logger) {
    if let Some((sensor, _rx)) = running {
        let lost = sensor.source().lost_events();
        let (events, buffers) = (lost.events(), lost.realtime_buffers());
        sensor.stop();
        shared.sensor_running.store(false, Ordering::SeqCst);
        log.note(&format!(
            "sensor stopped ({events} events and {buffers} buffers lost)"
        ));
    }
}

/// Watch-only as the trial and settings decide it, unless an administrator
/// overrode it with `poisav watch-only`. Reports 1002 when the trial ends.
fn update_watch_only(
    config: &Config,
    installed: u64,
    clock: &dyn Clock,
    shared: &Shared,
    pipeline: &mut WindowsPipeline,
    log: &Logger,
) {
    let overridden = shared
        .watch_only_override
        .lock()
        .ok()
        .and_then(|g| *g)
        .is_some();
    let update = watch_only_update(config, installed, clock, pipeline.watch_only(), overridden);
    if let Some(on) = update.switch_to {
        pipeline.set_watch_only(on);
        if update.trial_ended {
            log.write(
                &Event::new(
                    EventId::WatchOnlyEnded,
                    format!(
                        "The first-install watch-only period ({} days) has ended. PoisAV now suspends and kills programs that tamper with decoys.",
                        config.watch_only_days
                    ),
                )
                .field("watch_only_days", config.watch_only_days)
                .field("origin", config.origin("watch_only_days")),
            );
        }
    }
    if let Ok(mut s) = shared.watch_only_state.lock() {
        *s = Some(update.state);
    }
}

/// Locks the data folder down in place (see [`crate::acl::harden_dir`]). The
/// folder is handed to Administrators only if its config could already be
/// trusted: otherwise that would hide that someone else wrote it, and the next
/// start would trust it. Then it says so, and `poisav service install`, which
/// moves such a folder aside, is the fix.
pub fn lock_down_data_dir(dir: &Path) -> Result<(), String> {
    let untrusted = crate::acl::config_trust_problem_at(&dir.join("config.toml"));
    crate::acl::harden_dir(dir)
        .map_err(|e| format!("Could not lock down {}: {e}", dir.display()))?;
    if let Some(why) = untrusted {
        return Err(format!(
            "{} was locked down but not handed to Administrators, because others could have written to it ({why}). Run `poisav service install` again to move it aside.",
            dir.display()
        ));
    }
    crate::acl::take_ownership(dir).map_err(|e| {
        format!(
            "Could not make Administrators the owner of {}: {e}",
            dir.display()
        )
    })
}

/// Runs everything until `stop` is set: hardens the data folder, builds the
/// pipeline, serves the pipe API, runs the sensor and routes every decoy access
/// through the pipeline.
pub fn run(
    config: Config,
    warnings: Vec<String>,
    stop: Arc<AtomicBool>,
    log: Arc<Logger>,
) -> Result<(), String> {
    let clock = SystemClock;
    if let Err(e) = lock_down_data_dir(&config.data_dir) {
        problem(&log, e);
    }
    for w in &warnings {
        problem(&log, w.clone());
    }
    let installed = match InstallState::load_or_create(&config.data_dir, clock.now_ms()) {
        Ok(s) => s.installed_unix_ms,
        Err(e) => {
            problem(
                &log,
                format!("Could not read or write state.json, so the watch-only trial counts as over: {e}"),
            );
            InstallState::UNKNOWN.installed_unix_ms
        }
    };
    let wo = watch_only_state(&config, installed, clock.now_ms());
    log.write(
        &Event::new(
            EventId::ServiceStarted,
            format!(
                "PoisAV {} started. Watch-only: {} ({}).",
                env!("CARGO_PKG_VERSION"),
                if wo.on { "on" } else { "off" },
                wo.reason
            ),
        )
        .field("version", env!("CARGO_PKG_VERSION"))
        .field("data_dir", &config.data_dir)
        .field("watch_only", wo.on)
        .field("settings", config.settings_view()),
    );
    keep_decoy_folders(&config, &log);

    let mut built = build_pipeline(&config, wo.on, &log)?;
    let (scan_tx, scan_rx) = std::sync::mpsc::channel();
    let shared = Arc::new(Shared {
        started_unix_ms: now_ms(),
        scanner: start_scanning(&config, scan_tx, &log),
        snapshots: start_snapshots(&config, &log),
        ..Default::default()
    });
    if let Ok(mut s) = shared.settings.lock() {
        *s = config.settings_view();
    }
    if let Ok(mut s) = shared.settings_warnings.lock() {
        *s = warnings;
    }
    update_watch_only(&config, installed, &clock, &shared, &mut built, &log);
    let pipeline = Arc::new(Mutex::new(built));

    let server = {
        let (pipeline, shared, config, api_log) = (
            pipeline.clone(),
            shared.clone(),
            config.clone(),
            log.clone(),
        );
        let vault_dir = config.vault_dir.clone();
        let open_vault = move || {
            Vault::open(
                &vault_dir,
                &Dpapi {
                    scope: Scope::Machine,
                },
            )
            .map_err(|e| format!("opening the vault: {e}"))
        };
        let handler: crate::pipe::Handler = Arc::new(move |request| {
            let ctx = Context {
                shared: &shared,
                registry: &config.registry,
                data_dir: &config.data_dir,
                vault: &open_vault,
                events: &*api_log,
            };
            api::handle(&pipeline, &ctx, request)
        });
        match PipeServer::start(&config.pipe_name, SERVICE_PIPE_SDDL, handler) {
            Ok(s) => {
                log.note(&format!("admin API listening on {}", config.pipe_name));
                Some(s)
            }
            Err(e) => {
                problem(
                    &log,
                    format!(
                        "The admin API is not available: creating {} failed: {e} (another program may own the name).",
                        config.pipe_name
                    ),
                );
                None
            }
        }
    };

    let mut sensor = start_sensor(&config, &shared, &log);
    let mut last_attempt = Instant::now();
    let mut lost_reported = 0u64;
    let mut last_lost_event = Instant::now() - LOST_EVENTS_EVERY;
    let (damage_tx, damage_rx) = std::sync::mpsc::channel();
    let inspector = Inspector::new(damage_tx);
    let mut skipped_reported: Option<Instant> = None;
    let mut scan_skipped: Option<Instant> = None;
    let mut found: Vec<(Instant, Scanned, u32)> = Vec::new();
    // Incidents whose snapshot is kept.
    let mut pinned: std::collections::HashSet<u64> = Default::default();
    let mut watched_only = true;
    while !stop.load(Ordering::SeqCst) {
        if shared.reload.swap(false, Ordering::SeqCst) {
            log.note("decoy registry changed; restarting the sensor");
            stop_sensor(sensor.take(), &shared, &log);
            sensor = start_sensor(&config, &shared, &log);
            last_attempt = Instant::now();
            lost_reported = 0;
        }
        let mut events = Vec::new();
        match &sensor {
            Some((s, rx)) => {
                // Results of a document check or a scan arrive on another channel, so look
                // there again soon while one is running.
                let scanning = shared.scanner.as_ref().is_some_and(Scanning::is_busy);
                let wait = if inspector.is_busy() || scanning {
                    20
                } else {
                    500
                };
                match rx.recv_timeout(Duration::from_millis(wait)) {
                    Ok(first) => {
                        events.push(first);
                        events.extend(rx.try_iter().take(1023));
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        log.write(&Event::new(
                            EventId::SensorError,
                            "The ETW session ended unexpectedly; PoisAV will try to restart it.",
                        ));
                        stop_sensor(sensor.take(), &shared, &log);
                        last_attempt = Instant::now();
                        continue;
                    }
                }
                let lost = s.source().lost_events();
                let total = u64::from(lost.events()) + u64::from(lost.realtime_buffers());
                shared.lost_events.store(total, Ordering::SeqCst);
                if total > lost_reported && last_lost_event.elapsed() >= LOST_EVENTS_EVERY {
                    log.write(
                        &Event::new(
                            EventId::EtwEventsLost,
                            format!(
                                "ETW dropped {} events or buffers since the sensor started; some decoy accesses may have been missed.",
                                total
                            ),
                        )
                        .field("lost_events", lost.events())
                        .field("lost_buffers", lost.realtime_buffers()),
                    );
                    lost_reported = total;
                    last_lost_event = Instant::now();
                }
            }
            None => {
                std::thread::sleep(Duration::from_millis(500));
                if last_attempt.elapsed() >= SENSOR_RETRY {
                    sensor = start_sensor(&config, &shared, &log);
                    last_attempt = Instant::now();
                }
            }
        }
        let Ok(mut p) = pipeline.lock() else {
            return Err("the pipeline lock was poisoned".into());
        };
        for event in events {
            match event {
                SensorEvent::Decoy(access) => {
                    p.handle(&access);
                }
                SensorEvent::Program(seen) => {
                    let full = shared.scanner.as_ref().is_some_and(|s| !s.add(seen));
                    if full && scan_skipped.is_none_or(|t| t.elapsed() >= LOST_EVENTS_EVERY) {
                        scan_skipped = Some(Instant::now());
                        problem(
                            &log,
                            "So many programs changed at once that some were not scanned. They are scanned when they are next opened.".into(),
                        );
                    }
                }
                SensorEvent::MassChange(change) => {
                    let pid = change.pid;
                    if !inspector.check(change, p.process_started(pid))
                        && skipped_reported.is_none_or(|t| t.elapsed() >= LOST_EVENTS_EVERY)
                    {
                        skipped_reported = Some(Instant::now());
                        problem(
                            &log,
                            format!("Process {pid} changed many documents, but they were not checked because earlier checks are still running. Decoys still work."),
                        );
                    }
                }
            }
        }
        for found in damage_rx.try_iter() {
            let handled = p.handle_damage(&found);
            // A program that has already exited gets no incident, but its victims need
            // the snapshot from before it just as much.
            if let (None, true, Some(s)) = (handled, found.damage.is_attack(), &shared.snapshots) {
                s.incident(unix_ms(found.change.since));
            }
        }
        let now = Instant::now();
        found.extend(scan_rx.try_iter().map(|s| (now, s, 1)));
        found.retain_mut(|(due, scanned, tries)| {
            if *due > now {
                return true;
            }
            let settled = p.handle_scan(scanned, *tries >= SCAN_TRIES);
            *tries += 1;
            *due = now + SCAN_RETRY;
            !settled
        });
        if let Some(s) = &shared.snapshots {
            for i in p.incidents().filter(|i| i.level >= Level::SuspendAndAsk) {
                if pinned.insert(i.id) {
                    s.incident(i.first_seen_unix_ms);
                }
            }
        }
        p.tick(now_ms());
        update_watch_only(&config, installed, &clock, &shared, &mut p, &log);
        if watched_only && !p.watch_only() {
            if let Some(s) = &shared.scanner {
                s.scan_again(p.take_left_alone());
            }
        }
        watched_only = p.watch_only();
        for e in p.flush() {
            problem(&log, e);
        }
    }

    stop_sensor(sensor, &shared, &log);
    if let Some(s) = server {
        s.stop();
    }
    log.write(&Event::new(EventId::ServiceStopped, "PoisAV stopped."));
    Ok(())
}

fn limits(config: &Config) -> Limits {
    Limits {
        max_file_bytes: config.log_max_file_mb * 1024 * 1024,
        max_total_bytes: config.log_max_total_mb * 1024 * 1024,
        retention_days: config.log_retention_days,
    }
}

/// `--console`: run in the foreground until Ctrl+C.
pub fn run_console(config_path: &Path) -> Result<(), String> {
    let (config, warnings) = service_config(config_path)?;
    if !poisav_sensor_etw::is_elevated() {
        return Err(crate::scm::NOT_ELEVATED.into());
    }
    let log = Arc::new(Logger::open(&config.log_dir, limits(&config), true));
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        ctrlc::set_handler(move || stop.store(true, Ordering::SeqCst))
            .map_err(|e| e.to_string())?;
    }
    log.note("console mode; press Ctrl+C to stop");
    run(config, warnings, stop, log)
}

windows_service::define_windows_service!(ffi_service_main, service_main);

/// Hands the process to the Service Control Manager. Only works when Windows
/// started the process as a service.
pub fn run_as_service() -> Result<(), windows_service::Error> {
    windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_arguments: Vec<OsString>) {
    let loaded = service_config(&Config::default_path());
    let log = Arc::new(match &loaded {
        Ok((c, _)) => Logger::open(&c.log_dir, limits(c), false),
        Err(_) => Logger::open(
            &Config::default_data_dir().join("Logs"),
            Limits::default(),
            false,
        ),
    });

    let stop = Arc::new(AtomicBool::new(false));
    let handler = {
        let stop = stop.clone();
        move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                stop.store(true, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let status = match service_control_handler::register(SERVICE_NAME, handler) {
        Ok(s) => s,
        Err(e) => {
            problem(
                &log,
                format!("Registering with the Service Control Manager failed: {e}"),
            );
            return;
        }
    };
    let set = |state, accept, exit| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: exit,
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });
    };
    set(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ServiceExitCode::Win32(0),
    );
    let result = loaded.and_then(|(config, warnings)| run(config, warnings, stop, log.clone()));
    let exit = match result {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(e) => {
            problem(
                &log,
                format!("The service stopped because of an error: {e}"),
            );
            // A service-specific error makes the recovery actions restart it.
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    set(ServiceState::Stopped, ServiceControlAccept::empty(), exit);
}
