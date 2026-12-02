//! Running the pipeline for real: as a Windows service, or in the foreground
//! with `--console`. Both use [`run`]; only how it is told to stop differs.

#![cfg(windows)]

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use poisav_decoys::Registry;
use poisav_response::{
    Quarantine, Responder, ResponseOptions, StubQuarantine, WindowsAutostarts, WindowsOps,
};
use poisav_sensor_etw::{DecoyAccess, DecoySet, EtwSource, Sensor, SensorOptions, VolumeMap};
use poisav_trust::{Allowlist, WindowsVerifier};
use poisav_vault::{Dpapi, Scope, Vault};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

use crate::api::{self, Context, Shared};
use crate::config::Config;
use crate::incidents::Observation;
use crate::pipe::{PipeServer, SERVICE_PIPE_SDDL};
use crate::pipeline::{next_incident_id, now_ms, Pipeline, PipelineSettings};
use crate::SERVICE_NAME;

/// The pipeline with the real Windows parts.
pub type WindowsPipeline =
    Pipeline<WindowsOps, WindowsAutostarts, Box<dyn Quarantine + Send>, WindowsVerifier>;

/// How long to wait between attempts to (re)start the sensor.
const SENSOR_RETRY: Duration = Duration::from_secs(30);

/// Writes timestamped lines to `service.log`, and to the console in `--console`
/// mode.
pub struct Logger {
    file: Mutex<Option<File>>,
    console: bool,
}

impl Logger {
    /// Appends to `<dir>\service.log` (creating the folder). If that fails, logs
    /// to the console only.
    pub fn open(dir: &Path, console: bool) -> Logger {
        let file = std::fs::create_dir_all(dir)
            .and_then(|()| {
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(dir.join("service.log"))
            })
            .ok();
        Logger {
            file: Mutex::new(file),
            console,
        }
    }

    /// Logs one line.
    pub fn log(&self, message: &str) {
        let line = format!("{}  {message}", format_utc(SystemTime::now()));
        if self.console {
            println!("{line}");
        }
        if let Ok(mut guard) = self.file.lock() {
            if let Some(f) = guard.as_mut() {
                let _ = writeln!(f, "{line}");
            }
        }
    }
}

/// `YYYY-MM-DD HH:MM:SS.mmmZ`.
pub fn format_utc(t: SystemTime) -> String {
    let d = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let (days, secs) = ((d.as_secs() / 86_400) as i64, d.as_secs() % 86_400);
    // Civil date from days since 1970 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}.{:03}Z",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60,
        d.subsec_millis()
    )
}

/// Builds the pipeline from the config.
fn build_pipeline(config: &Config, log: &Logger) -> Result<WindowsPipeline, String> {
    let allowlist = match &config.allowlist {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("reading allowlist {}: {e}", path.display()))?;
            Some(
                Allowlist::parse(&text, |v| std::env::var(v).ok())
                    .map_err(|e| format!("allowlist {}: {e}", path.display()))?,
            )
        }
        None => None,
    };
    let trust = Arc::new(poisav_trust::system_engine(allowlist));
    let quarantine: Box<dyn Quarantine + Send> = match Vault::open(
        &config.vault_dir,
        &Dpapi {
            scope: Scope::Machine,
        },
    ) {
        Ok(v) => Box::new(v),
        Err(e) => {
            log.log(&format!(
                    "WARNING: could not open the vault {}: {e}. Killed programs will not be quarantined.",
                    config.vault_dir.display()
                ));
            Box::new(StubQuarantine::default())
        }
    };
    let responder = Responder::new(
        WindowsOps,
        WindowsAutostarts::new(config.undo_dir.clone()),
        quarantine,
        trust.clone(),
        ResponseOptions {
            watch_only: config.watch_only,
            ask_timeout: config.ask_timeout,
            on_timeout: config.on_timeout,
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
    ))
}

type Running = (Sensor<EtwSource>, Receiver<DecoyAccess>);

/// Loads the decoy registry and starts ETW. `None` (with the reason recorded in
/// `shared`) if there are no decoys or ETW won't start.
fn start_sensor(config: &Config, shared: &Shared, log: &Logger) -> Option<Running> {
    let problem = |msg: String| {
        log.log(&msg);
        if let Ok(mut p) = shared.sensor_problem.lock() {
            *p = Some(msg);
        }
        shared.sensor_running.store(false, Ordering::SeqCst);
        None
    };
    let registry = if config.registry.exists() {
        match Registry::load(&config.registry) {
            Ok(r) => r,
            Err(e) => return problem(format!("reading {}: {e}", config.registry.display())),
        }
    } else {
        Registry::default()
    };
    let decoys = DecoySet::from_registry(&registry);
    shared.decoys.store(decoys.len(), Ordering::SeqCst);
    if decoys.is_empty() {
        return problem(format!(
            "no decoys in {}; plant some with `poisav decoys plant --service --dir <folder>`",
            config.registry.display()
        ));
    }
    let count = decoys.len();
    let options = SensorOptions {
        report_opens: config.report_opens,
        ignore_pids: vec![std::process::id()],
        ..Default::default()
    };
    match Sensor::start(EtwSource::new(), decoys, VolumeMap::from_system(), options) {
        Ok(running) => {
            log.log(&format!("sensor started, watching {count} decoys"));
            if let Ok(mut p) = shared.sensor_problem.lock() {
                *p = None;
            }
            shared.sensor_running.store(true, Ordering::SeqCst);
            Some(running)
        }
        Err(e) => problem(format!("starting the ETW sensor: {e}")),
    }
}

fn stop_sensor(running: Option<Running>, shared: &Shared, log: &Logger) {
    if let Some((sensor, _rx)) = running {
        let lost = sensor.source().lost_events();
        let (events, buffers) = (lost.events(), lost.realtime_buffers());
        sensor.stop();
        shared.sensor_running.store(false, Ordering::SeqCst);
        log.log(&format!(
            "sensor stopped ({events} events and {buffers} buffers lost)"
        ));
    }
}

fn describe(h: &crate::pipeline::Handled, pipeline: &WindowsPipeline) -> Option<String> {
    let inc = pipeline.incident(h.incident)?;
    let what = match h.observation {
        Observation::New(_) => "new incident",
        Observation::Escalate(_) => "incident escalated",
        Observation::Merged(_) => return None,
    };
    let image = inc
        .image
        .as_ref()
        .map_or("<unknown program>".into(), |p| p.display().to_string());
    Some(format!(
        "{what} {}: process {} {image}; decision {:?}; outcome {:?}; reason: {}",
        inc.id,
        inc.pid,
        inc.level,
        h.outcome,
        inc.reasons.first().map_or("-", String::as_str)
    ))
}

/// Runs everything until `stop` is set: hardens the data folder, builds the
/// pipeline, serves the pipe API, runs the sensor and routes every decoy access
/// through the pipeline.
pub fn run(config: Config, stop: Arc<AtomicBool>, log: &Logger) -> Result<(), String> {
    log.log(&format!(
        "PoisAV {} starting (data folder {}, watch-only {})",
        env!("CARGO_PKG_VERSION"),
        config.data_dir.display(),
        config.watch_only
    ));
    if let Err(e) = crate::acl::harden_dir(&config.data_dir) {
        log.log(&format!(
            "WARNING: could not lock down {}: {e}",
            config.data_dir.display()
        ));
    }
    let pipeline = Arc::new(Mutex::new(build_pipeline(&config, log)?));
    let shared = Arc::new(Shared {
        started_unix_ms: now_ms(),
        ..Default::default()
    });

    let server = {
        let (pipeline, shared, config) = (pipeline.clone(), shared.clone(), config.clone());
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
            };
            api::handle(&pipeline, &ctx, request)
        });
        match PipeServer::start(&config.pipe_name, SERVICE_PIPE_SDDL, handler) {
            Ok(s) => {
                log.log(&format!("admin API listening on {}", config.pipe_name));
                Some(s)
            }
            Err(e) => {
                log.log(&format!(
                    "WARNING: admin API not available: creating {} failed: {e} (another program may own the name)",
                    config.pipe_name
                ));
                None
            }
        }
    };

    let mut sensor = start_sensor(&config, &shared, log);
    let mut last_attempt = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        if shared.reload.swap(false, Ordering::SeqCst) {
            log.log("decoy registry changed; restarting the sensor");
            stop_sensor(sensor.take(), &shared, log);
            sensor = start_sensor(&config, &shared, log);
            last_attempt = Instant::now();
        }
        let mut events = Vec::new();
        match &sensor {
            Some((s, rx)) => {
                match rx.recv_timeout(Duration::from_millis(500)) {
                    Ok(first) => {
                        events.push(first);
                        events.extend(rx.try_iter().take(1023));
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        log.log("the ETW session ended unexpectedly");
                        stop_sensor(sensor.take(), &shared, log);
                        last_attempt = Instant::now();
                        continue;
                    }
                }
                let lost = s.source().lost_events();
                shared.lost_events.store(
                    u64::from(lost.events()) + u64::from(lost.realtime_buffers()),
                    Ordering::SeqCst,
                );
            }
            None => {
                std::thread::sleep(Duration::from_millis(500));
                if last_attempt.elapsed() >= SENSOR_RETRY {
                    sensor = start_sensor(&config, &shared, log);
                    last_attempt = Instant::now();
                }
            }
        }
        let Ok(mut p) = pipeline.lock() else {
            return Err("the pipeline lock was poisoned".into());
        };
        for event in &events {
            let handled = p.handle(event);
            if let Some(line) = describe(&handled, &p) {
                log.log(&line);
            }
        }
        for id in p.tick(now_ms()) {
            log.log(&format!("incident {id}: nobody answered in time"));
        }
        for e in p.flush() {
            log.log(&format!("WARNING: {e}"));
        }
    }

    log.log("stopping");
    stop_sensor(sensor, &shared, log);
    if let Some(s) = server {
        s.stop();
    }
    log.log("stopped");
    Ok(())
}

/// `--console`: run in the foreground until Ctrl+C.
pub fn run_console(config_path: &Path) -> Result<(), String> {
    let config = Config::load(config_path).map_err(|e| e.to_string())?;
    if !poisav_sensor_etw::is_elevated() {
        return Err(crate::scm::NOT_ELEVATED.into());
    }
    let log = Logger::open(&config.log_dir, true);
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        ctrlc::set_handler(move || stop.store(true, Ordering::SeqCst))
            .map_err(|e| e.to_string())?;
    }
    log.log("console mode; press Ctrl+C to stop");
    run(config, stop, &log)
}

windows_service::define_windows_service!(ffi_service_main, service_main);

/// Hands the process to the Service Control Manager. Only works when Windows
/// started the process as a service.
pub fn run_as_service() -> Result<(), windows_service::Error> {
    windows_service::service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_arguments: Vec<OsString>) {
    let config_path = Config::default_path();
    let config = Config::load(&config_path);
    let log_dir = config
        .as_ref()
        .map(|c| c.log_dir.clone())
        .unwrap_or_else(|_| Config::default_data_dir().join("Logs"));
    let log = Logger::open(&log_dir, false);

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
            log.log(&format!(
                "registering with the Service Control Manager: {e}"
            ));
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
    let result = config
        .map_err(|e| e.to_string())
        .and_then(|config| run(config, stop, &log));
    let exit = match result {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(e) => {
            log.log(&format!("ERROR: {e}"));
            // A service-specific error makes the recovery actions restart it.
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    set(ServiceState::Stopped, ServiceControlAccept::empty(), exit);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    #[test]
    fn formats_dates() {
        assert_eq!(format_utc(UNIX_EPOCH), "1970-01-01 00:00:00.000Z");
        // 2026-12-02 09:02:03.045 UTC
        let t = UNIX_EPOCH + Duration::from_millis(1_796_202_123_045);
        assert_eq!(format_utc(t), "2026-12-02 09:02:03.045Z");
        // Leap day.
        let t = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(format_utc(t), "2000-02-29 00:00:00.000Z");
    }
}
