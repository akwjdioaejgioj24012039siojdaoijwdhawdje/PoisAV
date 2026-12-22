//! Commands that talk to the running PoisAV service over its pipe, and
//! `poisav service ...` for installing and controlling it.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, UNIX_EPOCH};

use clap::{Subcommand, ValueEnum};
use poisav_service::api::{IncidentSummary, Request, Status};
use poisav_service::pipeline::Choice;
use serde_json::Value;

/// `kill` or `resume`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ChoiceArg {
    /// Kill the process tree, remove its autostarts, quarantine it.
    Kill,
    /// Let it continue.
    Resume,
}

impl From<ChoiceArg> for Choice {
    fn from(c: ChoiceArg) -> Self {
        match c {
            ChoiceArg::Kill => Choice::Kill,
            ChoiceArg::Resume => Choice::Resume,
        }
    }
}

/// `on` or `off`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Switch {
    /// Turn it on.
    On,
    /// Turn it off.
    Off,
}

#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Register the PoisAV service (LocalSystem, automatic delayed start, restart
    /// on failure) and lock down %ProgramData%\PoisAV. Needs an elevated prompt.
    ///
    /// Running it again updates an existing installation (the MSI runs it on
    /// install, repair and upgrade).
    Install {
        /// The service program [default: poisav-service.exe next to poisav.exe].
        #[arg(long)]
        exe: Option<PathBuf>,
        /// Length of the first-install watch-only trial, written to
        /// config.toml. Empty: leave the config as it is.
        #[arg(long, value_name = "DAYS")]
        watch_only_days: Option<String>,
        /// Folders the service keeps decoys in, separated by `;`, written to
        /// config.toml. Empty: leave the config as it is.
        #[arg(long, value_name = "FOLDERS")]
        decoy_folders: Option<String>,
        /// Start the service afterwards.
        #[arg(long)]
        start: bool,
    },
    /// Stop and remove the service and its event source. Without --purge the
    /// data folder is kept. Needs elevation.
    Uninstall {
        /// Also remove the decoys (only those still unchanged) and
        /// %ProgramData%\PoisAV, except the quarantine vault.
        #[arg(long)]
        purge: bool,
        /// With --purge: remove the quarantine vault too. Quarantined files
        /// can't be restored afterwards.
        #[arg(long, requires = "purge")]
        remove_vault: bool,
    },
    /// Start the service. Needs elevation.
    Start,
    /// Stop the service. Needs elevation.
    Stop,
    /// Is the service installed and running? (No elevation needed.)
    Query,
}

/// Sends one request; turns transport and service errors into messages.
fn ask(pipe: &str, request: Request) -> Result<Value, String> {
    poisav_service::pipe::call(pipe, &request)
        .map_err(|e| e.to_string())?
        .into_result()
}

pub(crate) fn when(ms: u64) -> String {
    poisav_service::format_utc(UNIX_EPOCH + Duration::from_millis(ms))
}

fn print_json(v: &Value) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(v).map_err(|e| e.to_string())?
    );
    Ok(())
}

pub fn status(pipe: &str, json: bool) -> Result<ExitCode, String> {
    let v = match ask(pipe, Request::Status) {
        Ok(v) => v,
        Err(e) => {
            // Say what the SCM knows, which needs no elevation.
            let state = match poisav_service::scm::query() {
                Ok(None) => "not installed".to_string(),
                Ok(Some(s)) => format!("{s:?}"),
                Err(q) => q,
            };
            return Err(format!("{e}\nService: {state}"));
        }
    };
    if json {
        print_json(&v)?;
        return Ok(ExitCode::SUCCESS);
    }
    let s: Status = serde_json::from_value(v).map_err(|e| e.to_string())?;
    println!("PoisAV {} (service process {})", s.version, s.pid);
    println!("  running since  {}", when(s.started_unix_ms));
    println!(
        "  mode           {}",
        if s.watch_only {
            "WATCH-ONLY (logs what it would do as event 4000, acts on nothing)"
        } else {
            "protecting"
        }
    );
    if !s.watch_only_reason.is_empty() {
        println!("                 {}", s.watch_only_reason);
    }
    if let Some(end) = s.watch_only_trial_ends_unix_ms {
        let now = poisav_service::pipeline::now_ms();
        let days = end.saturating_sub(now) as f64 / 86_400_000.0;
        println!(
            "                 {days:.1} days left; protection switches on at {}",
            when(end)
        );
    }
    match (&s.sensor_running, &s.sensor_problem) {
        (true, _) => println!("  sensor         running, {} decoys", s.decoys),
        (false, Some(p)) => println!("  sensor         NOT running: {p}"),
        (false, None) => println!("  sensor         NOT running"),
    }
    if s.lost_events > 0 {
        println!("  ETW lost       {} events/buffers", s.lost_events);
    }
    match &s.scanner {
        Some(scan) => {
            println!(
                "  scanner        {} hashes, {} YARA rules, {} files scanned, {} waiting",
                scan.hashes, scan.yara_rules, scan.scanned, scan.waiting
            );
            if let Some(c) = &scan.clamd {
                println!("  ClamAV         {c}");
            }
            for p in &scan.problems {
                println!("                 problem: {p}");
            }
        }
        None => println!("  scanner        off"),
    }
    match &s.snapshots {
        Some(snapshots) => println!(
            "  snapshots      {}{}",
            snapshots.kept,
            match (snapshots.oldest_unix_ms, snapshots.newest_unix_ms) {
                (Some(o), Some(n)) => format!(", from {} to {}", when(o), when(n)),
                _ => String::new(),
            }
        ),
        None => println!("  snapshots      off"),
    }
    println!("  accesses       {}", s.accesses);
    println!("  incidents      {}", s.incidents);
    if s.pending.is_empty() {
        println!("  waiting        none");
    } else {
        let ids: Vec<String> = s.pending.iter().map(u64::to_string).collect();
        println!(
            "  waiting        {} (answer with `poisav decide <ID> kill|resume`)",
            ids.join(", ")
        );
    }
    println!("  data folder    {}", s.data_dir.display());
    println!();
    println!("Settings (policy > config file > default):");
    for setting in &s.settings {
        println!(
            "  {:<20} {:<12} {}",
            setting.name,
            format!("[{}]", setting.origin),
            setting.value
        );
    }
    for w in &s.settings_warnings {
        println!("  warning: {w}");
    }
    Ok(ExitCode::SUCCESS)
}

pub fn incidents(pipe: &str, all: bool, json: bool) -> Result<ExitCode, String> {
    let v = ask(pipe, Request::Incidents { all })?;
    if json {
        print_json(&v)?;
        return Ok(ExitCode::SUCCESS);
    }
    let list: Vec<IncidentSummary> = serde_json::from_value(v).map_err(|e| e.to_string())?;
    if list.is_empty() {
        println!("No incidents{}.", if all { "" } else { " (try --all)" });
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{:>4}  {:<20} {:<16} {:>7}  {:>8}  {:<24} PROGRAM",
        "ID", "STATE", "DECISION", "PID", "DECOYS", "FIRST SEEN"
    );
    for i in list {
        println!(
            "{:>4}  {:<20} {:<16} {:>7}  {:>8}  {:<24} {}",
            i.id,
            i.state.name(),
            i.level.name(),
            i.pid,
            format!("{}/{}", i.distinct_decoys, i.accesses),
            when(i.first_seen_unix_ms),
            i.image
                .as_deref()
                .map_or("<unknown>".into(), |p| p.display().to_string())
        );
        if let Some(r) = &i.reason {
            println!("      {r}");
        }
    }
    println!("DECOYS is different decoys / accesses. Details: `poisav evidence <ID>`.");
    Ok(ExitCode::SUCCESS)
}

pub fn evidence(pipe: &str, id: u64) -> Result<ExitCode, String> {
    print_json(&ask(pipe, Request::Evidence { id })?)?;
    Ok(ExitCode::SUCCESS)
}

pub fn decide(pipe: &str, id: u64, choice: ChoiceArg) -> Result<ExitCode, String> {
    let v = ask(
        pipe,
        Request::Decide {
            id,
            choice: choice.into(),
        },
    )?;
    let state = v["state"].as_str().unwrap_or("?");
    println!("Incident {id}: {state}");
    if let Some(last) = v["reports"].as_array().and_then(|r| r.last()) {
        for line in last["log"].as_array().into_iter().flatten() {
            println!("  {}", line.as_str().unwrap_or_default());
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub fn watch_only(pipe: &str, switch: Switch) -> Result<ExitCode, String> {
    let on = switch == Switch::On;
    ask(pipe, Request::SetWatchOnly { on })?;
    println!(
        "Watch-only mode is {} until the service restarts (set watch_only in config.toml to keep it).",
        if on { "ON" } else { "OFF" }
    );
    Ok(ExitCode::SUCCESS)
}

pub fn quarantine_list(pipe: &str) -> Result<ExitCode, String> {
    let v = ask(pipe, Request::QuarantineList)?;
    let items = v.as_array().cloned().unwrap_or_default();
    println!("{} item(s) in the service's vault", items.len());
    for i in items {
        println!("{}", i["id"].as_str().unwrap_or("?"));
        println!("  from      {}", i["original_path"].as_str().unwrap_or("?"));
        println!("  sha256    {}", i["sha256"].as_str().unwrap_or("?"));
        println!(
            "  look up   {}",
            crate::scan::virustotal(i["sha256"].as_str().unwrap_or("?"))
        );
        println!("  reason    {}", i["reason"].as_str().unwrap_or("?"));
    }
    Ok(ExitCode::SUCCESS)
}

pub fn quarantine_restore(
    pipe: &str,
    id: String,
    to: Option<PathBuf>,
    force: bool,
) -> Result<ExitCode, String> {
    let v = ask(pipe, Request::QuarantineRestore { id, to, force })?;
    println!(
        "Restored {} to {} (SHA-256 verified)",
        v["id"].as_str().unwrap_or("?"),
        v["restored_to"].as_str().unwrap_or("?")
    );
    Ok(ExitCode::SUCCESS)
}

pub fn decoys_plant(pipe: &str, dir: PathBuf, count: usize) -> Result<ExitCode, String> {
    let v = ask(pipe, Request::DecoysPlant { dir, count })?;
    let planted = v["planted"].as_array().cloned().unwrap_or_default();
    println!(
        "The service planted {} decoys and is watching them:",
        planted.len()
    );
    for p in planted {
        println!("  {}", p.as_str().unwrap_or("?"));
    }
    Ok(ExitCode::SUCCESS)
}

pub fn decoys_verify(pipe: &str) -> Result<ExitCode, String> {
    let v = ask(pipe, Request::DecoysVerify)?;
    let mut problems = 0;
    for e in v.as_array().into_iter().flatten() {
        let status = e["status"].as_str().unwrap_or("?");
        if status != "intact" {
            problems += 1;
        }
        println!("  {status:<10} {}", e["path"].as_str().unwrap_or("?"));
    }
    Ok(if problems == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

pub(crate) fn require_elevation() -> Result<(), String> {
    if poisav_sensor_etw::is_elevated() {
        Ok(())
    } else {
        Err(poisav_service::scm::NOT_ELEVATED.into())
    }
}

fn default_service_exe() -> Result<PathBuf, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(me.with_file_name("poisav-service.exe"))
}

pub(crate) const DEFAULT_CONFIG: &str = r#"# PoisAV service settings. Every key is optional; these are the defaults.
# Restart the service after changing this file.

# Watch-only: log what would be done, but never suspend, kill or remove
# anything. Unset (the default), it is on for the first `watch_only_days`
# after installation and then switches off by itself. Set it to force it.
# watch_only = true
watch_only_days = 7
# Folders the service keeps decoys in; it plants them at start if missing.
# decoy_folders = ['C:\Users\Public\Documents']
# Remove autostart entries that would start a killed program again.
autostart_cleanup = true
# JSON log: days to keep, size of one file, size of all files (MB).
log_retention_days = 30
log_max_file_mb = 10
log_max_total_mb = 200
# Also act on plain opens of a decoy (no read or write). Noisy.
report_opens = false
# Also freeze programs that damage many ordinary documents, not only decoys.
watch_documents = true
# Check programs and scripts that appear, change or start against known malware.
scan_programs = true
# How much of a large file is searched, in MB. The rest is only hashed.
scan_max_mb = 100
# Also ask ClamAV, if its daemon runs on this computer (see docs/scanning.md).
# clamd_port = 3310
# Hours between snapshots of the drive, from which `poisav recover` puts damaged
# files back (see docs/recovery.md). 0 switches them off.
snapshot_hours = 6
# How many are kept, besides the last one from before an attack.
snapshots_kept = 4
# snapshot_drives = ['C:', 'D:']
# How long a "suspend and ask" waits for `poisav decide`, in seconds.
ask_timeout_secs = 120
# What happens when nobody answers: "stay_suspended" or "resume".
on_timeout = "stay_suspended"
# Accesses from the same process within this many seconds are one incident.
dedup_window_secs = 600
# Most incidents kept in memory.
max_incidents = 1000
# Paths are relative to this folder unless absolute.
# registry = "decoys.json"
# vault_dir = "Quarantine"
# evidence_dir = "Evidence"
# undo_dir = "Undo"
# log_dir = "Logs"
# rules_dir = "Rules"
# allowlist = "allowlist.toml"
# extra_allowlist = "extra-allowlist.toml"
"#;

pub fn service(command: ServiceCommand) -> Result<ExitCode, String> {
    use poisav_service::scm;
    match command {
        ServiceCommand::Install {
            exe,
            watch_only_days,
            decoy_folders,
            start,
        } => {
            require_elevation()?;
            let settings = crate::setup::InstallSettings::parse(
                watch_only_days.as_deref(),
                decoy_folders.as_deref(),
            )?;
            let exe = match exe {
                Some(e) => e,
                None => default_service_exe()?,
            };
            let exe = std::fs::canonicalize(&exe).map_err(|e| format!("{}: {e}", exe.display()))?;
            let data_dir = poisav_service::config::Config::default_data_dir();
            install_data_dir(&data_dir, &settings)?;
            // The watch-only trial counts from the first installation; a
            // reinstall keeps the original date.
            let state = poisav_service::policy::InstallState::load_or_create(
                &data_dir,
                poisav_service::pipeline::now_ms(),
            )
            .unwrap_or_else(|e| {
                println!("warning: could not read or write state.json, so the watch-only trial counts as over: {e}");
                poisav_service::policy::InstallState::UNKNOWN
            });
            poisav_service::events::register_source(poisav_service::SERVICE_NAME)
                .map_err(|e| format!("registering the PoisAV event source: {e}"))?;
            let existed = scm::query()?.is_some();
            if existed {
                scm::update(&exe)?;
            } else {
                scm::install(&exe)?;
            }
            println!(
                "Registered the event source \"PoisAV\" in the Application log (event ids in docs/logging.md)."
            );
            let (config, _) =
                poisav_service::host::effective_config(&data_dir.join("config.toml"))?;
            let wo = poisav_service::policy::watch_only_state(
                &config,
                state.installed_unix_ms,
                poisav_service::pipeline::now_ms(),
            );
            println!(
                "Watch-only is {}: {}.",
                if wo.on { "ON" } else { "off" },
                wo.reason
            );
            println!(
                "{} the PoisAV service ({}).",
                if existed { "Updated" } else { "Installed" },
                exe.display()
            );
            println!(
                "It runs as LocalSystem, starts automatically (delayed) and restarts if it fails."
            );
            if start {
                scm::ensure_running()?;
                println!("The PoisAV service is running.");
            } else {
                println!("Start it now with `poisav service start`.");
            }
        }
        ServiceCommand::Uninstall {
            purge,
            remove_vault,
        } => {
            require_elevation()?;
            if scm::query()?.is_some() {
                scm::uninstall()?;
                println!("Removed the PoisAV service.");
            } else {
                println!("The PoisAV service isn't installed.");
            }
            poisav_service::events::unregister_source(poisav_service::SERVICE_NAME)
                .map_err(|e| format!("removing the PoisAV event source: {e}"))?;
            println!("Removed the PoisAV event source.");
            let data_dir = poisav_service::config::Config::default_data_dir();
            if purge {
                purge_data(&data_dir, remove_vault);
            } else {
                println!("Its data folder ({}) was kept.", data_dir.display());
            }
        }
        ServiceCommand::Start => {
            require_elevation()?;
            scm::start()?;
            println!("The PoisAV service is running.");
        }
        ServiceCommand::Stop => {
            require_elevation()?;
            scm::stop()?;
            println!("The PoisAV service has stopped.");
        }
        ServiceCommand::Query => match scm::query()? {
            None => println!("The PoisAV service is not installed."),
            Some(state) => println!("The PoisAV service is {state:?}."),
        },
    }
    Ok(ExitCode::SUCCESS)
}

/// `uninstall --purge`. Problems are reported but don't fail the command,
/// so an MSI uninstall always completes.
fn purge_data(data_dir: &Path, remove_vault: bool) {
    let config_path = data_dir.join("config.toml");
    // Purging deletes files as an administrator, so only trust a config that
    // only administrators could have written.
    let config = poisav_service::host::service_config(&config_path)
        .map(|(c, warnings)| {
            for w in warnings {
                println!("warning: {w}");
            }
            c
        })
        .unwrap_or_else(|e| {
            println!("warning: {e}; using the default paths");
            poisav_service::config::Config::defaults(data_dir)
        });
    // The decoy list says which files to delete; if others could have written
    // it, delete none of them.
    let trust = poisav_service::acl::config_trust_problem_at(&config_path);
    let registry = crate::setup::purge_registry(trust.is_none(), &config.registry, data_dir);
    if registry.is_none() {
        println!(
            "warning: not removing decoys, because the decoy list {} can't be trusted ({}). Delete them by hand.",
            config.registry.display(),
            trust.clone().unwrap_or_else(|| "it is outside the data folder".into())
        );
    }
    // Before the folder with the list of them is removed.
    if trust.is_none() {
        let list = data_dir.join(poisav_service::snapshots::SNAPSHOTS_FILE);
        match poisav_recovery::keeper::delete_all(&poisav_recovery::WindowsSnapshots, &list) {
            Ok(n) => println!("Deleted {n} snapshots."),
            Err(e) => println!("warning: PoisAV's snapshots were not deleted: {e}"),
        }
    }
    let r = crate::setup::purge(data_dir, registry, &config.vault_dir, remove_vault);
    println!(
        "Removed {} decoys; left {} that had changed (they may hold someone's data now).",
        r.decoys_removed.len(),
        r.decoys_kept.len()
    );
    for d in &r.decoys_kept {
        println!("  kept {}", d.display());
    }
    println!(
        "Removed {} items from {}.",
        r.removed.len(),
        data_dir.display()
    );
    for k in &r.kept {
        println!(
            "Kept the quarantine vault {} (remove it with --remove-vault, or REMOVEVAULT=1 in the MSI).",
            k.display()
        );
    }
    for p in &r.problems {
        println!("warning: {p}");
    }
}

/// Creates the data folder, locks it to SYSTEM and Administrators, writes a
/// commented config file if there is none, and applies installer settings.
///
/// A folder that someone other than SYSTEM or Administrators could have filled
/// (for example one an ordinary user created before the install) is renamed out
/// of the way, untouched, and a fresh one is made.
fn install_data_dir(dir: &Path, settings: &crate::setup::InstallSettings) -> Result<(), String> {
    let moved = poisav_service::acl::prepare_data_dir(dir)
        .map_err(|e| format!("locking down {}: {e}", dir.display()))?;
    if let Some((aside, why)) = moved {
        println!(
            "warning: {why}, so its contents can't be trusted. Moved it to {} (nothing in it is used) and started a fresh folder.",
            aside.display()
        );
    }
    let config = dir.join("config.toml");
    if !config.exists() {
        std::fs::write(&config, DEFAULT_CONFIG)
            .map_err(|e| format!("writing {}: {e}", config.display()))?;
    }
    if !settings.is_empty() {
        let text = std::fs::read_to_string(&config)
            .map_err(|e| format!("reading {}: {e}", config.display()))?;
        let new = crate::setup::set_config_keys(&text, &settings.pairs());
        poisav_service::config::Config::parse(&new, dir)
            .map_err(|e| format!("the installer settings don't make a valid config: {e}"))?;
        std::fs::write(&config, new).map_err(|e| format!("writing {}: {e}", config.display()))?;
        for (key, value) in settings.pairs() {
            println!("Set {key} = {value} in {}.", config.display());
        }
    }
    // Whatever was just written belongs to Administrators too.
    poisav_service::acl::take_ownership(dir)
        .map_err(|e| format!("making Administrators the owner of {}: {e}", dir.display()))?;
    println!("Locked {} to SYSTEM and Administrators.", dir.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sample_config_is_the_defaults() {
        let base = Path::new(r"C:\ProgramData\PoisAV");
        let mut parsed = poisav_service::config::Config::parse(DEFAULT_CONFIG, base).unwrap();
        // Only the origins differ: the sample spells the defaults out.
        parsed.origins.clear();
        assert_eq!(parsed, poisav_service::config::Config::defaults(base));
    }

    #[test]
    fn install_refuses_without_elevation() {
        if poisav_sensor_etw::is_elevated() {
            return;
        }
        let err = service(ServiceCommand::Install {
            exe: None,
            watch_only_days: None,
            decoy_folders: None,
            start: false,
        })
        .unwrap_err();
        assert!(err.contains("administrator"), "{err}");
    }
}
