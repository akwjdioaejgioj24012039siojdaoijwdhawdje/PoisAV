//! The service's settings, read from `%ProgramData%\PoisAV\config.toml`.
//!
//! Every setting is optional. A missing file means "all defaults", so a fresh
//! install works without one. Unknown keys are an error, so a typo doesn't
//! silently fall back to a default.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use poisav_response::TimeoutAction;
use serde::{Deserialize, Serialize};

/// The pipe the service listens on.
pub const DEFAULT_PIPE: &str = r"\\.\pipe\PoisAV";

/// Problems reading the config file.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file exists but couldn't be read.
    #[error("reading {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// The file isn't valid TOML, or has unknown or mistyped keys.
    #[error("{path}: {message}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// What's wrong, from the TOML parser.
        message: String,
    },
}

/// Where a setting's value came from. Policy beats the config file, which
/// beats the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Built-in default.
    Default,
    /// `config.toml`.
    ConfigFile,
    /// `HKLM\SOFTWARE\Policies\PoisAV` (Group Policy, Intune).
    Policy,
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Origin::Default => "default",
            Origin::ConfigFile => "config file",
            Origin::Policy => "policy",
        })
    }
}

/// The settings, with every default filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// PoisAV's data folder, normally `%ProgramData%\PoisAV`. Locked down to
    /// SYSTEM and Administrators by the installer.
    pub data_dir: PathBuf,
    /// The decoy registry.
    pub registry: PathBuf,
    /// The quarantine vault.
    pub vault_dir: PathBuf,
    /// Where each incident's evidence is written as JSON.
    pub evidence_dir: PathBuf,
    /// Where removed Startup-folder files are moved, so they can be put back.
    pub undo_dir: PathBuf,
    /// The service log.
    pub log_dir: PathBuf,
    /// An allowlist file replacing the built-in rules, if set.
    pub allowlist: Option<PathBuf>,
    /// Watch-only mode forced on or off. `None` means the first-install trial:
    /// on for `watch_only_days` after installation, then off.
    pub watch_only: Option<bool>,
    /// Length of the first-install watch-only trial. 0 = no trial.
    pub watch_only_days: u32,
    /// Folders the service keeps decoys in (planted at start if missing).
    pub decoy_folders: Vec<PathBuf>,
    /// An allowlist file whose rules are added to the built-in (or replacement)
    /// rules.
    pub extra_allowlist: Option<PathBuf>,
    /// Remove autostart entries of killed programs.
    pub autostart_cleanup: bool,
    /// Delete JSON log files older than this many days. 0 keeps them.
    pub log_retention_days: u32,
    /// Start a new JSON log file at this size.
    pub log_max_file_mb: u64,
    /// Delete the oldest JSON log files while all together exceed this.
    pub log_max_total_mb: u64,
    /// Also act on plain opens of a decoy (no read or write). Noisy.
    pub report_opens: bool,
    /// Also watch for programs that damage many documents, decoys or not.
    pub watch_documents: bool,
    /// Check programs and scripts against known malware (see `docs/scanning.md`).
    pub scan_programs: bool,
    /// Folder with hash lists and YARA rules for that.
    pub rules_dir: PathBuf,
    /// How much of a large file is searched. The rest is only hashed.
    pub scan_max_mb: u64,
    /// Also ask the ClamAV daemon listening on this port of this computer.
    pub clamd_port: Option<u16>,
    /// Hours between two snapshots of a drive, for recovering files. 0 = none.
    pub snapshot_hours: u32,
    /// Snapshots kept per drive, besides those from before an attack.
    pub snapshots_kept: usize,
    /// Roots of the drives to take snapshots of, such as `C:\`.
    pub snapshot_drives: Vec<PathBuf>,
    /// How long a "suspend and ask" waits for an answer.
    pub ask_timeout: Duration,
    /// What happens when nobody answers. Never "kill".
    pub on_timeout: TimeoutAction,
    /// Accesses from the same process within this time join one incident.
    pub dedup_window: Duration,
    /// Most incidents kept in memory. The oldest finished ones go first.
    pub max_incidents: usize,
    /// The named pipe for the admin API.
    pub pipe_name: String,
    /// Where each setting came from, by its config-file name.
    pub origins: BTreeMap<String, Origin>,
}

/// The file's shape. Everything optional; see [`Config`] for meanings.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    registry: Option<PathBuf>,
    vault_dir: Option<PathBuf>,
    evidence_dir: Option<PathBuf>,
    undo_dir: Option<PathBuf>,
    log_dir: Option<PathBuf>,
    allowlist: Option<PathBuf>,
    watch_only: Option<bool>,
    watch_only_days: Option<u32>,
    decoy_folders: Option<Vec<PathBuf>>,
    extra_allowlist: Option<PathBuf>,
    autostart_cleanup: Option<bool>,
    log_retention_days: Option<u32>,
    log_max_file_mb: Option<u64>,
    log_max_total_mb: Option<u64>,
    report_opens: Option<bool>,
    watch_documents: Option<bool>,
    scan_programs: Option<bool>,
    rules_dir: Option<PathBuf>,
    scan_max_mb: Option<u64>,
    clamd_port: Option<u16>,
    snapshot_hours: Option<u32>,
    snapshots_kept: Option<usize>,
    snapshot_drives: Option<Vec<String>>,
    ask_timeout_secs: Option<u64>,
    on_timeout: Option<OnTimeout>,
    dedup_window_secs: Option<u64>,
    max_incidents: Option<usize>,
    pipe_name: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum OnTimeout {
    StaySuspended,
    Resume,
}

/// One setting as `poisav status` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingView {
    /// Its `config.toml` name.
    pub name: String,
    /// Its value, as text.
    pub value: String,
    /// Where it came from.
    pub origin: Origin,
}

impl Config {
    /// Every setting with its value and origin, in [`Config::SETTINGS`] order.
    pub fn settings_view(&self) -> Vec<SettingView> {
        let path = |p: &Path| p.display().to_string();
        let opt = |p: &Option<PathBuf>| p.as_deref().map_or("(none)".to_string(), path);
        Config::SETTINGS
            .iter()
            .map(|&name| {
                let value = match name {
                    "registry" => path(&self.registry),
                    "vault_dir" => path(&self.vault_dir),
                    "evidence_dir" => path(&self.evidence_dir),
                    "undo_dir" => path(&self.undo_dir),
                    "log_dir" => path(&self.log_dir),
                    "allowlist" => self
                        .allowlist
                        .as_deref()
                        .map_or("(built-in rules)".to_string(), path),
                    "watch_only" => match self.watch_only {
                        Some(v) => v.to_string(),
                        None => "(not set: first-install trial)".to_string(),
                    },
                    "watch_only_days" => self.watch_only_days.to_string(),
                    "decoy_folders" => {
                        if self.decoy_folders.is_empty() {
                            "(none)".to_string()
                        } else {
                            self.decoy_folders
                                .iter()
                                .map(|p| path(p))
                                .collect::<Vec<_>>()
                                .join("; ")
                        }
                    }
                    "extra_allowlist" => opt(&self.extra_allowlist),
                    "autostart_cleanup" => self.autostart_cleanup.to_string(),
                    "log_retention_days" => self.log_retention_days.to_string(),
                    "log_max_file_mb" => self.log_max_file_mb.to_string(),
                    "log_max_total_mb" => self.log_max_total_mb.to_string(),
                    "report_opens" => self.report_opens.to_string(),
                    "watch_documents" => self.watch_documents.to_string(),
                    "scan_programs" => self.scan_programs.to_string(),
                    "rules_dir" => path(&self.rules_dir),
                    "scan_max_mb" => self.scan_max_mb.to_string(),
                    "clamd_port" => self
                        .clamd_port
                        .map_or("(ClamAV not used)".to_string(), |p| p.to_string()),
                    "snapshot_hours" => self.snapshot_hours.to_string(),
                    "snapshots_kept" => self.snapshots_kept.to_string(),
                    "snapshot_drives" => self
                        .snapshot_drives
                        .iter()
                        .map(|p| path(p))
                        .collect::<Vec<_>>()
                        .join("; "),
                    "ask_timeout_secs" => self.ask_timeout.as_secs().to_string(),
                    "on_timeout" => match self.on_timeout {
                        TimeoutAction::StaySuspended => "stay_suspended".to_string(),
                        TimeoutAction::Resume => "resume".to_string(),
                    },
                    "dedup_window_secs" => self.dedup_window.as_secs().to_string(),
                    "max_incidents" => self.max_incidents.to_string(),
                    "pipe_name" => self.pipe_name.clone(),
                    _ => String::new(),
                };
                SettingView {
                    name: name.to_string(),
                    value,
                    origin: self.origin(name),
                }
            })
            .collect()
    }

    /// `%ProgramData%\PoisAV`.
    pub fn default_data_dir() -> PathBuf {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("PoisAV")
    }

    /// `%ProgramData%\PoisAV\config.toml`.
    pub fn default_path() -> PathBuf {
        Self::default_data_dir().join("config.toml")
    }

    /// All defaults, with the data folder at `data_dir`.
    pub fn defaults(data_dir: &Path) -> Config {
        Config::resolve(RawConfig::default(), data_dir)
    }

    /// Parses config text. Relative paths are taken relative to `data_dir`.
    pub fn parse(text: &str, data_dir: &Path) -> Result<Config, String> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| e.to_string())?;
        if raw.max_incidents == Some(0) {
            return Err("max_incidents must be at least 1".into());
        }
        if raw.log_max_file_mb == Some(0) || raw.log_max_total_mb == Some(0) {
            return Err("log size limits must be at least 1 MB".into());
        }
        if raw.scan_max_mb == Some(0) {
            return Err("scan_max_mb must be at least 1".into());
        }
        if raw.clamd_port == Some(0) {
            return Err("clamd_port must be a port number, usually 3310".into());
        }
        if raw.snapshots_kept.is_some_and(|n| !(1..=32).contains(&n)) {
            return Err("snapshots_kept must be between 1 and 32".into());
        }
        if let Some(bad) = raw
            .snapshot_drives
            .iter()
            .flatten()
            .find(|d| drive_root(d).is_none())
        {
            return Err(format!(
                "snapshot_drives: {bad:?} is not a drive such as C:"
            ));
        }
        Ok(Config::resolve(raw, data_dir))
    }

    /// Reads `path`; if it doesn't exist, returns the defaults. The data folder is
    /// the file's folder.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let data_dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(Self::default_data_dir);
        match std::fs::read_to_string(path) {
            Ok(text) => Config::parse(&text, &data_dir).map_err(|message| ConfigError::Parse {
                path: path.to_path_buf(),
                message,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::defaults(&data_dir)),
            Err(source) => Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// Every setting's name, as written in `config.toml`.
    pub const SETTINGS: [&'static str; 28] = [
        "registry",
        "vault_dir",
        "evidence_dir",
        "undo_dir",
        "log_dir",
        "allowlist",
        "watch_only",
        "watch_only_days",
        "decoy_folders",
        "extra_allowlist",
        "autostart_cleanup",
        "log_retention_days",
        "log_max_file_mb",
        "log_max_total_mb",
        "report_opens",
        "watch_documents",
        "scan_programs",
        "rules_dir",
        "scan_max_mb",
        "clamd_port",
        "snapshot_hours",
        "snapshots_kept",
        "snapshot_drives",
        "ask_timeout_secs",
        "on_timeout",
        "dedup_window_secs",
        "max_incidents",
        "pipe_name",
    ];

    /// Where `setting` came from.
    pub fn origin(&self, setting: &str) -> Origin {
        self.origins
            .get(setting)
            .copied()
            .unwrap_or(Origin::Default)
    }

    /// Sets an origin (used when policy overrides a value).
    pub fn set_origin(&mut self, setting: &str, origin: Origin) {
        self.origins.insert(setting.to_string(), origin);
    }

    fn resolve(raw: RawConfig, data_dir: &Path) -> Config {
        let mut origins = BTreeMap::new();
        let mut from_file = |name: &str, present: bool| {
            if present {
                origins.insert(name.to_string(), Origin::ConfigFile);
            }
        };
        from_file("registry", raw.registry.is_some());
        from_file("vault_dir", raw.vault_dir.is_some());
        from_file("evidence_dir", raw.evidence_dir.is_some());
        from_file("undo_dir", raw.undo_dir.is_some());
        from_file("log_dir", raw.log_dir.is_some());
        from_file("allowlist", raw.allowlist.is_some());
        from_file("watch_only", raw.watch_only.is_some());
        from_file("watch_only_days", raw.watch_only_days.is_some());
        from_file("decoy_folders", raw.decoy_folders.is_some());
        from_file("extra_allowlist", raw.extra_allowlist.is_some());
        from_file("autostart_cleanup", raw.autostart_cleanup.is_some());
        from_file("log_retention_days", raw.log_retention_days.is_some());
        from_file("log_max_file_mb", raw.log_max_file_mb.is_some());
        from_file("log_max_total_mb", raw.log_max_total_mb.is_some());
        from_file("report_opens", raw.report_opens.is_some());
        from_file("watch_documents", raw.watch_documents.is_some());
        from_file("scan_programs", raw.scan_programs.is_some());
        from_file("rules_dir", raw.rules_dir.is_some());
        from_file("scan_max_mb", raw.scan_max_mb.is_some());
        from_file("clamd_port", raw.clamd_port.is_some());
        from_file("snapshot_hours", raw.snapshot_hours.is_some());
        from_file("snapshots_kept", raw.snapshots_kept.is_some());
        from_file("snapshot_drives", raw.snapshot_drives.is_some());
        from_file("ask_timeout_secs", raw.ask_timeout_secs.is_some());
        from_file("on_timeout", raw.on_timeout.is_some());
        from_file("dedup_window_secs", raw.dedup_window_secs.is_some());
        from_file("max_incidents", raw.max_incidents.is_some());
        from_file("pipe_name", raw.pipe_name.is_some());
        let path = |p: Option<PathBuf>, default: &str| {
            let p = p.unwrap_or_else(|| PathBuf::from(default));
            if p.is_absolute() {
                p
            } else {
                data_dir.join(p)
            }
        };
        Config {
            data_dir: data_dir.to_path_buf(),
            registry: path(raw.registry, "decoys.json"),
            vault_dir: path(raw.vault_dir, "Quarantine"),
            evidence_dir: path(raw.evidence_dir, "Evidence"),
            undo_dir: path(raw.undo_dir, "Undo"),
            log_dir: path(raw.log_dir, "Logs"),
            allowlist: raw.allowlist.map(|p| path(Some(p), "")),
            watch_only: raw.watch_only,
            watch_only_days: raw.watch_only_days.unwrap_or(7),
            decoy_folders: raw.decoy_folders.unwrap_or_default(),
            extra_allowlist: raw.extra_allowlist.map(|p| path(Some(p), "")),
            autostart_cleanup: raw.autostart_cleanup.unwrap_or(true),
            log_retention_days: raw.log_retention_days.unwrap_or(30),
            log_max_file_mb: raw.log_max_file_mb.unwrap_or(10),
            log_max_total_mb: raw.log_max_total_mb.unwrap_or(200),
            report_opens: raw.report_opens.unwrap_or(false),
            watch_documents: raw.watch_documents.unwrap_or(true),
            scan_programs: raw.scan_programs.unwrap_or(true),
            rules_dir: path(raw.rules_dir, "Rules"),
            scan_max_mb: raw.scan_max_mb.unwrap_or(100),
            clamd_port: raw.clamd_port,
            snapshot_hours: raw.snapshot_hours.unwrap_or(6),
            snapshots_kept: raw.snapshots_kept.unwrap_or(4),
            snapshot_drives: raw
                .snapshot_drives
                .unwrap_or_else(|| {
                    vec![std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())]
                })
                .iter()
                .filter_map(|d| drive_root(d))
                .collect(),
            ask_timeout: Duration::from_secs(raw.ask_timeout_secs.unwrap_or(120)),
            on_timeout: match raw.on_timeout {
                Some(OnTimeout::Resume) => TimeoutAction::Resume,
                _ => TimeoutAction::StaySuspended,
            },
            dedup_window: Duration::from_secs(raw.dedup_window_secs.unwrap_or(600)),
            max_incidents: raw.max_incidents.unwrap_or(1000),
            pipe_name: raw.pipe_name.unwrap_or_else(|| DEFAULT_PIPE.to_string()),
            origins,
        }
    }
}

/// `C:\` for `c:`, `C:\` or `C:/`.
fn drive_root(text: &str) -> Option<PathBuf> {
    let mut letters = text.trim().trim_end_matches(['\\', '/']).chars();
    match (letters.next(), letters.next(), letters.next()) {
        (Some(c), Some(':'), None) if c.is_ascii_alphabetic() => {
            Some(PathBuf::from(format!(r"{}:\", c.to_ascii_uppercase())))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> PathBuf {
        PathBuf::from(r"C:\ProgramData\PoisAV")
    }

    #[test]
    fn empty_file_gives_defaults() {
        let c = Config::parse("", &base()).unwrap();
        assert_eq!(c, Config::defaults(&base()));
        assert_eq!(c.registry, base().join("decoys.json"));
        assert_eq!(c.vault_dir, base().join("Quarantine"));
        assert_eq!(c.evidence_dir, base().join("Evidence"));
        assert_eq!(c.watch_only, None, "unset: the first-install trial decides");
        assert_eq!(c.watch_only_days, 7);
        assert!(c.decoy_folders.is_empty());
        assert!(c.autostart_cleanup);
        assert_eq!(c.log_retention_days, 30);
        assert_eq!(c.origin("watch_only_days"), Origin::Default);
        assert!(!c.report_opens);
        assert!(c.watch_documents);
        assert!(c.scan_programs);
        assert_eq!(c.rules_dir, base().join("Rules"));
        assert_eq!((c.scan_max_mb, c.clamd_port), (100, None));
        assert_eq!((c.snapshot_hours, c.snapshots_kept), (6, 4));
        assert_eq!(c.snapshot_drives.len(), 1);
        assert_eq!(c.ask_timeout, Duration::from_secs(120));
        assert_eq!(c.on_timeout, TimeoutAction::StaySuspended);
        assert_eq!(c.dedup_window, Duration::from_secs(600));
        assert_eq!(c.max_incidents, 1000);
        assert_eq!(c.pipe_name, DEFAULT_PIPE);
        assert_eq!(c.allowlist, None);
    }

    #[test]
    fn values_override_defaults() {
        let c = Config::parse(
            r#"
watch_only = true
watch_only_days = 3
decoy_folders = ['C:\Users\Public\Documents']
extra_allowlist = "extra.toml"
autostart_cleanup = false
log_retention_days = 90
report_opens = true
watch_documents = false
scan_programs = false
rules_dir = 'D:\rules'
scan_max_mb = 5
clamd_port = 3310
snapshot_hours = 2
snapshots_kept = 8
snapshot_drives = ['c:', 'D:\']
ask_timeout_secs = 30
on_timeout = "resume"
dedup_window_secs = 5
max_incidents = 10
registry = 'D:\decoys.json'
allowlist = "allow.toml"
pipe_name = '\\.\pipe\PoisAV-test'
"#,
            &base(),
        )
        .unwrap();
        assert_eq!(c.watch_only, Some(true));
        assert_eq!(c.watch_only_days, 3);
        assert_eq!(
            c.decoy_folders,
            vec![PathBuf::from(r"C:\Users\Public\Documents")]
        );
        assert_eq!(c.extra_allowlist, Some(base().join("extra.toml")));
        assert!(!c.autostart_cleanup);
        assert_eq!(c.log_retention_days, 90);
        assert_eq!(c.origin("watch_only"), Origin::ConfigFile);
        assert_eq!(c.origin("log_max_file_mb"), Origin::Default);
        assert!(c.report_opens);
        assert!(!c.watch_documents);
        assert!(!c.scan_programs);
        assert_eq!(c.rules_dir, PathBuf::from(r"D:\rules"));
        assert_eq!((c.scan_max_mb, c.clamd_port), (5, Some(3310)));
        assert_eq!((c.snapshot_hours, c.snapshots_kept), (2, 8));
        assert_eq!(
            c.snapshot_drives,
            [PathBuf::from(r"C:\"), PathBuf::from(r"D:\")]
        );
        assert_eq!(c.ask_timeout, Duration::from_secs(30));
        assert_eq!(c.on_timeout, TimeoutAction::Resume);
        assert_eq!(c.dedup_window, Duration::from_secs(5));
        assert_eq!(c.max_incidents, 10);
        assert_eq!(c.registry, PathBuf::from(r"D:\decoys.json"));
        // Relative paths are inside the data folder.
        assert_eq!(c.allowlist, Some(base().join("allow.toml")));
        assert_eq!(c.pipe_name, r"\\.\pipe\PoisAV-test");
    }

    #[test]
    fn typos_and_bad_values_are_errors() {
        assert!(Config::parse("watch_onyl = true", &base())
            .unwrap_err()
            .contains("watch_onyl"));
        assert!(Config::parse("watch_only = 1", &base()).is_err());
        // There is deliberately no way to kill on timeout.
        assert!(Config::parse(r#"on_timeout = "kill""#, &base()).is_err());
        assert!(Config::parse("max_incidents = 0", &base()).is_err());
        assert!(Config::parse("scan_max_mb = 0", &base()).is_err());
        assert!(Config::parse("clamd_port = 0", &base()).is_err());
        assert!(Config::parse("snapshots_kept = 0", &base()).is_err());
        assert!(Config::parse("snapshot_drives = ['C:\\Users']", &base()).is_err());
    }

    #[test]
    fn missing_file_means_defaults_and_bad_file_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        assert_eq!(Config::load(&path).unwrap(), Config::defaults(dir.path()));
        std::fs::write(&path, "watch_only = true\n").unwrap();
        assert_eq!(Config::load(&path).unwrap().watch_only, Some(true));
        std::fs::write(&path, "watch_only = \n").unwrap();
        let err = Config::load(&path).unwrap_err().to_string();
        assert!(err.contains("config.toml"), "{err}");
    }
}
