//! The service's settings, read from `%ProgramData%\PoisAV\config.toml`.
//!
//! Every setting is optional. A missing file means "all defaults", so a fresh
//! install works without one. Unknown keys are an error, so a typo doesn't
//! silently fall back to a default.

use std::path::{Path, PathBuf};
use std::time::Duration;

use poisav_response::TimeoutAction;
use serde::Deserialize;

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
    /// Log what would be done, but never suspend, kill or remove anything.
    pub watch_only: bool,
    /// Also act on plain opens of a decoy (no read or write). Noisy.
    pub report_opens: bool,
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
    report_opens: Option<bool>,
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

impl Config {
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

    fn resolve(raw: RawConfig, data_dir: &Path) -> Config {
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
            watch_only: raw.watch_only.unwrap_or(false),
            report_opens: raw.report_opens.unwrap_or(false),
            ask_timeout: Duration::from_secs(raw.ask_timeout_secs.unwrap_or(120)),
            on_timeout: match raw.on_timeout {
                Some(OnTimeout::Resume) => TimeoutAction::Resume,
                _ => TimeoutAction::StaySuspended,
            },
            dedup_window: Duration::from_secs(raw.dedup_window_secs.unwrap_or(600)),
            max_incidents: raw.max_incidents.unwrap_or(1000),
            pipe_name: raw.pipe_name.unwrap_or_else(|| DEFAULT_PIPE.to_string()),
        }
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
        assert!(!c.watch_only);
        assert!(!c.report_opens);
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
report_opens = true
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
        assert!(c.watch_only);
        assert!(c.report_opens);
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
    }

    #[test]
    fn missing_file_means_defaults_and_bad_file_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        assert_eq!(Config::load(&path).unwrap(), Config::defaults(dir.path()));
        std::fs::write(&path, "watch_only = true\n").unwrap();
        assert!(Config::load(&path).unwrap().watch_only);
        std::fs::write(&path, "watch_only = \n").unwrap();
        let err = Config::load(&path).unwrap_err().to_string();
        assert!(err.contains("config.toml"), "{err}");
    }
}
