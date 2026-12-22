//! Policy from `HKLM\SOFTWARE\Policies\PoisAV`, and the first-install
//! watch-only trial.
//!
//! Group Policy and Intune write machine policy under `SOFTWARE\Policies`.
//! Values there override `config.toml`, which overrides the defaults:
//!
//! | Value | Type | Config key it overrides |
//! |---|---|---|
//! | `WatchOnly` | DWORD 0/1 | `watch_only` |
//! | `WatchOnlyDays` | DWORD | `watch_only_days` |
//! | `DecoyFolders` | REG_MULTI_SZ | `decoy_folders` |
//! | `ExtraAllowlist` | REG_SZ (file path) | `extra_allowlist` |
//! | `DisableAutostartCleanup` | DWORD 0/1 | `autostart_cleanup` (inverted) |
//! | `LogRetentionDays` | DWORD | `log_retention_days` |
//! | `ScanPrograms` | DWORD 0/1 | `scan_programs` |
//! | `ClamdPort` | DWORD (0: ClamAV not used) | `clamd_port` |
//! | `SnapshotHours` | DWORD (0: no snapshots) | `snapshot_hours` |
//!
//! Reading the policy is done through [`PolicySource`], so precedence is
//! tested with [`MapPolicy`] instead of the real registry.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{Config, Origin};

/// The policy key under `HKEY_LOCAL_MACHINE`.
pub const POLICY_KEY: &str = r"SOFTWARE\Policies\PoisAV";

const DAY_MS: u64 = 86_400_000;

/// A typed policy value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyValue {
    /// REG_DWORD.
    Dword(u32),
    /// REG_SZ or REG_EXPAND_SZ (expanded).
    String(String),
    /// REG_MULTI_SZ.
    MultiString(Vec<String>),
}

/// Somewhere policy values come from.
pub trait PolicySource {
    /// The value called `name`, if set.
    fn get(&self, name: &str) -> Option<PolicyValue>;
}

/// Policy values in memory, for tests (and for "no policy").
#[derive(Debug, Clone, Default)]
pub struct MapPolicy(pub BTreeMap<String, PolicyValue>);

impl MapPolicy {
    /// Adds a value.
    pub fn with(mut self, name: &str, value: PolicyValue) -> Self {
        self.0.insert(name.to_string(), value);
        self
    }
}

impl PolicySource for MapPolicy {
    fn get(&self, name: &str) -> Option<PolicyValue> {
        self.0.get(name).cloned()
    }
}

/// Applies policy over `config`. Values of the wrong type are ignored and
/// reported in the returned warnings.
pub fn apply(config: &mut Config, policy: &dyn PolicySource) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut dword = |name: &str| match policy.get(name) {
        Some(PolicyValue::Dword(v)) => Some(v),
        Some(other) => {
            warnings.push(format!(
                "policy {name} should be a DWORD, found {other:?}; ignored"
            ));
            None
        }
        None => None,
    };
    let watch_only = dword("WatchOnly");
    let watch_only_days = dword("WatchOnlyDays");
    let disable_cleanup = dword("DisableAutostartCleanup");
    let retention = dword("LogRetentionDays");
    let scan_programs = dword("ScanPrograms");
    let clamd_port = dword("ClamdPort");
    let snapshot_hours = dword("SnapshotHours");
    if let Some(v) = watch_only {
        config.watch_only = Some(v != 0);
        config.set_origin("watch_only", Origin::Policy);
    }
    if let Some(v) = watch_only_days {
        config.watch_only_days = v;
        config.set_origin("watch_only_days", Origin::Policy);
    }
    if let Some(v) = disable_cleanup {
        config.autostart_cleanup = v == 0;
        config.set_origin("autostart_cleanup", Origin::Policy);
    }
    if let Some(v) = retention {
        config.log_retention_days = v;
        config.set_origin("log_retention_days", Origin::Policy);
    }
    if let Some(v) = scan_programs {
        config.scan_programs = v != 0;
        config.set_origin("scan_programs", Origin::Policy);
    }
    if let Some(v) = snapshot_hours {
        config.snapshot_hours = v;
        config.set_origin("snapshot_hours", Origin::Policy);
    }
    match clamd_port.map(u16::try_from) {
        Some(Ok(port)) => {
            config.clamd_port = (port != 0).then_some(port);
            config.set_origin("clamd_port", Origin::Policy);
        }
        Some(Err(_)) => warnings.push("policy ClamdPort is not a port number; ignored".into()),
        None => {}
    }
    match policy.get("DecoyFolders") {
        Some(PolicyValue::MultiString(folders)) => {
            config.decoy_folders = folders
                .into_iter()
                .map(|f| f.trim().to_string())
                .filter(|f| !f.is_empty())
                .map(PathBuf::from)
                .collect();
            config.set_origin("decoy_folders", Origin::Policy);
        }
        Some(other) => warnings.push(format!(
            "policy DecoyFolders should be REG_MULTI_SZ, found {other:?}; ignored"
        )),
        None => {}
    }
    match policy.get("ExtraAllowlist") {
        Some(PolicyValue::String(path)) if !path.trim().is_empty() => {
            config.extra_allowlist = Some(PathBuf::from(path.trim()));
            config.set_origin("extra_allowlist", Origin::Policy);
        }
        Some(PolicyValue::String(_)) => {}
        Some(other) => warnings.push(format!(
            "policy ExtraAllowlist should be a string, found {other:?}; ignored"
        )),
        None => {}
    }
    warnings
}

/// When PoisAV was installed, kept in `%ProgramData%\PoisAV\state.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallState {
    /// Installation time (Unix ms): the start of the watch-only trial.
    pub installed_unix_ms: u64,
}

impl InstallState {
    /// Stands in for an installation date that can't be read. It lies far in the
    /// past, so the trial counts as over and protection is on.
    pub const UNKNOWN: InstallState = InstallState {
        installed_unix_ms: 0,
    };

    /// The file's path in a data folder.
    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("state.json")
    }

    /// Reads the state, or records `now` as the installation time if there is
    /// none yet. A file that exists but can't be read is an error and is left
    /// alone: treating it as a new installation would restart the watch-only
    /// trial, and so switch protection off. Use [`UNKNOWN`](Self::UNKNOWN) then.
    pub fn load_or_create(data_dir: &Path, now: u64) -> std::io::Result<InstallState> {
        let path = Self::path(data_dir);
        match std::fs::read_to_string(&path) {
            Ok(text) => return serde_json::from_str(&text).map_err(std::io::Error::other),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let state = InstallState {
            installed_unix_ms: now,
        };
        std::fs::create_dir_all(data_dir)?;
        // Via a temporary file, so a crash never leaves half a file.
        let tmp = path.with_extension("json.tmp");
        std::fs::write(
            &tmp,
            serde_json::to_vec_pretty(&state).map_err(std::io::Error::other)?,
        )?;
        std::fs::rename(&tmp, &path)?;
        Ok(state)
    }
}

/// Whether watch-only mode is on now, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchOnlyState {
    /// On or off.
    pub on: bool,
    /// Why, in plain words.
    pub reason: String,
    /// Which setting decided it, and where that came from.
    pub origin: Origin,
    /// While the trial runs: when it ends (Unix ms).
    pub trial_ends_unix_ms: Option<u64>,
}

impl WatchOnlyState {
    /// Days left in the trial at `now`, if one is running.
    pub fn days_left(&self, now: u64) -> Option<f64> {
        self.trial_ends_unix_ms
            .filter(|_| self.on)
            .map(|end| end.saturating_sub(now) as f64 / DAY_MS as f64)
    }
}

/// Works out watch-only mode: a forced setting (policy or config file) wins;
/// otherwise it is on during the trial that starts at installation.
pub fn watch_only_state(config: &Config, installed_unix_ms: u64, now: u64) -> WatchOnlyState {
    if let Some(on) = config.watch_only {
        let origin = config.origin("watch_only");
        return WatchOnlyState {
            on,
            reason: format!("WatchOnly is set to {} by {origin}", if on { 1 } else { 0 }),
            origin,
            trial_ends_unix_ms: None,
        };
    }
    let origin = config.origin("watch_only_days");
    let days = config.watch_only_days;
    if days == 0 {
        return WatchOnlyState {
            on: false,
            reason: format!("no watch-only trial (WatchOnlyDays = 0, from {origin})"),
            origin,
            trial_ends_unix_ms: None,
        };
    }
    let ends = installed_unix_ms.saturating_add(u64::from(days) * DAY_MS);
    let on = now < ends;
    WatchOnlyState {
        on,
        reason: if on {
            format!("first-install trial: watch-only for {days} days after installation ({origin})")
        } else {
            format!("the {days}-day first-install watch-only trial has ended ({origin})")
        },
        origin,
        trial_ends_unix_ms: Some(ends),
    }
}

/// What the service should do about watch-only mode on this tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchOnlyUpdate {
    /// The state as settings and the trial decide it.
    pub state: WatchOnlyState,
    /// Switch the pipeline to this, if it differs from what it is now.
    pub switch_to: Option<bool>,
    /// The trial just ended: report event 1002.
    pub trial_ended: bool,
}

/// Decides watch-only mode at the clock's time. `current` is the pipeline's
/// mode now; `overridden` is set when an administrator used `poisav
/// watch-only`, which wins until the service restarts.
pub fn watch_only_update(
    config: &Config,
    installed_unix_ms: u64,
    clock: &dyn crate::clock::Clock,
    current: bool,
    overridden: bool,
) -> WatchOnlyUpdate {
    let state = watch_only_state(config, installed_unix_ms, clock.now_ms());
    let switch_to = (!overridden && current != state.on).then_some(state.on);
    let trial_ended = switch_to == Some(false) && state.trial_ends_unix_ms.is_some();
    WatchOnlyUpdate {
        state,
        switch_to,
        trial_ended,
    }
}

#[cfg(windows)]
pub use win::RegistryPolicy;

#[cfg(windows)]
mod win {
    use windows::core::HSTRING;
    use windows::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ,
        REG_VALUE_TYPE, RRF_RT_ANY, RRF_SUBKEY_WOW6464KEY,
    };

    use super::{PolicySource, PolicyValue, POLICY_KEY};

    /// The real policy key, read from the 64-bit registry view. Reading needs no
    /// administrator rights.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct RegistryPolicy;

    impl PolicySource for RegistryPolicy {
        fn get(&self, name: &str) -> Option<PolicyValue> {
            let key = HSTRING::from(POLICY_KEY);
            let value = HSTRING::from(name);
            let mut kind = REG_VALUE_TYPE::default();
            let mut size = 0u32;
            let flags = RRF_RT_ANY | RRF_SUBKEY_WOW6464KEY;
            let err = unsafe {
                RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    &key,
                    &value,
                    flags,
                    Some(&mut kind),
                    None,
                    Some(&mut size),
                )
            };
            if err.is_err() || size == 0 {
                return None;
            }
            let mut buf = vec![0u8; size as usize];
            let err = unsafe {
                RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    &key,
                    &value,
                    flags,
                    Some(&mut kind),
                    Some(buf.as_mut_ptr().cast()),
                    Some(&mut size),
                )
            };
            if err.is_err() {
                return None;
            }
            buf.truncate(size as usize);
            let wide: Vec<u16> = buf
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            match kind {
                REG_DWORD if buf.len() >= 4 => Some(PolicyValue::Dword(u32::from_le_bytes([
                    buf[0], buf[1], buf[2], buf[3],
                ]))),
                REG_SZ | REG_EXPAND_SZ => {
                    let s = String::from_utf16_lossy(&wide);
                    Some(PolicyValue::String(s.trim_end_matches('\0').to_string()))
                }
                REG_MULTI_SZ => Some(PolicyValue::MultiString(
                    String::from_utf16_lossy(&wide)
                        .split('\0')
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect(),
                )),
                _ => None,
            }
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
    fn policy_beats_config_file_beats_default() {
        let mut c = Config::parse(
            "watch_only = false\nwatch_only_days = 3\nlog_retention_days = 10\n",
            &base(),
        )
        .unwrap();
        let policy = MapPolicy::default()
            .with("WatchOnly", PolicyValue::Dword(1))
            .with("DisableAutostartCleanup", PolicyValue::Dword(1))
            .with(
                "DecoyFolders",
                PolicyValue::MultiString(vec![r"D:\Shares\Finance".into(), "  ".into()]),
            )
            .with(
                "ExtraAllowlist",
                PolicyValue::String(r"\\srv\poisav\allow.toml".into()),
            );
        assert!(apply(&mut c, &policy).is_empty());

        // Policy.
        assert_eq!(c.watch_only, Some(true));
        assert_eq!(c.origin("watch_only"), Origin::Policy);
        assert!(!c.autostart_cleanup);
        assert_eq!(c.origin("autostart_cleanup"), Origin::Policy);
        assert_eq!(c.decoy_folders, vec![PathBuf::from(r"D:\Shares\Finance")]);
        assert_eq!(
            c.extra_allowlist,
            Some(PathBuf::from(r"\\srv\poisav\allow.toml"))
        );
        // Config file, where policy is silent.
        assert_eq!(c.watch_only_days, 3);
        assert_eq!(c.origin("watch_only_days"), Origin::ConfigFile);
        assert_eq!(c.log_retention_days, 10);
        // Default, where both are silent.
        assert_eq!(c.log_max_file_mb, 10);
        assert_eq!(c.origin("log_max_file_mb"), Origin::Default);
    }

    #[test]
    fn policy_can_also_switch_things_back_on_or_off() {
        let mut c =
            Config::parse("watch_only = true\nautostart_cleanup = false\n", &base()).unwrap();
        apply(
            &mut c,
            &MapPolicy::default()
                .with("WatchOnly", PolicyValue::Dword(0))
                .with("DisableAutostartCleanup", PolicyValue::Dword(0))
                .with("LogRetentionDays", PolicyValue::Dword(365)),
        );
        assert_eq!(c.watch_only, Some(false));
        assert!(c.autostart_cleanup);
        assert_eq!(c.log_retention_days, 365);
    }

    #[test]
    fn no_policy_changes_nothing() {
        let before = Config::parse("watch_only_days = 3\n", &base()).unwrap();
        let mut after = before.clone();
        assert!(apply(&mut after, &MapPolicy::default()).is_empty());
        assert_eq!(before, after);
    }

    #[test]
    fn wrong_types_are_ignored_with_a_warning() {
        let mut c = Config::defaults(&base());
        let w = apply(
            &mut c,
            &MapPolicy::default()
                .with("WatchOnly", PolicyValue::String("yes".into()))
                .with("DecoyFolders", PolicyValue::String(r"C:\x".into())),
        );
        assert_eq!(w.len(), 2, "{w:?}");
        assert_eq!(c.watch_only, None);
        assert!(c.decoy_folders.is_empty());
    }

    const INSTALLED: u64 = 1_796_169_600_000;

    #[test]
    fn trial_is_on_for_seven_days_then_off() {
        let c = Config::defaults(&base());
        let s = watch_only_state(&c, INSTALLED, INSTALLED);
        assert!(s.on);
        assert_eq!(s.origin, Origin::Default);
        assert_eq!(s.days_left(INSTALLED), Some(7.0));
        let s = watch_only_state(&c, INSTALLED, INSTALLED + 6 * DAY_MS + DAY_MS / 2);
        assert!(s.on);
        assert_eq!(s.days_left(INSTALLED + 6 * DAY_MS + DAY_MS / 2), Some(0.5));
        let s = watch_only_state(&c, INSTALLED, INSTALLED + 7 * DAY_MS);
        assert!(!s.on);
        assert!(s.reason.contains("ended"));
        assert_eq!(s.days_left(INSTALLED + 7 * DAY_MS), None);
    }

    #[test]
    fn trial_length_comes_from_policy_and_zero_means_none() {
        let mut c = Config::defaults(&base());
        apply(
            &mut c,
            &MapPolicy::default().with("WatchOnlyDays", PolicyValue::Dword(14)),
        );
        let s = watch_only_state(&c, INSTALLED, INSTALLED + 10 * DAY_MS);
        assert!(s.on);
        assert_eq!(s.origin, Origin::Policy);
        c.watch_only_days = 0;
        assert!(!watch_only_state(&c, INSTALLED, INSTALLED).on);
    }

    #[test]
    fn a_forced_setting_ignores_the_trial() {
        let mut c = Config::defaults(&base());
        c.watch_only = Some(false);
        assert!(!watch_only_state(&c, INSTALLED, INSTALLED).on);
        c.watch_only = Some(true);
        let s = watch_only_state(&c, INSTALLED, INSTALLED + 100 * DAY_MS);
        assert!(s.on);
        assert_eq!(s.trial_ends_unix_ms, None);
    }

    #[test]
    fn the_trial_switches_itself_off_once_with_a_fake_clock() {
        use crate::clock::{Clock, FakeClock};
        let c = Config::defaults(&base());
        let clock = FakeClock::new(INSTALLED);
        let mut mode = true; // the service starts in watch-only during the trial
        let mut ended = 0;
        // Tick every hour for ten days, like the service loop (only faster).
        for _ in 0..240 {
            let u = watch_only_update(&c, INSTALLED, &clock, mode, false);
            if let Some(m) = u.switch_to {
                mode = m;
            }
            if u.trial_ended {
                ended += 1;
                assert_eq!(clock.now_ms(), INSTALLED + 7 * DAY_MS);
            }
            clock.advance(DAY_MS / 24);
        }
        assert!(!mode);
        assert_eq!(ended, 1, "event 1002 exactly once");
    }

    #[test]
    fn an_admin_override_wins_over_the_trial() {
        use crate::clock::FakeClock;
        let c = Config::defaults(&base());
        let clock = FakeClock::new(INSTALLED + 8 * DAY_MS);
        // An admin switched watch-only back on after the trial ended.
        let u = watch_only_update(&c, INSTALLED, &clock, true, true);
        assert_eq!(u.switch_to, None);
        assert!(!u.trial_ended);
    }

    #[test]
    fn install_state_is_created_once() {
        let dir = tempfile::tempdir().unwrap();
        let first = InstallState::load_or_create(dir.path(), 5).unwrap();
        let again = InstallState::load_or_create(dir.path(), 999).unwrap();
        assert_eq!(first.installed_unix_ms, 5);
        assert_eq!(again, first);
    }

    #[test]
    fn a_damaged_install_state_does_not_restart_the_trial() {
        let dir = tempfile::tempdir().unwrap();
        let path = InstallState::path(dir.path());
        for damaged in ["", "{\"installed_unix"] {
            std::fs::write(&path, damaged).unwrap();
            assert!(InstallState::load_or_create(dir.path(), 999).is_err());
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                damaged,
                "left as it was"
            );
        }
    }

    #[test]
    fn an_unknown_install_date_means_the_trial_is_over() {
        let c = Config::defaults(&base());
        let s = watch_only_state(&c, InstallState::UNKNOWN.installed_unix_ms, INSTALLED);
        assert!(!s.on);
    }

    #[cfg(windows)]
    #[test]
    fn reading_the_real_policy_key_needs_no_admin() {
        // On a machine without PoisAV policy this is simply None.
        let _ = RegistryPolicy.get("WatchOnly");
        assert_eq!(RegistryPolicy.get("NoSuchValueEver-7f3a"), None);
    }
}
