//! Autostart entries: the places Windows looks for programs to start by itself.
//!
//! After killing a process, PoisAV removes every autostart entry that would start
//! the *same executable* again. Each removal records what is needed to undo it.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// A registry hive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Hive {
    /// HKEY_CURRENT_USER.
    CurrentUser,
    /// HKEY_LOCAL_MACHINE.
    LocalMachine,
}

/// Where an autostart entry lives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutostartLocation {
    /// A value under a `Run` or `RunOnce` key.
    RegistryValue {
        /// HKCU or HKLM.
        hive: Hive,
        /// True for the 32-bit view of HKLM (`WOW6432Node`).
        wow64_32: bool,
        /// Key path below the hive.
        key: String,
        /// Value name.
        value: String,
    },
    /// A file (often a shortcut) in a Startup folder.
    StartupFile {
        /// The file.
        path: PathBuf,
    },
    /// A scheduled task with an "start a program" action.
    ScheduledTask {
        /// Full task path, e.g. `\Updater`.
        path: String,
    },
    /// A Windows service.
    Service {
        /// Service key name.
        name: String,
    },
}

impl std::fmt::Display for AutostartLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AutostartLocation::RegistryValue {
                hive,
                wow64_32,
                key,
                value,
            } => {
                let h = match hive {
                    Hive::CurrentUser => "HKCU",
                    Hive::LocalMachine => "HKLM",
                };
                let view = if *wow64_32 { " (32-bit view)" } else { "" };
                write!(f, "registry {h}\\{key} value \"{value}\"{view}")
            }
            AutostartLocation::StartupFile { path } => {
                write!(f, "Startup folder file {}", path.display())
            }
            AutostartLocation::ScheduledTask { path } => write!(f, "scheduled task {path}"),
            AutostartLocation::Service { name } => write!(f, "service {name}"),
        }
    }
}

/// One autostart entry and the command it runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutostartEntry {
    /// Where it is.
    pub location: AutostartLocation,
    /// The command line (or, for a shortcut, its target).
    pub command: String,
}

/// What is needed to put a removed entry back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Undo {
    /// Re-create the registry value.
    RegistryValue {
        /// HKCU or HKLM.
        hive: Hive,
        /// 32-bit view.
        wow64_32: bool,
        /// Key path.
        key: String,
        /// Value name.
        value: String,
        /// Registry value type (REG_SZ = 1, REG_EXPAND_SZ = 2).
        kind: u32,
        /// Raw data.
        data: Vec<u8>,
    },
    /// Move the file back.
    StartupFile {
        /// Where it was.
        original: PathBuf,
        /// Where PoisAV moved it.
        moved_to: PathBuf,
    },
    /// Re-register the task from its saved definition.
    ScheduledTask {
        /// Full task path.
        path: String,
        /// The task definition XML.
        xml: String,
    },
    /// Restore the service's start type (the service was disabled, not deleted).
    Service {
        /// Service key name.
        name: String,
        /// The previous `Start` value.
        previous_start: u32,
    },
}

/// A completed removal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Removal {
    /// What was removed.
    pub entry: AutostartEntry,
    /// How to undo it.
    pub undo: Undo,
}

/// Reads, removes and restores autostart entries. [`crate::WindowsAutostarts`] is
/// the real implementation.
pub trait AutostartStore {
    /// Every entry that could be read. Locations that can't be read are skipped.
    fn entries(&self) -> Vec<AutostartEntry>;
    /// Removes one entry. Implementations must refuse if the entry changed since
    /// it was listed.
    fn remove(&self, entry: &AutostartEntry) -> Result<Undo, String>;
    /// Puts a removed entry back.
    fn restore(&self, undo: &Undo) -> Result<(), String>;
}

/// The executable an autostart command would run, normalised for comparison, or
/// `None` if it can't be told.
///
/// Handles quoted paths (`"C:\Program Files\x\a.exe" -arg`), unquoted paths with
/// spaces that end in `.exe`, `%VARIABLES%`, and the `\??\` and `\SystemRoot\`
/// prefixes found in service paths.
pub fn command_target(command: &str, env: impl Fn(&str) -> Option<String>) -> Option<String> {
    let expanded = expand_env(command.trim(), &env);
    let s = expanded.trim();
    let path = if let Some(rest) = s.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").to_string()
    } else {
        let lower = s.to_ascii_lowercase();
        let mut end = None;
        let mut from = 0;
        while let Some(i) = lower[from..].find(".exe") {
            let stop = from + i + 4;
            if stop == s.len() || s[stop..].starts_with(char::is_whitespace) {
                end = Some(stop);
                break;
            }
            from = stop;
        }
        match end {
            Some(stop) => s[..stop].to_string(),
            None => s.split_whitespace().next().unwrap_or("").to_string(),
        }
    };
    if path.is_empty() {
        return None;
    }
    let mut p = path.replace('/', "\\");
    if let Some(rest) = p.strip_prefix(r"\??\") {
        p = rest.to_string();
    }
    let lower = p.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
        let root = env("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        p = format!(r"{root}\{}", &p[p.len() - rest.len()..]);
    } else if lower.starts_with(r"system32\") {
        let root = env("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        p = format!(r"{root}\{p}");
    }
    Some(normalize(&p))
}

/// True if `command` would run exactly `image`.
pub fn runs_image(command: &str, image: &Path, env: impl Fn(&str) -> Option<String>) -> bool {
    command_target(command, env).is_some_and(|t| t == normalize(&image.to_string_lossy()))
}

fn normalize(p: &str) -> String {
    let mut s = p.replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    s.to_lowercase()
}

fn expand_env(s: &str, env: &impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match env(name) {
                    Some(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// The outcome of cleaning up autostarts for one executable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationReport {
    /// Entries removed, with undo information.
    pub removed: Vec<Removal>,
    /// Entries that matched but couldn't be removed, with the reason.
    pub failed: Vec<(AutostartEntry, String)>,
    /// In watch-only mode: entries that would have been removed.
    pub would_remove: Vec<AutostartEntry>,
}

/// Removes every entry that runs exactly `image`. Entries that merely mention it,
/// or run a different file with the same name, are left alone. With `dry_run`,
/// nothing is removed and matches go to `would_remove`.
pub fn remediate<A: AutostartStore + ?Sized>(
    store: &A,
    image: &Path,
    dry_run: bool,
    env: impl Fn(&str) -> Option<String>,
) -> RemediationReport {
    let mut report = RemediationReport::default();
    for entry in store.entries() {
        if !runs_image(&entry.command, image, &env) {
            continue;
        }
        if dry_run {
            report.would_remove.push(entry);
            continue;
        }
        match store.remove(&entry) {
            Ok(undo) => report.removed.push(Removal { entry, undo }),
            Err(e) => report.failed.push((entry, e)),
        }
    }
    report
}

#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    pub struct FakeStore {
        pub entries: RefCell<Vec<AutostartEntry>>,
        pub fail: RefCell<Vec<String>>,
    }

    impl FakeStore {
        pub fn run_key(&self, value: &str, command: &str) {
            self.entries.borrow_mut().push(AutostartEntry {
                location: AutostartLocation::RegistryValue {
                    hive: Hive::CurrentUser,
                    wow64_32: false,
                    key: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
                    value: value.into(),
                },
                command: command.into(),
            });
        }
    }

    impl AutostartStore for FakeStore {
        fn entries(&self) -> Vec<AutostartEntry> {
            self.entries.borrow().clone()
        }
        fn remove(&self, entry: &AutostartEntry) -> Result<Undo, String> {
            if self.fail.borrow().contains(&entry.command) {
                return Err("access denied".into());
            }
            self.entries.borrow_mut().retain(|e| e != entry);
            Ok(Undo::RegistryValue {
                hive: Hive::CurrentUser,
                wow64_32: false,
                key: "k".into(),
                value: "v".into(),
                kind: 1,
                data: entry.command.as_bytes().to_vec(),
            })
        }
        fn restore(&self, _undo: &Undo) -> Result<(), String> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeStore;
    use super::*;

    fn env(name: &str) -> Option<String> {
        match name {
            "SystemRoot" => Some(r"C:\Windows".into()),
            "APPDATA" => Some(r"C:\Users\x\AppData\Roaming".into()),
            _ => None,
        }
    }

    #[test]
    fn parses_command_targets() {
        let t = |c: &str| command_target(c, env);
        assert_eq!(
            t(r#""C:\Program Files\App\app.exe" --start"#).as_deref(),
            Some(r"c:\program files\app\app.exe")
        );
        assert_eq!(
            t(r"C:\Program Files\App\app.exe --start").as_deref(),
            Some(r"c:\program files\app\app.exe")
        );
        assert_eq!(
            t(r"%APPDATA%\evil\run.exe").as_deref(),
            Some(r"c:\users\x\appdata\roaming\evil\run.exe")
        );
        assert_eq!(
            t(r"\??\C:\drivers\x.sys").as_deref(),
            Some(r"c:\drivers\x.sys")
        );
        assert_eq!(
            t(r"\SystemRoot\System32\drivers\a.sys").as_deref(),
            Some(r"c:\windows\system32\drivers\a.sys")
        );
        assert_eq!(
            t(r"system32\svchost.exe -k netsvcs").as_deref(),
            Some(r"c:\windows\system32\svchost.exe")
        );
        // ".exe" inside a folder name isn't the end of the path.
        assert_eq!(
            t(r"C:\tools.exed\a.exe /x").as_deref(),
            Some(r"c:\tools.exed\a.exe")
        );
        assert_eq!(t("   "), None);
    }

    #[test]
    fn removes_only_exact_image_matches() {
        let store = FakeStore::default();
        let image = Path::new(r"C:\Users\x\AppData\Roaming\evil\run.exe");
        store.run_key("Evil", r#""%APPDATA%\evil\run.exe" /silent"#);
        store.run_key("Evil2", r"C:\USERS\X\APPDATA\ROAMING\EVIL\RUN.EXE");
        store.run_key("SameName", r"C:\Program Files\Good\run.exe");
        store.run_key(
            "Mentions",
            r#"cmd /c "C:\Users\x\AppData\Roaming\evil\run.exe""#,
        );
        store.run_key("Longer", r"C:\Users\x\AppData\Roaming\evil\run.exe.bak");

        let dry = remediate(&store, image, true, env);
        assert_eq!(dry.would_remove.len(), 2);
        assert!(dry.removed.is_empty());
        assert_eq!(store.entries().len(), 5);

        let r = remediate(&store, image, false, env);
        assert_eq!(r.removed.len(), 2);
        let left: Vec<String> = store
            .entries()
            .iter()
            .map(|e| match &e.location {
                AutostartLocation::RegistryValue { value, .. } => value.clone(),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(left, vec!["SameName", "Mentions", "Longer"]);
    }

    #[test]
    fn records_failures() {
        let store = FakeStore::default();
        let image = Path::new(r"C:\x\a.exe");
        store.run_key("A", r"C:\x\a.exe");
        store.fail.borrow_mut().push(r"C:\x\a.exe".into());
        let r = remediate(&store, image, false, env);
        assert!(r.removed.is_empty());
        assert_eq!(r.failed.len(), 1);
    }
}
