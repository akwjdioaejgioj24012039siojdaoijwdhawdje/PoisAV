//! Where a program lives: a protected system folder, or somewhere a normal user can
//! write.
//!
//! Only administrators (and Windows itself) can put files under `C:\Windows` or
//! `C:\Program Files`. Anything elsewhere (Downloads, Temp, AppData, the Desktop, a
//! USB stick) can be written by any program the user runs, including malware. So
//! a binary's location says a lot about whether it's what it claims to be.

use std::fmt;
use std::path::Path;

/// The class of an executable's location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocationClass {
    /// Under a folder only administrators can write to.
    Protected {
        /// Which protected root, e.g. `C:\Windows`.
        root: String,
    },
    /// Somewhere ordinary users (and so malware) can write.
    UserWritable {
        /// Why, in words, e.g. "in the Downloads folder".
        reason: String,
    },
}

impl LocationClass {
    /// True for protected locations.
    pub fn is_protected(&self) -> bool {
        matches!(self, LocationClass::Protected { .. })
    }
}

impl fmt::Display for LocationClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LocationClass::Protected { root } => write!(f, "protected (under {root})"),
            LocationClass::UserWritable { reason } => write!(f, "user-writable ({reason})"),
        }
    }
}

/// Folders under `%SystemRoot%` that ordinary users can still write to. Malware
/// hides here precisely because the parent folder looks trustworthy.
const WRITABLE_UNDER_SYSTEM_ROOT: &[&str] = &[
    r"temp",
    r"tasks",
    r"tracing",
    r"registration\crmlog",
    r"system32\tasks",
    r"system32\spool\drivers\color",
    r"system32\spool\printers",
    r"system32\com\dmp",
    r"system32\fxstmp",
    r"system32\microsoft\crypto\rsa\machinekeys",
    r"syswow64\tasks",
    r"syswow64\com\dmp",
    r"syswow64\fxstmp",
];

/// The facts needed to classify a path. Built from the environment on Windows, or
/// by hand in tests.
#[derive(Debug, Clone, Default)]
pub struct Locations {
    /// (normalized root, display name)
    protected: Vec<(String, String)>,
    /// normalized folders inside protected roots that are nonetheless writable
    writable_exceptions: Vec<String>,
    /// (normalized folder, label) for well-known user folders
    user_folders: Vec<(String, String)>,
    /// normalized drive roots of removable drives, e.g. `e:`
    removable: Vec<String>,
}

impl Locations {
    /// Builds the classifier from explicit values.
    ///
    /// * `system_root`: `%SystemRoot%`, e.g. `C:\Windows`
    /// * `other_protected`: Program Files folders and similar
    /// * `user_folders`: `(folder, label)` pairs such as `(Downloads path, "Downloads")`
    /// * `removable`: drive roots such as `E:`
    pub fn new(
        system_root: &str,
        other_protected: &[&str],
        user_folders: &[(&str, &str)],
        removable: &[&str],
    ) -> Self {
        let sr = normalize(system_root);
        let mut protected = vec![(sr.clone(), system_root.to_string())];
        protected.extend(
            other_protected
                .iter()
                .filter(|p| !p.is_empty())
                .map(|p| (normalize(p), p.to_string())),
        );
        Locations {
            protected,
            writable_exceptions: WRITABLE_UNDER_SYSTEM_ROOT
                .iter()
                .map(|sub| format!("{sr}\\{sub}"))
                .collect(),
            user_folders: user_folders
                .iter()
                .filter(|(p, _)| !p.is_empty())
                .map(|(p, l)| (normalize(p), l.to_string()))
                .collect(),
            removable: removable.iter().map(|d| normalize(d)).collect(),
        }
    }

    /// Reads the folders from environment variables (and, on Windows, which drives
    /// are removable).
    pub fn from_env() -> Self {
        let var = |name: &str| std::env::var(name).unwrap_or_default();
        let system_root = {
            let s = var("SystemRoot");
            if s.is_empty() {
                r"C:\Windows".to_string()
            } else {
                s
            }
        };
        let program_data = var("ProgramData");
        // Defender updates itself into ProgramData. That one subfolder is locked down
        // like Program Files, unlike the rest of ProgramData.
        let defender_platform = if program_data.is_empty() {
            String::new()
        } else {
            format!(r"{program_data}\Microsoft\Windows Defender\Platform")
        };
        let profile = var("USERPROFILE");
        let in_profile = |sub: &str| {
            if profile.is_empty() {
                String::new()
            } else {
                format!(r"{profile}\{sub}")
            }
        };
        let (downloads, desktop, documents) = (
            in_profile("Downloads"),
            in_profile("Desktop"),
            in_profile("Documents"),
        );
        let (temp, tmp, appdata, local) =
            (var("TEMP"), var("TMP"), var("APPDATA"), var("LOCALAPPDATA"));
        let (pf, pf86, pf64) = (
            var("ProgramFiles"),
            var("ProgramFiles(x86)"),
            var("ProgramW6432"),
        );
        let removable = removable_drives();
        let removable: Vec<&str> = removable.iter().map(String::as_str).collect();
        Locations::new(
            &system_root,
            &[&pf, &pf86, &pf64, &defender_platform],
            &[
                (&temp, "the Temp folder"),
                (&tmp, "the Temp folder"),
                (&downloads, "the Downloads folder"),
                (&desktop, "the Desktop"),
                (&documents, "the Documents folder"),
                (&local, "AppData"),
                (&appdata, "AppData"),
            ],
            &removable,
        )
    }

    /// Classifies an executable path.
    pub fn classify(&self, path: &Path) -> LocationClass {
        let p = normalize(&path.to_string_lossy());
        if p.starts_with(r"\\") {
            return writable("on a network share");
        }
        if let Some(drive) = self.removable.iter().find(|d| under(&p, d)) {
            return writable(&format!("on removable drive {}", drive.to_uppercase()));
        }
        if let Some(ex) = self.writable_exceptions.iter().find(|e| under(&p, e)) {
            return writable(&format!(
                "in {ex}, a folder inside Windows that ordinary users can write to"
            ));
        }
        // Check user folders before protected roots: AppData or Temp may be
        // configured somewhere odd, but they're still writable.
        if let Some((_, label)) = self.user_folders.iter().find(|(f, _)| under(&p, f)) {
            return writable(&format!("in {label}"));
        }
        if let Some((_, display)) = self.protected.iter().find(|(r, _)| under(&p, r)) {
            return LocationClass::Protected {
                root: display.clone(),
            };
        }
        writable("not inside a protected system folder")
    }
}

fn writable(reason: &str) -> LocationClass {
    LocationClass::UserWritable {
        reason: reason.to_string(),
    }
}

/// True if `path` is `folder` or inside it (whole components only).
fn under(path: &str, folder: &str) -> bool {
    path == folder
        || (path.starts_with(folder)
            && (folder.ends_with('\\') || path.as_bytes().get(folder.len()) == Some(&b'\\')))
}

/// Lower case, backslashes, no `\\?\` prefix, no trailing backslash.
pub(crate) fn normalize(p: &str) -> String {
    let mut s = p.replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        s = format!(r"\\{rest}");
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s.to_lowercase()
}

#[cfg(windows)]
fn removable_drives() -> Vec<String> {
    use windows::core::HSTRING;
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;
    const DRIVE_REMOVABLE: u32 = 2;
    (b'A'..=b'Z')
        .map(|l| format!("{}:\\", l as char))
        // SAFETY: plain call with a valid NUL-terminated string.
        .filter(|root| unsafe { GetDriveTypeW(&HSTRING::from(root.as_str())) } == DRIVE_REMOVABLE)
        .map(|root| root.trim_end_matches('\\').to_string())
        .collect()
}

#[cfg(not(windows))]
fn removable_drives() -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn locs() -> Locations {
        Locations::new(
            r"C:\Windows",
            &[r"C:\Program Files", r"C:\Program Files (x86)"],
            &[
                (r"C:\Users\pois\Downloads", "the Downloads folder"),
                (r"C:\Users\pois\AppData\Local\Temp", "the Temp folder"),
                (r"C:\Users\pois\AppData\Local", "AppData"),
            ],
            &["E:"],
        )
    }

    fn class(p: &str) -> LocationClass {
        locs().classify(Path::new(p))
    }

    #[test]
    fn system_folders_are_protected() {
        assert!(class(r"C:\Windows\System32\notepad.exe").is_protected());
        assert!(class(r"c:\program files\app\app.exe").is_protected());
        assert!(class(r"\\?\C:\Program Files (x86)\x\y.exe").is_protected());
    }

    #[test]
    fn user_folders_are_writable_with_reason() {
        match class(r"C:\Users\pois\Downloads\setup.exe") {
            LocationClass::UserWritable { reason } => assert!(reason.contains("Downloads")),
            other => panic!("{other:?}"),
        }
        match class(r"C:\Users\pois\AppData\Local\Temp\x.exe") {
            LocationClass::UserWritable { reason } => assert!(reason.contains("Temp")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn writable_holes_inside_windows_are_writable() {
        assert!(!class(r"C:\Windows\Temp\evil.exe").is_protected());
        assert!(!class(r"C:\Windows\System32\spool\drivers\color\x.exe").is_protected());
        // Similar names that are not the hole stay protected.
        assert!(class(r"C:\Windows\Temporary\x.exe").is_protected());
    }

    #[test]
    fn removable_network_and_elsewhere() {
        assert!(
            matches!(class(r"E:\tool.exe"), LocationClass::UserWritable { reason } if reason.contains("removable"))
        );
        assert!(
            matches!(class(r"\\server\share\x.exe"), LocationClass::UserWritable { reason } if reason.contains("network"))
        );
        assert!(!class(r"C:\tools\x.exe").is_protected());
        // A look-alike folder name is not Program Files.
        assert!(!class(r"C:\Program Files Evil\x.exe").is_protected());
    }
}
