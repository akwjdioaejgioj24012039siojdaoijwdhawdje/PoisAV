//! Processes PoisAV must never suspend or kill.

use crate::os::ProcessOps;
use std::path::{Path, PathBuf};

/// Core Windows processes. Suspending or killing any of them freezes or crashes
/// the whole machine (a blue screen, in the case of csrss, wininit and smss).
pub const CRITICAL_PROCESSES: &[&str] = &[
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "lsass.exe",
    "services.exe",
    "smss.exe",
];

/// Decides which processes are off limits.
#[derive(Debug, Clone)]
pub struct Guard {
    own_pid: u32,
    own_parent: Option<u32>,
    system32: PathBuf,
}

impl Guard {
    /// A guard that protects `own_pid` and `own_parent` as well as the system.
    pub fn new(own_pid: u32, own_parent: Option<u32>) -> Self {
        Guard {
            own_pid,
            own_parent,
            system32: default_system32(),
        }
    }

    /// Uses `dir` as the System32 folder (tests use this).
    pub fn with_system32(mut self, dir: impl Into<PathBuf>) -> Self {
        self.system32 = dir.into();
        self
    }

    /// A guard for the current process, looking up its parent in `os`.
    pub fn for_current_process<O: ProcessOps + ?Sized>(os: &O) -> Self {
        let me = std::process::id();
        let parent = os
            .processes()
            .into_iter()
            .find(|p| p.pid == me)
            .map(|p| p.parent_pid);
        Guard::new(me, parent)
    }

    /// `Err(reason)` if `pid` must not be touched. `name` is the executable name from
    /// the process list and `image` its full path, if it could be read.
    ///
    /// A critical name only counts when the image really is in System32: malware can
    /// call itself `csrss.exe` anywhere else. If the path is unknown or can't be
    /// placed, a critical name is refused anyway, to be safe.
    pub fn check(&self, pid: u32, name: &str, image: Option<&Path>) -> Result<(), String> {
        if pid == 0 || pid == 4 {
            return Err(format!(
                "process {pid} is the Windows kernel and can't be suspended or stopped"
            ));
        }
        if pid == self.own_pid {
            return Err(format!("process {pid} is PoisAV itself"));
        }
        if Some(pid) == self.own_parent {
            return Err(format!("process {pid} started PoisAV"));
        }
        let image_name = image
            .and_then(|p| p.to_str())
            .and_then(|p| p.rsplit(['\\', '/']).next())
            .unwrap_or("");
        if !is_critical_name(name) && !is_critical_name(image_name) {
            return Ok(());
        }
        // Only a path that is clearly somewhere other than System32 lets it through.
        if !matches!(image.map(|p| self.place(p)), Some(Place::Elsewhere)) {
            return Err(format!(
                "{name} (process {pid}) is a critical Windows process; stopping it would crash the computer"
            ));
        }
        Ok(())
    }

    /// Where `image` is relative to System32.
    fn place(&self, image: &Path) -> Place {
        let (Some(img), Some(sys)) = (normalize(image), normalize(&self.system32)) else {
            return Place::Unknown;
        };
        match img.rsplit_once('\\') {
            Some((dir, file)) if !file.is_empty() && dir == sys => Place::System32,
            _ => Place::Elsewhere,
        }
    }
}

enum Place {
    System32,
    Elsewhere,
    Unknown,
}

fn is_critical_name(name: &str) -> bool {
    CRITICAL_PROCESSES.contains(&name.to_ascii_lowercase().as_str())
}

/// A lower-case `x:\a\b` path, or `None` if `path` is not a plain absolute
/// drive path (device paths, relative paths, `.` or `..` components).
fn normalize(path: &Path) -> Option<String> {
    let s = path.to_str()?.replace('/', "\\");
    let s = s
        .strip_prefix(r"\\?\")
        .or_else(|| s.strip_prefix(r"\??\"))
        .unwrap_or(&s);
    let b = s.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    let mut parts = vec![s[..2].to_ascii_lowercase()];
    for part in s[3..].split('\\').filter(|p| !p.is_empty()) {
        if part == "." || part == ".." {
            return None;
        }
        parts.push(part.to_lowercase());
    }
    Some(parts.join("\\"))
}

/// The real System32 folder, from Windows itself: the `SystemRoot` variable
/// can be changed by whoever starts PoisAV.
#[cfg(windows)]
fn default_system32() -> PathBuf {
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buf = [0u16; 260];
    // SAFETY: the buffer length is passed with the slice.
    let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if n == 0 || n >= buf.len() {
        return PathBuf::from(r"C:\Windows\System32");
    }
    PathBuf::from(String::from_utf16_lossy(&buf[..n]))
}

#[cfg(not(windows))]
fn default_system32() -> PathBuf {
    PathBuf::from(r"C:\Windows\System32")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn refuses_kernel_self_parent_and_critical() {
        let g = Guard::new(100, Some(50));
        for (pid, name) in [
            (0, "Idle"),
            (4, "System"),
            (100, "poisav.exe"),
            (50, "cmd.exe"),
            (700, "LSASS.EXE"),
            (701, "csrss.exe"),
            (702, "wininit.exe"),
            (703, "winlogon.exe"),
            (704, "services.exe"),
            (705, "smss.exe"),
        ] {
            assert!(g.check(pid, name, None).is_err(), "{pid} {name}");
        }
        assert!(g.check(800, "evil.exe", None).is_ok());
    }

    const SYS32: &str = r"C:\Windows\System32";

    #[test]
    fn fake_critical_name_outside_system32_is_not_refused() {
        let g = Guard::new(100, Some(50)).with_system32(SYS32);
        for img in [
            r"C:\Users\x\Downloads\csrss.exe",
            r"C:\Users\x\AppData\Local\Temp\LSASS.EXE",
            r"D:\Windows\System32\csrss.exe",
            r"C:\Windows\System32\sub\csrss.exe",
            r"C:\Windows\SysWOW64\csrss.exe",
        ] {
            assert!(
                g.check(700, "csrss.exe", Some(Path::new(img))).is_ok(),
                "{img} should not be treated as critical"
            );
        }
    }

    #[test]
    fn real_system32_image_is_refused() {
        let g = Guard::new(100, Some(50)).with_system32(SYS32);
        for img in [
            r"C:\Windows\System32\csrss.exe",
            r"c:\windows\system32\LSASS.EXE",
            r"\\?\C:\Windows\System32\services.exe",
            r"\??\C:\Windows\System32\smss.exe",
            r"C:\Windows\System32\\winlogon.exe",
        ] {
            assert!(g.check(700, "x", Some(Path::new(img))).is_err(), "{img}");
        }
    }

    #[test]
    fn critical_name_with_unknown_or_odd_image_is_refused() {
        let g = Guard::new(100, Some(50)).with_system32(SYS32);
        assert!(g.check(700, "csrss.exe", None).is_err());
        for img in [
            r"\Device\HarddiskVolume3\Windows\System32\csrss.exe",
            r"C:\Users\x\..\..\Windows\System32\csrss.exe",
            r"relative\csrss.exe",
        ] {
            assert!(
                g.check(700, "csrss.exe", Some(Path::new(img))).is_err(),
                "{img} can't be placed, so stay safe"
            );
        }
        assert!(g.check(700, "evil.exe", None).is_ok());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    #[test]
    fn system32_comes_from_windows_not_the_environment() {
        let real = super::default_system32();
        let saved = std::env::var_os("SystemRoot");
        // A planted SystemRoot must not move the protected folder.
        std::env::set_var("SystemRoot", r"C:\Users\x\AppData\evil");
        let after = super::default_system32();
        if let Some(v) = saved {
            std::env::set_var("SystemRoot", v);
        }
        assert_eq!(after, real);
        assert!(real.join("csrss.exe").exists(), "{}", real.display());
    }
}
