//! Processes PoisAV must never suspend or kill.

use crate::os::ProcessOps;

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
}

impl Guard {
    /// A guard that protects `own_pid` and `own_parent` as well as the system.
    pub fn new(own_pid: u32, own_parent: Option<u32>) -> Self {
        Guard {
            own_pid,
            own_parent,
        }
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

    /// `Err(reason)` if `pid` (whose executable is called `name`) must not be touched.
    pub fn check(&self, pid: u32, name: &str) -> Result<(), String> {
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
        let lower = name.to_ascii_lowercase();
        if CRITICAL_PROCESSES.contains(&lower.as_str()) {
            return Err(format!(
                "{name} (process {pid}) is a critical Windows process; stopping it would crash the computer"
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            assert!(g.check(pid, name).is_err(), "{pid} {name}");
        }
        assert!(g.check(800, "evil.exe").is_ok());
    }
}
