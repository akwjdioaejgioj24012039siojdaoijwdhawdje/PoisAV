//! The operating-system calls the response engine needs, behind a trait so the
//! logic can be tested with a fake.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// One row of a process snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    /// Process id.
    pub pid: u32,
    /// The pid of the process that started it. The parent may have exited, and its
    /// pid may since have been reused by an unrelated process.
    pub parent_pid: u32,
    /// Executable file name, e.g. `notepad.exe`.
    pub name: String,
}

/// A TCP connection or listening socket owned by a process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpConnection {
    /// Local address and port.
    pub local: String,
    /// Remote address and port (`0.0.0.0:0` or `[::]:0` when listening).
    pub remote: String,
    /// Connection state, e.g. `ESTABLISHED` or `LISTEN`.
    pub state: String,
}

/// Why an operation on a process failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OsError {
    /// The process has exited.
    #[error("process {0} no longer exists")]
    Gone(u32),
    /// Windows refused (protected, elevated or another user's process).
    #[error("access to process {0} was denied")]
    AccessDenied(u32),
    /// Anything else.
    #[error("{0}")]
    Other(String),
}

/// Process operations. [`crate::WindowsOps`] is the real implementation.
pub trait ProcessOps {
    /// Every running process.
    fn processes(&self) -> Vec<ProcessEntry>;
    /// When the process started, in 100 ns ticks since 1601 (a Windows FILETIME).
    fn creation_time(&self, pid: u32) -> Option<u64>;
    /// Full path of the process's executable.
    fn image_path(&self, pid: u32) -> Option<PathBuf>;
    /// Freezes every thread of the process.
    fn suspend(&self, pid: u32) -> Result<(), OsError>;
    /// Undoes one [`ProcessOps::suspend`].
    fn resume(&self, pid: u32) -> Result<(), OsError>;
    /// Ends the process and waits briefly for it to go.
    fn terminate(&self, pid: u32) -> Result<(), OsError>;
    /// True while the process exists.
    fn is_running(&self, pid: u32) -> bool;
    /// The command line it was started with.
    fn command_line(&self, pid: u32) -> Option<String>;
    /// The account it runs as, `DOMAIN\user`.
    fn user(&self, pid: u32) -> Option<String>;
    /// The Windows session it runs in.
    fn session_id(&self, pid: u32) -> Option<u32>;
    /// TCP connections it owns.
    fn tcp_connections(&self, pid: u32) -> Vec<TcpConnection>;
}

/// Converts FILETIME ticks to milliseconds since 1970.
pub fn filetime_to_unix_ms(ticks: u64) -> Option<u64> {
    const EPOCH_DIFF_TICKS: u64 = 116_444_736_000_000_000;
    ticks.checked_sub(EPOCH_DIFF_TICKS).map(|t| t / 10_000)
}

#[cfg(test)]
pub(crate) mod fake {
    //! A scripted process table for unit tests.
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    #[derive(Debug, Clone)]
    pub struct FakeProcess {
        pub parent: u32,
        pub name: String,
        pub created: u64,
        pub image: Option<PathBuf>,
        pub suspended: u32,
        pub alive: bool,
        pub deny: bool,
    }

    /// Records every call in `calls`.
    #[derive(Default)]
    pub struct FakeOs {
        pub procs: RefCell<BTreeMap<u32, FakeProcess>>,
        pub calls: RefCell<Vec<String>>,
    }

    impl FakeOs {
        pub fn add(&self, pid: u32, parent: u32, name: &str, created: u64) -> &Self {
            self.procs.borrow_mut().insert(
                pid,
                FakeProcess {
                    parent,
                    name: name.into(),
                    created,
                    image: Some(PathBuf::from(format!(r"C:\Users\x\Downloads\{name}"))),
                    suspended: 0,
                    alive: true,
                    deny: false,
                },
            );
            self
        }
        pub fn set_image(&self, pid: u32, image: Option<&str>) {
            self.procs.borrow_mut().get_mut(&pid).unwrap().image = image.map(PathBuf::from);
        }
        pub fn deny(&self, pid: u32) {
            self.procs.borrow_mut().get_mut(&pid).unwrap().deny = true;
        }
        pub fn suspended(&self, pid: u32) -> u32 {
            self.procs.borrow()[&pid].suspended
        }
        pub fn alive(&self, pid: u32) -> bool {
            self.procs.borrow()[&pid].alive
        }
        pub fn count(&self, prefix: &str) -> usize {
            self.calls
                .borrow()
                .iter()
                .filter(|c| c.starts_with(prefix))
                .count()
        }
        fn act(
            &self,
            what: &str,
            pid: u32,
            f: impl FnOnce(&mut FakeProcess),
        ) -> Result<(), OsError> {
            self.calls.borrow_mut().push(format!("{what} {pid}"));
            let mut procs = self.procs.borrow_mut();
            let p = procs
                .get_mut(&pid)
                .filter(|p| p.alive)
                .ok_or(OsError::Gone(pid))?;
            if p.deny {
                return Err(OsError::AccessDenied(pid));
            }
            f(p);
            Ok(())
        }
    }

    impl ProcessOps for FakeOs {
        fn processes(&self) -> Vec<ProcessEntry> {
            self.procs
                .borrow()
                .iter()
                .filter(|(_, p)| p.alive)
                .map(|(&pid, p)| ProcessEntry {
                    pid,
                    parent_pid: p.parent,
                    name: p.name.clone(),
                })
                .collect()
        }
        fn creation_time(&self, pid: u32) -> Option<u64> {
            self.procs
                .borrow()
                .get(&pid)
                .filter(|p| p.alive)
                .map(|p| p.created)
        }
        fn image_path(&self, pid: u32) -> Option<PathBuf> {
            self.procs.borrow().get(&pid).and_then(|p| p.image.clone())
        }
        fn suspend(&self, pid: u32) -> Result<(), OsError> {
            self.act("suspend", pid, |p| p.suspended += 1)
        }
        fn resume(&self, pid: u32) -> Result<(), OsError> {
            self.act("resume", pid, |p| {
                p.suspended = p.suspended.saturating_sub(1)
            })
        }
        fn terminate(&self, pid: u32) -> Result<(), OsError> {
            self.act("terminate", pid, |p| p.alive = false)
        }
        fn is_running(&self, pid: u32) -> bool {
            self.procs.borrow().get(&pid).is_some_and(|p| p.alive)
        }
        fn command_line(&self, pid: u32) -> Option<String> {
            self.image_path(pid)
                .map(|p| format!("\"{}\" --encrypt", p.display()))
        }
        fn user(&self, _pid: u32) -> Option<String> {
            Some(r"PC\user".into())
        }
        fn session_id(&self, _pid: u32) -> Option<u32> {
            Some(1)
        }
        fn tcp_connections(&self, _pid: u32) -> Vec<TcpConnection> {
            vec![]
        }
    }
}
