//! Responds to a detection: suspends the process tree, collects evidence, then
//! resumes it, waits for the user, or kills it and cleans up.
//!
//! The steps, for one process that touched a decoy:
//!
//! 1. **Safety check.** The kernel, critical Windows processes, PoisAV itself and
//!    the program that started PoisAV are never touched ([`safety`]).
//! 2. **Suspend** the process, then its children ([`tree`]), so nothing more
//!    happens while PoisAV looks.
//! 3. **Collect evidence**: executable, hash, signer, command line, parents, user,
//!    network connections ([`evidence`]).
//! 4. **Apply the decision** from the trust engine: resume (Warn), stay frozen and
//!    ask (SuspendAndAsk), or terminate the tree, remove autostart entries for the
//!    same executable ([`autostart`]) and hand it to quarantine (Kill).
//!
//! Watch-only mode does steps 1 and 3 and logs what steps 2 and 4 would have done.
//! All OS access goes through traits, so the logic is unit-tested with fakes.

pub mod autostart;
pub mod evidence;
mod os;
pub mod quarantine;
mod responder;
pub mod safety;
pub mod tree;
#[cfg(windows)]
mod win;

pub use autostart::{
    AutostartEntry, AutostartLocation, AutostartStore, Hive, RemediationReport, Removal, Undo,
};
pub use evidence::{Evidence, FnTrust, ImageFacts, ImageTrust};
pub use os::{filetime_to_unix_ms, OsError, ProcessEntry, ProcessOps, TcpConnection};
pub use quarantine::{Quarantine, StubQuarantine};
pub use responder::{
    Outcome, Responder, ResponseOptions, ResponseReport, TimeoutAction, UserDecisionRequest,
};
pub use safety::Guard;
#[cfg(windows)]
pub use win::{WindowsAutostarts, WindowsOps};
