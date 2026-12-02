//! The PoisAV Windows service and its admin API.
//!
//! The service ties the parts together. Every decoy access from the ETW sensor
//! goes through the trust engine, the incident dedup layer and the response
//! engine, which hands killed programs to the quarantine vault:
//!
//! ```text
//! ETW sensor --DecoyAccess--> trust engine --decision--> incidents (dedup)
//!     --> response engine (suspend / evidence / resume / kill) --> vault
//! ```
//!
//! Administrators talk to it through the named pipe `\\.\pipe\PoisAV`, which
//! only SYSTEM and Administrators can open ([`pipe`], [`api`]).
//!
//! - [`config`]: `%ProgramData%\PoisAV\config.toml`, with defaults.
//! - [`incidents`]: one incident per process, not per access.
//! - [`pipeline`]: the chain above, over traits so it is tested with fakes.
//! - [`acl`]: locks `%ProgramData%\PoisAV` to SYSTEM and Administrators.
//! - `scm`: install, remove, start and stop the service (Windows).
//! - `host`: runs it all, as a service or with `--console` (Windows).
//!
//! See `docs/service.md`.

pub mod acl;
pub mod api;
pub mod config;
#[cfg(windows)]
pub mod host;
pub mod incidents;
#[cfg(windows)]
pub mod pipe;
pub mod pipeline;
#[cfg(windows)]
pub mod scm;

/// The service's name in the Service Control Manager.
pub const SERVICE_NAME: &str = "PoisAV";
/// The name shown in the Services console.
pub const SERVICE_DISPLAY_NAME: &str = "PoisAV";
/// The description shown in the Services console.
pub const SERVICE_DESCRIPTION: &str =
    "Decoy-file ransomware trap. Watches decoy files and stops programs that tamper with them.";
