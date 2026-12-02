//! Decides whether a process is trusted, based on its code signer and install path.
//!
//! When the sensor reports that a process touched a decoy, the trust engine answers
//! "what should we do about it?". It gathers three facts about the program:
//!
//! 1. **Signature**: is it signed, and by whom? Both embedded Authenticode
//!    signatures and Windows catalog signatures are checked.
//! 2. **Location**: does it live in a protected system folder, or somewhere any
//!    program could have written it?
//! 3. **Allowlist**: does it match a rule that names *both* a signer and a path?
//!
//! The decision table in [`policy`] turns those facts into a [`Decision`] with
//! plain-language reasons. See `docs/trust.md`.

mod allowlist;
mod engine;
mod location;
pub mod policy;
mod signature;
#[cfg(windows)]
mod win_signature;

pub use allowlist::{Allowlist, AllowlistError, Rule, DEFAULT_ALLOWLIST};
pub use engine::{Evaluation, TrustEngine};
pub use location::{LocationClass, Locations};
pub use policy::{decide, Access, Decision, Facts, Verdict};
pub use signature::{SignatureSource, SignatureStatus, SignatureVerifier};
#[cfg(windows)]
pub use win_signature::WindowsVerifier;

/// An engine set up for this machine: Windows signature checks, the built-in
/// allowlist (or `allowlist`), and folders from the environment.
#[cfg(windows)]
pub fn system_engine(allowlist: Option<Allowlist>) -> TrustEngine<WindowsVerifier> {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    TrustEngine::new(
        WindowsVerifier,
        allowlist.unwrap_or_else(Allowlist::default_rules),
        Locations::from_env(),
        &std::path::Path::new(&system_root).join("explorer.exe"),
    )
}
