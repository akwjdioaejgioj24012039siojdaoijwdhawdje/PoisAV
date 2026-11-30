//! Plants decoy (bait) files and keeps track of where they are.
//!
//! Decoys are fake but believable files, such as `passwords.txt` or
//! `bank_accounts.csv`, that no legitimate program has a reason to open. Each one
//! carries a unique canary token and is recorded in a JSON registry with its hash,
//! so PoisAV can tell when one is read, changed or deleted.
//!
//! See `docs/decoys.md` for the design.

mod error;
mod manager;
mod platform;
mod registry;
mod sync_guard;
mod templates;

pub use error::{DecoyError, Result};
pub use manager::{
    DecoyManager, DecoyStatus, PlantOutcome, RemoveReport, RotateReport, VerifyEntry,
};
pub use platform::user_target_folders;
pub use registry::{DecoyRecord, Registry, REGISTRY_VERSION};
pub use sync_guard::{SkipReason, SyncGuard};
pub use templates::DecoyKind;
