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
//! - [`scanning`]: checks programs against known malware in the background.
//! - [`pipeline`]: the chain above, over traits so it is tested with fakes.
//! - [`acl`]: locks `%ProgramData%\PoisAV` to SYSTEM and Administrators.
//! - `scm`: install, remove, start and stop the service (Windows).
//! - `host`: runs it all, as a service or with `--console` (Windows).
//!
//! See `docs/service.md`.

pub mod acl;
pub mod api;
pub mod clock;
pub mod config;
pub mod damage;
pub mod events;
#[cfg(windows)]
pub mod host;
pub mod incidents;
pub mod jsonlog;
#[cfg(windows)]
pub mod pipe;
pub mod pipeline;
pub mod policy;
pub mod scanning;
#[cfg(windows)]
pub mod scm;
pub mod snapshots;

/// The service's name in the Service Control Manager.
pub const SERVICE_NAME: &str = "PoisAV";
/// The name shown in the Services console.
pub const SERVICE_DISPLAY_NAME: &str = "PoisAV";
/// The description shown in the Services console.
pub const SERVICE_DESCRIPTION: &str =
    "Decoy-file ransomware trap. Watches decoy files and stops programs that tamper with them.";

/// `YYYY-MM-DD HH:MM:SS.mmmZ`.
pub fn format_utc(t: std::time::SystemTime) -> String {
    let d = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let (days, secs) = ((d.as_secs() / 86_400) as i64, d.as_secs() % 86_400);
    // Civil date from days since 1970 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}.{:03}Z",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60,
        d.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn formats_dates() {
        assert_eq!(format_utc(UNIX_EPOCH), "1970-01-01 00:00:00.000Z");
        // 2026-12-02 09:02:03.045 UTC
        let t = UNIX_EPOCH + Duration::from_millis(1_796_202_123_045);
        assert_eq!(format_utc(t), "2026-12-02 09:02:03.045Z");
        // Leap day.
        let t = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(format_utc(t), "2000-02-29 00:00:00.000Z");
    }
}
