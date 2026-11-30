//! Responds to a detection: suspends the process, collects evidence, then kills and quarantines it.
//!
//! This crate is a placeholder. It has no real functionality yet.

/// Returns the name of this crate.
pub fn crate_name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crate_name_matches_package() {
        assert_eq!(crate_name(), "poisav-response");
    }
}
