//! Plants decoy (bait) files and keeps track of where they are.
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
        assert_eq!(crate_name(), "poisav-decoys");
    }
}
