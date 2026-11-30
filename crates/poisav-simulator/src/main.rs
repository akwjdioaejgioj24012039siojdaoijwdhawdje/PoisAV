//! Harmless fake ransomware used only to test PoisAV. It never encrypts, deletes or sends real data.
//!
//! This crate is a placeholder. It has no real functionality yet.

fn banner() -> String {
    format!(
        "poisav-simulator {} (test tool only)",
        env!("CARGO_PKG_VERSION")
    )
}

fn main() {
    println!("{}", banner());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_names_the_program() {
        assert!(banner().starts_with("poisav-simulator "));
    }
}
