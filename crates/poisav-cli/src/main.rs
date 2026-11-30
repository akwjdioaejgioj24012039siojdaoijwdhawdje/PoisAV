//! `poisav`: the administrator command-line tool for PoisAV.
//!
//! This crate is a placeholder. It has no real functionality yet.

fn banner() -> String {
    format!("poisav {} (not yet functional)", env!("CARGO_PKG_VERSION"))
}

fn main() {
    println!("{}", banner());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_names_the_program() {
        assert!(banner().starts_with("poisav "));
    }
}
