# Contributing to PoisAV

Thanks for helping. PoisAV is pre-alpha, so expect things to move around.

## Ground rules

- **Never commit real malware samples.** Not even zipped, encrypted or renamed ones. Pull requests that contain them will be closed and the files purged.
- Use only the harmless simulator (`crates/poisav-simulator`) in tests and demos.
- Run real samples only inside an isolated virtual machine with no access to your network or personal files, and never copy them into this repository.

## Before you open a pull request

Run the same checks as CI:

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Design changes

Significant design decisions are recorded in `docs/adr`. If your change reverses or extends one, add a new decision record that explains why.

## License

By contributing, you agree that your contributions are licensed under GPL-3.0-only, the same as the rest of the project.
