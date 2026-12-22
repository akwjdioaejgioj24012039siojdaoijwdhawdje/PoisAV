# PoisAV

A free, open-source security layer for Windows that runs alongside Microsoft Defender.

> **Status: pre-alpha. Not ready for use.** Nothing here protects a computer yet. Don't install it on a machine you depend on.

## Progress

- [x] Workspace skeleton and CI
- [x] Decoy manager: plants and tracks bait files (developer commands only, see [docs/decoys.md](docs/decoys.md))
- [x] File-access sensor (ETW): reports reads, writes, renames and deletes of decoys (`poisav watch`, needs admin; see [docs/sensor.md](docs/sensor.md))
- [x] Trust engine: signer, install location, allowlist and decision table (`poisav trust check`, see [docs/trust.md](docs/trust.md))
- [x] Response engine: suspend the process tree, evidence, kill, autostart cleanup (`poisav respond`, see [docs/response.md](docs/response.md))
- [x] Quarantine vault: AES-256-GCM encrypted, DPAPI-protected key, restore and delete (`poisav quarantine`, see [docs/vault.md](docs/vault.md))
- [x] Windows service and admin CLI: runs the whole chain as LocalSystem, one incident per process, admin-only pipe API (`poisav service`, `status`, `incidents`, `decide`; see [docs/service.md](docs/service.md))
- [x] Logging and policy: Event Log source with fixed event IDs, rotated JSON logs, Group Policy (ADMX) settings and a 7-day watch-only trial after install (see [docs/logging.md](docs/logging.md), [docs/policy.md](docs/policy.md))
- [x] Simulator and end-to-end tests: harmless fake ransomware (steal, encrypt, slow, undo) and admin-only tests of the whole chain, also run in CI (see [docs/testing.md](docs/testing.md))
- [x] Installer: an MSI that sets up the service, locks down its data folder and takes the watch-only trial length and decoy folders as properties (see [docs/installer.md](docs/installer.md))
- [x] Damaged-document detection: freezes a program that scrambles many ordinary files, even if it never touches a decoy (see [docs/document-damage.md](docs/document-damage.md))
- [x] Known-malware scanning: hash lists, YARA rules and optionally ClamAV, all on the PC itself (`poisav scan`, see [docs/scanning.md](docs/scanning.md))
- [x] File recovery: regular Windows snapshots, and `poisav recover` puts damaged documents back from them (see [docs/recovery.md](docs/recovery.md))
- [ ] Reports, notifications

## What it will do

- **Decoy files.** PoisAV plants bait files that no legitimate program has any reason to touch. When something reads, encrypts or copies them, that's a strong sign of ransomware or a data thief.
- **Stop the offender.** It suspends the offending process right away, saves evidence, then kills it and moves it into an encrypted quarantine.
- **Plain-language reports.** It says what happened, what was stopped and what to do next, without jargon.
- **Enterprise deployment.** An MSI installer and Group Policy templates for rolling it out across many machines.

## What it is not

PoisAV **does not replace Microsoft Defender.** It doesn't register itself as the system antivirus, so Defender stays on and keeps doing its job. PoisAV adds another layer on top.

## Building

You need the stable Rust toolchain on Windows. `rust-toolchain.toml` selects it for you, with `rustfmt` and `clippy`.

```
cargo build
cargo test
```

To try the decoy manager on a throwaway folder (not your real Documents). The folder has to exist first:

```
mkdir C:\Temp\decoy-test
cargo run -p poisav-cli -- decoys plant --dir C:\Temp\decoy-test --count 5
cargo run -p poisav-cli -- decoys verify
cargo run -p poisav-cli -- decoys remove
```

## Repository layout

- `crates/poisav-core`: what documents look like, shared by the detectors and recovery
- `crates/poisav-decoys`: plants decoy files and keeps track of them
- `crates/poisav-sensor-etw`: file-access sensor built on Event Tracing for Windows
- `crates/poisav-trust`: trust checks based on code signer and install path
- `crates/poisav-response`: suspends, collects evidence, kills and quarantines
- `crates/poisav-vault`: encrypted quarantine
- `crates/poisav-scan`: recognises known malware (hash lists, YARA-X, ClamAV client)
- `crates/poisav-recovery`: takes snapshots and puts damaged documents back
- `crates/poisav-service`: the Windows service: pipeline, incident dedup, admin pipe API
- `crates/poisav-cli`: the `poisav` admin command-line tool
- `crates/poisav-simulator`: harmless fake ransomware, for tests only. It runs only in a folder marked with `.poisav-test-folder` and `--undo` reverses it ([docs/testing.md](docs/testing.md))
- `packaging`: the MSI source (`wix`), its build script and the Group Policy templates (`admx`)
- `docs/adr`: architecture decision records
- `.github/workflows`: continuous integration

## License

PoisAV is licensed under the GNU General Public License, version 3 only (GPL-3.0-only). See [LICENSE](LICENSE).
