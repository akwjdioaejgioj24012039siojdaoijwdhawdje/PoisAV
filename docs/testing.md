# Testing

PoisAV has three kinds of tests:

| Kind | Runs | Needs admin | Command |
|---|---|---|---|
| Unit and integration tests, with fakes | every push (CI job `check`) | no | `cargo test --workspace` |
| Real-Windows tests that work as a normal user (pipes, folder permissions, Event Log writes, registry reads) | every push, with the above | no | `cargo test --workspace` |
| **End-to-end tests**: the whole service against the simulator | every push (CI job `e2e`), and by hand in a test VM | **yes** | see below |

Tests that need admin are marked `#[ignore]`, so `cargo test --workspace` skips them on a normal prompt.

## The simulator

`poisav-simulator` (crate `crates/poisav-simulator`) is a **harmless** fake ransomware and data thief. It contains no real malicious capability:

- It refuses to run unless `--target` names a folder that contains an empty marker file called `.poisav-test-folder`.
- It refuses Windows, Program Files, ProgramData, drive roots, `C:\Users`, profile folders, Public, OneDrive, and Documents, Desktop, Pictures, Downloads, Music and Videos themselves, including any folder that *contains* one of those. A test folder *inside* Documents is fine.
- It only touches plain files directly in the target folder. It ignores subfolders, links and shortcuts, and files over 64 MiB. It refuses folders with more than 10,000 files.
- It has no network code, doesn't copy itself, doesn't start with Windows, doesn't touch shadow copies, and doesn't ask for admin rights.
- "Encryption" is an XOR with a fixed key written in its source. `--undo` restores every file byte for byte. The original file is only deleted after the scrambled copy is completely written, so stopping it at any moment loses nothing.

```
poisav-simulator --target <DIR> --mode steal   [--delay-ms N]   read every file (bytes discarded)
poisav-simulator --target <DIR> --mode encrypt [--delay-ms N]   scramble every file, leave a note
poisav-simulator --target <DIR> --mode slow    [--interval-secs N]  one file every N s (default 5)
poisav-simulator --target <DIR> --undo                           put everything back
```

It works through the files in name order and prints each step as `<unix ms> <verb> <bytes> <path>` (verbs: `read`, `lock`, `note`, `restore`). Scrambled files are renamed to `<name>.poisav-locked` and start with the header `POISAV-SIMULATOR-1`. The note is `POISAV-SIMULATOR-README.txt`.

## What the end-to-end tests check

`crates/poisav-service/tests/e2e.rs` runs `host::run`, the same code `poisav-service --console` runs. That means the real ETW sensor, trust engine, response engine, vault and logs. Everything it creates goes in a fresh temporary folder:

- a data folder with its own config (`watch_only = false`, a private pipe name);
- a test folder with the marker, 60 ordinary files (`Report 000.docx` …) and five decoys, which the service plants itself through `decoy_folders`;
- an "attacker" folder holding a copy of the simulator. It is unsigned and user-writable, like real malware, so the trust engine's decision is **kill**.

| Test | What it does | Passes when |
|---|---|---|
| `e2e_steal_is_stopped_within_a_second` | runs `--mode steal --delay-ms 50` | the simulator doesn't finish; events 2000, 2100, 2101, 2103 and 2105 are all logged; there is exactly one incident; 2105 says quarantine succeeded and the exe is gone from disk; the simulator did nothing more than 1,000 ms after touching its first decoy |
| `e2e_encrypt_is_stopped_within_a_second` | runs `--mode encrypt --delay-ms 50`, then `--undo` once the pipeline has stopped | the same, and after the undo every ordinary file is byte-for-byte as it was |
| `e2e_encrypt_without_decoys_is_frozen` | runs `--mode encrypt --delay-ms 50` in a folder with no decoys | event 2102 within 30 s; the simulator changes nothing more afterwards; fewer than half the files are lost; after the undo every file is as it was |
| `e2e_copying_and_zipping_documents_is_left_alone` | copies, zips and renames 60 documents with PowerShell | no event 2000, 2001 or 2100 |
| `e2e_known_malware_is_stopped_and_quarantined` | starts a harmless program, then lists its hash as malware; later another program renames a second copy to `.exe` | event 2200; the running copy is killed and quarantined; the second one is quarantined too; a harmless program next to it stays |
| `e2e_scrambled_files_are_recovered_from_a_snapshot` | waits for the service's snapshot, runs `--mode encrypt` until it is frozen, then puts files back | every ordinary file is byte-for-byte as it was, without `--undo`; the snapshot is deleted again |
| `e2e_normal_activity_is_not_treated_as_an_attack` | lists the folder with `dir` and PowerShell (including the Shell namespace Explorer uses), reads each decoy's attributes with `attrib`, runs a Microsoft Defender custom scan (`MpCmdRun -Scan -ScanType 3 -File <dir>`, if Defender is installed), and checks the decoys are marked not-content-indexed so Windows Search skips them | no event 2101–2105 or 4000, and any incident is only *warn* or *ignore* |

Each attack test prints a metrics line:

```
E2E METRIC mode=encrypt ordinary_files=60 ordinary_files_touched=<n> ordinary_files_scrambled=<n> files_before_first_decoy=<n> detect_ms=<ms> kill_done_ms=<ms> kept_going_ms=<ms> delay_ms=50
```

- `ordinary_files_touched`: ordinary files the simulator started on before it was stopped. **This is the "files lost before the kill" figure.**
- `ordinary_files_scrambled`: of those, how many were actually scrambled (encrypt only).
- `files_before_first_decoy`: how many files it got through before reaching a decoy. Decoy names usually sort to the start of a folder, so this is usually 0. A decoy that sorts to the end (`zz_…`) shows what happens when it isn't.
- `detect_ms`: time from the first decoy access to PoisAV logging it (event 2000).
- `kill_done_ms`: time to the kill being logged (2103). Evidence (hashing the exe) is collected while the process is frozen, before this.
- `kept_going_ms`: how long the simulator kept working after its first decoy, measured from its own output. It is precise to within one `delay_ms`.

The CI job copies these lines into the run's summary page.

## Running the end-to-end tests in the test VM

Use a virtual machine or a spare computer with nothing important on it. The tests only touch their own temporary folder, but they do run a real ransomware trap with administrator rights.

1. **Install Git:** download it from <https://git-scm.com/download/win> and accept the defaults.
2. **Install Rust:** download `rustup-init.exe` from <https://rustup.rs> and accept the defaults. It offers to install the Visual Studio C++ Build Tools; say yes, since Rust needs them on Windows. Afterwards, open a new PowerShell window and check that `cargo --version` prints a version.
3. **Get the code:**
   ```powershell
   git clone https://github.com/akwjdioaejgioj24012039siojdaoijwdhawdje/PoisAV.git
   ```
   ```powershell
   cd PoisAV
   ```
   Use `git checkout <branch>` if you are testing a branch that isn't merged yet.
4. **Build** (a few minutes the first time):
   ```powershell
   cargo build --release --workspace
   ```
5. **Open an elevated PowerShell:** Start → type "PowerShell" → right-click → *Run as administrator*. Then `cd` to the `PoisAV` folder again.
6. If PoisAV is installed as a service on this machine, stop it (the tests and the service share the ETW session name):
   ```powershell
   .\target\release\poisav.exe service stop
   ```
7. **Run the end-to-end tests:**
   ```powershell
   cargo test --release -p poisav-service --test e2e -- --ignored --nocapture --test-threads=1
   ```

**Good output** ends like this (with your own numbers):

```
E2E METRIC mode=encrypt ordinary_files=60 ordinary_files_touched=0 ...
test e2e_encrypt_is_stopped_within_a_second ... ok
...
E2E METRIC mode=false_positive incidents_opened=0 (all warn or ignore)
test e2e_normal_activity_is_not_treated_as_an_attack ... ok
...
E2E METRIC mode=steal ordinary_files=60 ordinary_files_touched=0 ...
test e2e_steal_is_stopped_within_a_second ... ok

test result: ok. 3 passed; 0 failed; 0 ignored; ...
```

Above those lines you'll also see the service's console log (`sensor started, watching 5 decoys`, the incident, `Killed poisav-simulator.exe …`) and the simulator's own steps.

**If it fails:**

| Message | Meaning |
|---|---|
| `need an elevated (administrator) prompt` | step 5 |
| `the PoisAV service is running` | step 6 |
| `poisav-simulator.exe not found` | step 4 wasn't done with `--release` |
| `the sensor didn't start within 60 s` | ETW couldn't start; the log above says why |
| `the simulator ran to the end` | PoisAV didn't stop it. Check the events line and the log. Microsoft Defender may also have blocked the simulator first, which shows up as an error from the simulator itself |
| `kept working for N ms` | it was stopped, but more slowly than promised; worth reporting with the metrics line |

## Manual demo

The demo uses the installed service against a folder you make (all from an elevated PowerShell in the `PoisAV` folder).

1. Install and start the service, then turn the first-install trial off so it acts straight away:
   ```powershell
   .\target\release\poisav.exe service install
   ```
   ```powershell
   .\target\release\poisav.exe service start
   ```
   ```powershell
   .\target\release\poisav.exe watch-only off
   ```
2. Make a test folder with the marker and some files:
   ```powershell
   New-Item -ItemType Directory C:\PoisAV-Demo; New-Item C:\PoisAV-Demo\.poisav-test-folder; 1..30 | ForEach-Object { Set-Content "C:\PoisAV-Demo\Document $_.txt" "Ordinary file $_" }
   ```
3. Plant decoys there through the service:
   ```powershell
   .\target\release\poisav.exe decoys plant --service --dir C:\PoisAV-Demo
   ```
4. Copy the simulator somewhere ordinary, as a downloaded program would be (the vault removes it when it is killed):
   ```powershell
   Copy-Item .\target\release\poisav-simulator.exe $env:TEMP\
   ```
5. Run it as a **normal user** (a non-elevated window):
   ```powershell
   & $env:TEMP\poisav-simulator.exe --target C:\PoisAV-Demo --mode encrypt --delay-ms 200
   ```
   It prints a few steps and then stops: PoisAV killed it.
6. See what happened:
   ```powershell
   .\target\release\poisav.exe incidents
   ```
   ```powershell
   .\target\release\poisav.exe quarantine list --service
   ```
   Event Viewer → Windows Logs → Application, source PoisAV, shows 2000, 2100, 2101, 2103 and 2105.
7. Clean up: put the files back, then remove the decoys and the folder:
   ```powershell
   .\target\release\poisav-simulator.exe --target C:\PoisAV-Demo --undo
   ```
   ```powershell
   .\target\release\poisav.exe service stop
   ```
   ```powershell
   Remove-Item -Recurse C:\PoisAV-Demo
   ```

Try `--mode steal`, `--mode slow --interval-secs 3`, and `poisav watch-only on` (the simulator then finishes, and event 4000 says what PoisAV would have done; undo afterwards).

## Limits

- The e2e tests can't run on a normal prompt, so a developer without admin rights relies on CI for them.
- Real-time Microsoft Defender may block the simulator itself (it behaves like ransomware on purpose). That would show up as a failed test with a Defender message, not as a PoisAV failure.
- The timings depend on the machine. A busy CI runner is slower than a real PC, which is why the bar is a generous one second.
- The simulator is a stand-in. Real ransomware may run many threads, use memory-mapped files, or start with files outside a decoy's folder. The decoys are planted where it is likely to start, but the tests don't prove it always will.
