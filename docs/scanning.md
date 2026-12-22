# Checking programs against known malware

The decoys and the damaged-document check notice what a program *does*. This third detector looks at what a program *is*: it compares programs and scripts with malware that others have already identified.

It is on by default (`scan_programs = true` in `config.toml`). Microsoft Defender keeps running next to it and knows far more malware, so this is a second opinion, useful above all for your own hash lists and rules.

## What it compares with

| Engine | Knows | How sure |
|---|---|---|
| Hash lists | SHA-256 of files known to be malware | **Exact**: byte for byte that file |
| YARA rules | patterns inside files, run by [YARA-X](https://github.com/VirusTotal/yara-x) (BSD-3-Clause) | **Suspicious**, or **Known** if the rule asks for it |
| ClamAV, optional | ClamAV's own database | **Known**; **Suspicious** for names starting with `PUA.` or `Heuristics.` |

Built in are the hash of the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) and four YARA rules of PoisAV's own (`crates/poisav-scan/rules/poisav.yar`). They describe behaviour, such as a program that deletes backups and switches recovery off. They only report.

### Your own lists and rules

Put files in `%ProgramData%\PoisAV\Rules` (administrators only). Changes are picked up within 30 seconds, and running programs are then checked again.

- `*.sha256`, `*.txt`: one SHA-256 per line, optionally followed by a name. Lines starting with `#` are skipped. The SHA-256 [exports of MalwareBazaar](https://bazaar.abuse.ch/export/) can be dropped in as they are; abuse.ch allows not-for-profit use, and companies may need a paid subscription.
- `*.yar`, `*.yara`: YARA rules. A match is only reported. To have matching files quarantined, give the rule this metadata:
  ```
  meta:
      poisav_action = "quarantine"
  ```
  `include` is switched off, and only the `pe`, `lnk`, `hash` and `math` modules are available.
- `allowed.sha256`: files that are accepted whatever the engines say.

A file with mistakes doesn't stop the others. `poisav status` and event 3002 name the problem.

### ClamAV

ClamAV stays a separate program that you install and update yourself. PoisAV contains none of its code and doesn't ship its database.

1. Install ClamAV for Windows from [clamav.net](https://www.clamav.net/downloads) into Program Files, and set up `freshclam` so its database stays current.
2. In `clamd.conf`, set `TCPSocket 3310` and `TCPAddr 127.0.0.1`, and run `clamd` as a service. It needs several hundred MB of memory.
3. In PoisAV's `config.toml`, set `clamd_port = 3310` and restart PoisAV.

`poisav status` shows ClamAV's version, and says so if its database is more than three days old. PoisAV sends files only to `127.0.0.1`. Any program can listen on a free port, and one posing as clamd could have harmless files quarantined, so before sending anything the service checks that the connection ends at a `clamd.exe` that is in a protected folder and runs as a Windows service.

Files over clamd's `StreamMaxLength` are refused by ClamAV. The other engines still check them.

## When a file is checked

`crates/poisav-sensor-etw/src/programs.rs` picks these out of the events the file sensor already receives:

- programs and scripts (`.exe`, `.scr`, `.bat`, `.ps1`, `.js`, `.msi`, `.lnk` and similar) that are created, changed, renamed or opened. Starting a program opens it.
- libraries (`.dll` and similar) and any file in a Downloads folder, when they are created, changed or renamed
- running programs, when the service starts and when the rules change

Opens don't count in Windows and Program Files, because ordinary users can't change those. `WinSxS` and a few other folders that Windows Update rewrites are left out.

A changed file is read 0.3 seconds after its last change, so that it is complete. Three background threads do the reading (`crates/poisav-service/src/scanning.rs`), so a slow file can't hold up the decoy trap.

Results are remembered by SHA-256, never by name or date. A file that is only opened, with the same size and date as before, isn't read again; one that was written to always is.

## What happens

| Finding | In a protected folder | Validly signed | Otherwise |
|---|---|---|---|
| Exact | report | quarantine | quarantine |
| Known | report | freeze when it runs, and ask | quarantine |
| Suspicious | report | report | report |

- **Quarantine** first stops the program if it is running, with its child processes, as for a decoy (evidence, autostart cleanup, one incident per process). A file that is in use is tried again for a few seconds. The vault checks that the file still has the SHA-256 that was scanned, so one swapped in the meantime isn't taken.
- **Protected folders** (Windows, Program Files) are never touched, because removing the wrong file there can break the PC.
- **Watch-only mode**, including the first-install trial, reports and does nothing. When it ends, everything reported meanwhile is scanned again and acted on.

Events: 2200 `malware_found`, 2201 `suspicious_file`, then the usual 2100 to 2105. See [logging.md](logging.md).

### If it was wrong

`poisav quarantine --service restore <ID>` puts the file back and adds it to `allowed.sha256`, so it isn't taken again. The decoys and the damaged-document check still apply to it.

## By hand

```
poisav scan C:\Users\me\Downloads
```

This works without the service, only reports, and exits with 1 if something was found. `--rules` uses another rules folder and `--clamd-port 3310` adds ClamAV. Without administrator rights the default rules folder can't be read, and only the built-in rules are used.

For each finding, and in `poisav quarantine list`, PoisAV prints a link to the file's page on VirusTotal. PoisAV never opens it. Whoever does sends VirusTotal the hash, not the file.

The installed `poisav.exe` may read decoys, or scanning a folder that has some would get it stopped. A copy of it elsewhere, such as one you built yourself, is treated like any other program: use `poisav scan` on folders with decoys only from the installed one.

## Privacy

Nothing leaves the computer: no file, no hash, no name. VirusTotal's free API is not used because its terms forbid antivirus products, and there are no other online lookups.

## Limits

- **It doesn't block.** PoisAV isn't a driver, so it can't hold a program back until it is checked. Malware runs for a moment before it is stopped.
- **Only known malware.** One changed byte gives a file a new hash, and YARA and ClamAV can be avoided too. The decoys are there for what nobody knows yet.
- **Scripts.** A script file is quarantined, but the interpreter already running it (such as `powershell.exe`) isn't stopped.
- **Large files.** The engines look at the first 100 MB (`scan_max_mb`). The hash covers all of it.
- **Inside archives** only ClamAV looks.
- **Hard links.** A file changed through a second name that doesn't look like a program, with its size and date kept, isn't read again when it is opened.
- **False alarms** of the built-in rules have not been measured yet, which is why they only report.

## Tests

`crates/poisav-scan/tests/scanner.rs` covers the engines, with a fake clamd. The client was also tried by hand against ClamAV 1.5.5 with a harmless test signature. Unit tests cover the queue, the choice of files and the table above; pipeline tests cover each outcome. In CI, `e2e_known_malware_is_stopped_and_quarantined` lists a harmless program as malware while it runs, expects it to be stopped, and then expects a second copy to be taken when it arrives. No real malware is used.
