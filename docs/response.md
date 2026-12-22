# Response engine

`crates/poisav-response` acts on a trust decision. Given a process id and a `Decision` from the trust engine, it freezes the process and its children, records evidence, then resumes it, leaves it frozen for the user, or kills it and removes its autostart entries.

A plain-language version is in [explained/05-response-engine.md](explained/05-response-engine.md).

## Pipeline

```
pid + Decision ──► Ignore? ──yes──► log only
                     │
                     ▼
               safety guard ──protected──► Refused (nothing done)
                     │
                     ▼
               watch-only? ──yes──► evidence + "would have" log
                     │
                     ▼
                  Warn? ──yes──► evidence, left running
                     │
                     ▼
   suspend root ─► find children ─► suspend them (repeat until no new ones)
                     │
                     ▼
               capture evidence (JSON)
                     │
                     ├──────────────────────┐
                     ▼                      ▼
               SuspendAndAsk               Kill
              stay frozen, emit       terminate tree (children first)
              UserDecisionRequest     ─► autostart cleanup (exact image)
                                      ─► quarantine (encrypted vault)
```

Everything is recorded in a `ResponseReport`: the outcome, a plain-language step log, the evidence, which pids were suspended and killed, autostart removals with undo data, and any pending user decision.

## Suspending the tree

**Why suspend first.** A suspended process can't encrypt another file, delete a shadow copy or send data, but nothing is lost if it turns out to be innocent: it can be resumed exactly where it stopped. Freezing first gives PoisAV time to look (evidence, trust check, asking the user) without racing the attacker.

**How.** `NtSuspendProcess` (ntdll) suspends every thread of a process in one call. It needs only `PROCESS_SUSPEND_RESUME` access, which a user has for their own non-elevated processes. `NtResumeProcess` undoes it. These are undocumented but have been stable for many Windows versions, and tools such as Process Explorer rely on them. Each call adds one to every thread's suspend count, so a process suspended twice needs two resumes.

**Order.** The root is suspended first, so it can't start new children while they are being listed. Then up to four passes each take a Toolhelp snapshot (`CreateToolhelp32Snapshot`), find descendants of every process suspended so far, and suspend the new ones. A pass that finds nothing new ends the loop.

**Reused pids.** Windows reuses process ids, and a snapshot only records the parent's *pid*, not the parent itself. If the real parent has exited, an unrelated process may now hold that pid. A process is accepted as a child only if it started at or after its supposed parent (`GetProcessTimes` creation time). A child whose start time can't be read is left out, because it can't be verified.

## Evidence

Collected while the tree is frozen, so nothing changes mid-capture. Saved as JSON (`Evidence`, serde).

| Field | Source | Why |
|---|---|---|
| `image` | `QueryFullProcessImageNameW` | Which program it was. |
| `sha256` | file hash (`sha2`) | Identifies the exact file, so it can be looked up (for example on VirusTotal) and recognised later even if renamed. |
| `signature`, `location`, `location_protected` | poisav-trust | Who signed it and whether it lives in a protected folder. |
| `command_line` | `NtQueryInformationProcess(ProcessCommandLineInformation)` | Shows what it was told to do: which folder to encrypt, which script to run. Works on Windows 8.1+ without reading the process's memory. |
| `started_unix_ms` | `GetProcessTimes` | When it started, to line up with the decoy event and other logs. |
| `user`, `session_id` | process token (`TokenUser` + `LookupAccountSidW`), `ProcessIdToSessionId` | Which account ran it. |
| `parents` | snapshot, up to 5 levels | How it got started: email client → Word → PowerShell → payload is a classic chain. Stops at a parent that exited or whose pid was reused. |
| `tree` | from suspension | Every process the response covered. |
| `tcp_connections` | `GetExtendedTcpTable` (IPv4 and IPv6, owner pid) | Where it was sending data, or who was controlling it. |
| `decision`, `reasons` | trust engine | Why PoisAV acted. |
| `notes` | | Anything that couldn't be collected, and why. |

## Applying the decision

| Decision | Action |
|---|---|
| Ignore | Log only. Nothing is suspended or captured. |
| Warn | Capture evidence while it runs. Nothing is suspended: a warned program continues anyway, and it can be Explorer, whose descendants are everything the user has open. |
| SuspendAndAsk | Suspend, capture evidence, leave frozen, emit `UserDecisionRequest { pid, suspended, timeout_secs, on_timeout }`. |
| Kill | Suspend, capture evidence, terminate the tree, then remediate. |

**Timeout.** `ResponseOptions::ask_timeout` defaults to 120 s and `on_timeout` to `StaySuspended`. The only other choice is `Resume`. There is deliberately no "kill after timeout": an unanswered question must never destroy a program the user may have wanted.

**Killing.** `TerminateProcess` on each member, children first, waiting up to 5 s for each to exit. A process counts as killed only once it is confirmed gone. If the root survives (for example, access denied), the outcome is `Failed` and no cleanup runs.

**If suspension fails.** For SuspendAndAsk, the outcome is `Failed`. For Kill, PoisAV still tries to terminate.

## Autostart cleanup

Ransomware often installs itself to start again after a reboot. After a kill, PoisAV looks in:

- **Run and RunOnce** registry keys: HKCU, HKLM (64-bit view) and HKLM's 32-bit view (`WOW6432Node`);
- **Startup folders**: per-user (`%APPDATA%\...\Startup`) and all-users (`%ProgramData%\...\StartUp`); shortcuts are resolved with `IShellLinkW`;
- **Scheduled tasks**, through the Task Scheduler COM API (`ITaskService`), every folder including hidden tasks, "start a program" actions only;
- **Services** (`HKLM\SYSTEM\CurrentControlSet\Services\*\ImagePath`).

**Exact image only.** An entry is removed only if the program it would start is *exactly* the killed executable. The command is parsed (quotes, unquoted paths with spaces ending in `.exe`, `%VARIABLES%`, `\??\` and `\SystemRoot\` prefixes) and the path compared case-insensitively. An entry that only *mentions* the file (`cmd /c "...evil.exe"`), or runs a file with the same name elsewhere, is left alone.

**Not for system programs.** If the killed program lives in a protected folder (for example `C:\Windows\System32\cmd.exe` being misused), cleanup and quarantine are skipped. Autostart entries that run `cmd.exe` belong to Windows or installed software, and the file itself is needed.

**Undoable.** Every removal returns an `Undo` record, kept in the report:

| Location | Removal | Undo |
|---|---|---|
| Registry value | value deleted | type and raw data, re-created by `restore` |
| Startup file | moved to an undo folder (`%LOCALAPPDATA%\PoisAV\undo` from the CLI) | moved back |
| Scheduled task | definition XML saved, task deleted | re-registered from the XML |
| Service | `Start` set to 4 (disabled); not deleted | previous `Start` value restored |

**Checked again before removing.** A registry value or service is only removed if its command still matches what was listed; otherwise it's left alone and reported.

HKLM keys, all-users Startup, most tasks and all services need administrator rights. Without them, those entries are reported under `failed` with the reason.

## Quarantine

Kill hands the executable, and the reason, to a `Quarantine` trait. The real implementation is the encrypted vault in `poisav-vault` (see [vault.md](vault.md)); `StubQuarantine` only records the path, for tests and as a fallback when the vault can't be opened.

## Safety rails

The `Guard` refuses, with a reason:

- pid 0 and 4 (the kernel);
- `csrss.exe`, `wininit.exe`, `winlogon.exe`, `lsass.exe`, `services.exe`, `smss.exe`, but only when the executable really is `%SystemRoot%\System32\<name>`: stopping any of these crashes or locks up Windows;
- PoisAV's own process, and the process that started it.

The guard applies to the target *and* to every process found in its tree, so a critical process listed under a malicious parent (parent pids can be spoofed) is skipped, not suspended. The name alone is not enough: malware saved as `Downloads\csrss.exe` is stopped like any other process. If the name is critical but the full path can't be read, or isn't a plain drive path (a device path, `..`), the guard refuses anyway, to be safe.

**Watch-only mode** (`ResponseOptions::watch_only`) never suspends, resumes, kills or removes anything. It still captures evidence (read-only) and logs what each step would have done, including which autostart entries would be removed.

## Testing

- **Unit tests** (22) use a fake process table (`FakeOs`) and a fake autostart store. They cover every decision, watch-only for each decision, the guard, protected children, a pid that has exited, access denied, kill order, the system-binary rule, pid reuse in the tree and in the parent chain, the 5-level cap, command parsing and exact-match removal.
- **Windows integration tests** (`tests/windows_response.rs`, no admin needed):
  - Spawns `cmd → cmd → busy loop`, checks its CPU time rises, applies SuspendAndAsk, checks every tree member is suspended and CPU time stays flat for 0.5 s, checks the evidence (image, hash, Microsoft signer, protected location, command line, parent = the test, user, session, JSON), then applies Kill and checks every member is gone.
  - Watch-only on a live tree: CPU time keeps rising, nothing is suspended.
  - Refuses the test's own process, pid 4 and lsass.
  - Adds two HKCU Run values, one for a temp copy of the simulator and one for a same-named file in another folder. It checks remediation removes exactly the first and that every other HKCU Run value is untouched, restores it from the undo record, then deletes both test values (also on panic) and checks the key is back to how it started.

## Trying it

```
poisav respond --pid <PID> --decision warn|suspend|kill|resume [--watch-only] [--json] [--undo-dir DIR]
```

On the development PC (2 December 2026), against a throwaway `cmd → cmd` busy loop (user name and unrelated parents trimmed):

```
> poisav respond --pid 16852 --decision suspend
  decision for process 16852: suspend the process and ask the user
  reason: chosen by hand with `poisav respond`
  suspended cmd.exe (process 16852)
  suspended child process 11028
  suspended child process 18180
  evidence captured
  left suspended; waiting up to 120s for the user (then: StaySuspended)
Outcome:   AwaitingUser
Evidence:
  image      C:\Windows\System32\cmd.exe
  sha256     ccd79a7568ea9240ccd6fe124807b9d3e4dbc3a4cf92954299ac3029f4a91d02
  signer     signed by "Microsoft Windows" (catalog signature)
  location   protected (under C:\WINDOWS)
  command    "C:\Windows\System32\cmd.exe" /d /c cmd.exe /d /c "for /l %i in (1,0,2) do @rem"
  user       PC\user (session 1)
  parents    powershell.exe (22308) <- ...
  tree       [16852, 11028, 18180]
  tcp        0 connection(s)
The process tree is still suspended. Resume it with:
  poisav respond --pid 16852 --decision resume

> poisav respond --pid 16852 --decision kill
  ...
  terminated process 18180
  terminated process 11028
  terminated process 16852
  C:\Windows\System32\cmd.exe is in a protected system folder, so it is a legitimate program that was misused; its autostart entries belong to Windows or installed software and it is not quarantined
Outcome:   Killed

> poisav respond --pid <lsass> --decision kill
  refused: lsass.exe (process 1516) is a critical Windows process; stopping it would crash the computer

> poisav respond --pid 4 --decision suspend
  refused: process 4 is the Windows kernel and can't be suspended or stopped
```

Process 18180 is the console host (`conhost.exe`) that Windows started for the hidden `cmd` window.

## Limits

- **Too late is too late.** The response starts when a decoy is touched. Anything the program did before that, such as files already encrypted or data already sent, isn't undone. Decoys that sort first in folders make "before" as short as possible.
- **User mode only.** Without administrator rights, PoisAV can't open elevated processes or other users' processes, so suspension fails with "access denied". Protected processes (PPL, including some security software) refuse even administrators. Malware running as SYSTEM or as a driver is out of reach. The service runs as LocalSystem, so the first of these limits applies only to `poisav respond` run by hand.
- **Indirect children escape the tree.** Processes started through a broker (WMI `Win32_Process.Create`, a scheduled task, a service, `explorer.exe` via a shell call) have a different parent and aren't in the tree. Each pass catches one more generation of children started before their parent was frozen; a chain more than four generations deep that is still growing could leave its newest member running.
- **Suspended isn't stuck forever.** Another process with enough rights can resume the tree. Code injected into the process afterwards, by another process, may still be able to run.
- **Pid-reuse window.** Between a snapshot and an `OpenProcess`, a process can exit and its pid be reused. The creation-time check catches this for children, but an attacker who can make PoisAV target a reused root pid could, in principle, redirect it. The service narrows it: it records each process's start time when the event arrives and checks it again before acting on an administrator's decision. Holding a process handle from the moment the event arrives would close the gap fully; that isn't done yet.
- **Autostart cleanup is a first pass.** It doesn't cover WMI event subscriptions, Winlogon/AppInit/IFEO keys, browser extensions, or a command that launches the file indirectly (a script or `rundll32`). Task re-registration on undo uses the saved XML with no stored credentials, so a task that ran as another account may need its password re-entered.
