# Windows service and admin API

`crates/poisav-service` runs PoisAV in the background. It wires the parts together, groups decoy accesses into incidents, and exposes an admin API on a named pipe that `poisav` uses.

A plain-language version is in [explained/07-service.md](explained/07-service.md).

## The pipeline

```
ETW sensor ──DecoyAccess──▶ trust engine ──decision──▶ incidents (dedup)
                                                         │ new or escalated only
                                                         ▼
                                              response engine ──▶ quarantine vault
```

For each `DecoyAccess { pid, path, kind, timestamp }` from the sensor, `Pipeline::handle`:

1. Looks up the process: image path, start time (FILETIME) and parent image. The parent counts only if it started before the child, so a reused parent id isn't trusted.
2. Asks the trust engine (`TrustEngine::evaluate`) for a decision, its reasons and the one reason that decided it. The sensor's `AccessKind` maps one-to-one to the trust engine's `Access`.
3. Hands the result to the incident log. If it opens a new incident or escalates one, the responder runs with that decision. It suspends, captures evidence, and then resumes, waits or kills. A kill removes the program's autostarts and quarantines it in the vault. If the access merely joins an incident, nothing more happens.

The pipeline is generic over `ProcessOps`, `AutostartStore`, `Quarantine` and `SignatureVerifier`. The service plugs in `WindowsOps`, `WindowsAutostarts`, the DPAPI machine-scope vault and `WindowsVerifier`. Tests plug in fakes.

The pipeline and the responder share one `Arc<TrustEngine>`, and with it the signature cache.

## Incidents and dedup

Ransomware touching 50 decoys must produce one incident and one response, not 50 suspend/kill cycles and 50 notifications.

- **Key:** process id plus process start time. Windows reuses process ids, so the start time keeps a new process that inherited an old id from joining the old incident.
- **Window:** an access joins the newest incident with the same key if it comes within `dedup_window` (default 10 minutes) of that incident's *last* access. After a longer quiet spell it opens a new incident.
- **Escalation:** if the trust engine now asks for a *stronger* decision, the incident escalates and the stronger response runs, still as the same incident. For example, a signed program reads a decoy (Warn) and then writes one (SuspendAndAsk). A milder decision never downgrades an incident. Nothing escalates after `Killed` or `Gone`.
- **Trying again:** a process that touches a decoy again after a response that didn't stop it gets another one. If the first happened in watch-only mode, that is as soon as watch-only is off. If the response failed, it is tried again at most once a second and five times per incident.
- **Late events:** after a kill, events already in flight from the dead process can't be identified any more, because there is no start time or image. They join the latest incident with that process id, and never escalate it.
- **Counting:** each incident counts accesses and distinct decoys, and lists the first 64 decoy paths. Damaged documents that aren't decoys are listed separately (`damaged`).
- **Limit:** at most `max_incidents` (default 1000) are kept in memory. The oldest finished incident is dropped first. One waiting for a decision is dropped only if nothing else can be.

An incident's state is one of:

| State | Meaning |
|---|---|
| `logged` | Ignore: allowlisted, logged only |
| `watch_only` | watch-only mode: what would have happened was logged |
| `warned` | frozen for evidence, then resumed |
| `awaiting_user` | frozen, waiting for `poisav decide` |
| `timed_out_suspended` | nobody answered in time; still frozen (the default) |
| `resumed` | resumed by an administrator, or after the timeout if so configured |
| `killed` | the process tree was killed |
| `refused` | a protected process (kernel, critical Windows process, PoisAV itself) |
| `gone` | the process exited before PoisAV could act, or before the decision |
| `failed` | see the report |

**Decisions.** `poisav decide <ID> kill|resume` works only on `awaiting_user` and `timed_out_suspended` incidents. It first checks that the process id still belongs to the same process (same start time). If not, the incident becomes `gone` and nothing is touched.

**Timeouts.** An unanswered question is checked every loop (about every 0.5 s). `on_timeout = "stay_suspended"` (the default) leaves the process frozen and still decidable. `"resume"` resumes it. There is no "kill on timeout".

**Evidence on disk.** Every changed incident is written to `Evidence\incident-<id>.json` (all reports, with evidence, as JSON) after each batch of events, not after every event. Incident ids carry on from the highest file found at start.

## Configuration

`%ProgramData%\PoisAV\config.toml`. Every key is optional; a missing file means all defaults. Unknown keys are an error, so a typo doesn't silently fall back to a default. Relative paths are relative to `%ProgramData%\PoisAV`.

| Key | Default | Meaning |
|---|---|---|
| `watch_only` | not set | `true`/`false` forces it; not set means the first-install trial ([policy.md](policy.md)) |
| `watch_only_days` | `7` | length of the first-install watch-only trial; 0 for none |
| `decoy_folders` | none | folders the service keeps five decoys in |
| `autostart_cleanup` | `true` | remove the killed program's autostart entries |
| `report_opens` | `false` | also act on plain opens (noisy) |
| `watch_documents` | `true` | also freeze programs that damage many ordinary documents ([document-damage.md](document-damage.md)) |
| `scan_programs` | `true` | check programs and scripts against known malware ([scanning.md](scanning.md)) |
| `rules_dir` | `Rules` | hash lists and YARA rules for that |
| `scan_max_mb` | `100` | how much of a large file is searched; the rest is only hashed |
| `clamd_port` | not set | also ask the ClamAV daemon on this port of this PC |
| `snapshot_hours` | `6` | hours between snapshots for recovering files; 0 switches them off ([recovery.md](recovery.md)) |
| `snapshots_kept` | `4` | snapshots kept per drive |
| `snapshot_drives` | the system drive | drives to take snapshots of |
| `ask_timeout_secs` | `120` | how long a "suspend and ask" waits |
| `on_timeout` | `"stay_suspended"` | or `"resume"` |
| `dedup_window_secs` | `600` | see above |
| `max_incidents` | `1000` | at least 1 |
| `registry` | `decoys.json` | decoy registry |
| `vault_dir` | `Quarantine` | quarantine vault |
| `evidence_dir` | `Evidence` | incident JSON |
| `undo_dir` | `Undo` | removed Startup-folder files |
| `log_dir` | `Logs` | JSON-lines logs ([logging.md](logging.md)) |
| `log_retention_days` | `30` | delete logs older than this |
| `log_max_file_mb` | `10` | start a new log part after this size |
| `log_max_total_mb` | `200` | cap on the whole log folder |
| `allowlist` | built-in rules | allowlist file replacing them |
| `extra_allowlist` | none | allowlist file added after them |
| `pipe_name` | `\\.\pipe\PoisAV` | admin pipe |

`poisav service install` writes a commented `config.toml` with these defaults if there is none. Machine policy (`HKLM\SOFTWARE\Policies\PoisAV`) overrides some of them; see [policy.md](policy.md).

## The service

- **Name / display name:** `PoisAV` / `PoisAV`.
- **Account:** LocalSystem. ETW kernel tracing, suspending and killing other users' and elevated processes, editing HKLM autostarts, and machine-scope DPAPI all need it. A service account with fewer rights couldn't stop ransomware running as an administrator.
- **Start:** automatic, delayed (starts shortly after boot, so it doesn't slow logon).
- **Recovery:** restart after 5 s, 30 s, then every 60 s; the failure count resets after a day. "Failure actions on non-crash failures" is on, so an exit with an error also restarts it. Setting restart actions needs the start right on the service as well as the change-config right, so `install` asks for both. If a step after creating the service fails, the message names the step and the Windows error; it doesn't suggest elevation, because creating the service already needed it.
- **Start-up:** load the config (ignored, with defaults and watch-only off, unless only SYSTEM and Administrators could have written it; see below); lock down and take ownership of the data folder; open the vault (on failure, log and quarantine nothing); build the pipeline; start the pipe API; load the decoy registry and start the ETW sensor.
- **Loop:** wait up to 0.5 s for events, take up to 1024 at once, handle them, apply timeouts, write changed incidents, record ETW losses. If the sensor can't start (no decoys yet, ETW failure), the API still runs and the sensor is retried every 30 s. After `decoys plant --service` it restarts immediately with the new decoys.
- **Stop / shutdown:** both set a flag. The loop exits, the ETW session is stopped (so no orphaned kernel trace session is left), and the pipe server stops.
- **Log:** the Windows Application log (source `PoisAV`) and JSON-lines files in `%ProgramData%\PoisAV\Logs`, with fixed event IDs: start, stop, sensor state, each *new* or *escalated* incident (not every access), every response step, timeouts and problems. An incident event names the reason that decided it, not the first one considered (for a signed program that is always the signature); an escalation brings its own. `poisav incidents` shows the same reason; `poisav evidence` has the full list. See [logging.md](logging.md).

`poisav-service --console [--config PATH]` runs exactly the same `run()` in the foreground, logging to the console too, until Ctrl+C. It still needs an elevated prompt (ETW).

## Admin API: `\\.\pipe\PoisAV`

One JSON request per connection: the client writes one object and a newline, and the service answers with one object and a newline, then closes. Requests over 64 KiB, unknown requests and bad JSON get an error answer.

```
> {"request":"status"}
> {"request":"incidents","all":false}
> {"request":"evidence","id":3}
> {"request":"decide","id":3,"choice":"kill"}          (or "resume")
> {"request":"quarantine_list"}
> {"request":"quarantine_restore","id":"1796…-30dab326","to":null,"force":false}
> {"request":"decoys_plant","dir":"C:\\Users\\…\\Documents","count":5}
> {"request":"decoys_verify"}
> {"request":"set_watch_only","on":true}

< {"ok":true,"data":{…}}
< {"ok":false,"error":"incident 3 is not waiting for a decision (it is Killed)"}
```

### Locking it down

Anyone who can talk to the pipe can kill processes, restore quarantined malware and switch protection off, so:

- **DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`**: only SYSTEM and the Administrators group, nothing inherited. A non-elevated administrator's token has the Administrators group as "deny only", so the commands need an elevated prompt. That is the same rule UAC applies to every admin tool, so malware running in the user's normal session can't use the pipe.
- **`PIPE_REJECT_REMOTE_CLIENTS`**: no connections over the network.
- **No squatting:** the first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so if another program already owns the name, the service refuses to share it and logs a warning. A new instance is always created before the current one is handed to a client, so the name is never free while the service runs. Creating further instances needs `FILE_CREATE_PIPE_INSTANCE`, which the DACL gives only to SYSTEM and Administrators.
- **No impersonation of the admin:** the client opens the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, so even a fake server could only identify the caller, not act as them.

Tests use their own pipe names and a relaxed test DACL (adds `AU`, authenticated users), so they run without elevation.

## Data folder: `%ProgramData%\PoisAV`

Holds the vault and its key, config, logs, evidence and undo data. `C:\ProgramData` lets every user create files, and the vault key is protected with machine-scope DPAPI (any local process may unwrap it), so the folder's permissions are what keep users out.

- **DACL `D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`**: SYSTEM and Administrators full control. `P` blocks inheritance from `C:\ProgramData`; `OICI` and `AI` push the same two entries onto everything inside, including what already exists (`SetNamedSecurityInfoW` propagates them).
- **Owner:** the Administrators group, set on the folder and everything inside (links and junctions inside are not followed). An owner can always change permissions, so a folder an ordinary user created before installation would otherwise stay under their control.

Hardening never goes through a link: if the folder, or anything inside it, is a junction or other reparse point, nothing is changed and an error is reported (otherwise `SetNamedSecurityInfoW` would rewrite the permissions of whatever the junction points at). Everything inside loses any permissions of its own and just inherits the folder's, so a file a user set up beforehand with `icacls /inheritance:r /grant Users:F` doesn't keep that access. Owners are set through a handle opened without following links. A folder that doesn't exist yet is created with its DACL already in place.

**A folder that was there before the install.** Any user can create `C:\ProgramData\PoisAV` before PoisAV is installed and fill it with a `config.toml`, a decoy list or a `Quarantine` folder. So `poisav service install` first checks who could have written what is there. If the folder lets anyone other than SYSTEM and Administrators in (for example one an administrator made that still inherits `C:\ProgramData`'s "users may create files"), or the folder or anything inside it is owned by someone other than SYSTEM, Administrators or TrustedInstaller, has an entry of its own letting others in, or can't be read, the folder is renamed to `PoisAV.untrusted-<seconds>` (untouched, nothing in it used or deleted), a warning is printed, and a fresh folder is made. A junction at that name is renamed the same way (the link itself, not its target). The fresh folder is created with its DACL in place by a call that fails if anything is already there, so a folder someone renames into place in the meantime is never adopted. A junction an administrator made is refused. When an existing folder is kept and locked down, the install looks once more, so anything planted in between is caught, and only then hands everything to Administrators.

**Reading `config.toml`.** The service reads its config before it can lock anything down, so it first checks that the folder is owned by SYSTEM or Administrators and admin-only (`D:P...`, SY and BA only), and that `config.toml` (if there is one) is owned by them, lets only them in and is not a link. If not, it logs a problem, ignores the file and runs with the defaults and **watch-only off**, so a planted config can't switch protection off. `poisav-service --console` does the same. `uninstall --purge` does the same check; if the config can't be trusted, or the decoy list is outside the data folder, it doesn't remove any decoys, since it deletes whatever that list names.

`poisav service install` does all this. The service hardens the folder in place again at every start (without moving it), which also repairs tampering. It hands the folder to Administrators only if its config could already be trusted; otherwise that would hide who wrote it and the next start would trust it. It logs a problem instead, and running `poisav service install` again moves the folder aside.

## Command line

All of these need an elevated prompt except `service query`.

```
poisav status [--json]
poisav incidents [--all] [--json]
poisav evidence <ID>
poisav decide <ID> kill|resume
poisav watch-only on|off                 (until the service restarts)
poisav decoys plant --service --dir <FOLDER> [--count N]
poisav decoys verify --service
poisav quarantine list --service
poisav quarantine restore <ID> --service [--to PATH] [--force]

poisav service install [--exe PATH]      (default: poisav-service.exe next to poisav.exe)
poisav service start | stop | uninstall
poisav service query
```

Without elevation, `service install/start/stop/uninstall` print: *This needs administrator rights. Open an elevated prompt (right-click the terminal, "Run as administrator") and run it again.* Pipe commands without elevation fail with *access denied: run this from an elevated (administrator) prompt*. If the service isn't running, `status` says so and adds what the Service Control Manager reports (not installed / stopped).

The existing developer commands (`decoys`, `watch`, `trust`, `respond`, `quarantine` without `--service`) still work on their own, without the service.

On the development PC (not elevated, service not installed):

```
> poisav status
error: the PoisAV service isn't running (no pipe \\.\pipe\PoisAV)
Service: not installed

> poisav service query
The PoisAV service is not installed.
```

## Tests

- **Config (4):** defaults; every key; typos, wrong types, `on_timeout = "kill"` and `max_incidents = 0` rejected; missing file means defaults, and a broken file names itself.
- **Dedup (11):** 50 decoys from one process make one incident with one response; repeated decoys count once; listing capped while counting goes on; different processes and reused ids stay apart; window runs from the last access; escalation happens once and never downgrades; late events from a killed process join it; nothing escalates after a kill; eviction keeps pending incidents; level ordering and JSON names; the plain names used in the log match the JSON.
- **Pipeline with fakes (12):** real decision table and response engine, fake processes, signatures, autostarts and quarantine:
  - an unsigned program in Downloads writing 50 decoys gives one incident and is killed once: its child too, its parent Explorer untouched, its Run entry removed, quarantined once with a reason naming the process;
  - incidents are written as JSON, and ids continue after a restart;
  - a signed program writing a decoy is frozen until an admin resumes it, and can't be decided twice;
  - an admin chooses kill (protected location: killed but not quarantined);
  - deciding after exit fails cleanly, and a reused pid is never killed by an old decision;
  - timeout: stays frozen by default, or resumes when configured;
  - read then write escalates the same incident, and the incident's reason and log line change to the write;
  - watch-only acts on nothing, then switching it off acts;
  - an already exited process is recorded as `gone`;
  - the API on top: status, incidents, evidence, decide, watch-only, quarantine list and restore against a real vault in a temp folder, plant and verify decoys.
- **Wire format (3):** request names and fields, error answers for bad input, response shape.
- **Real pipes and ACLs (14, no elevation, plus 2 elevated-only):**
  - round trip over a real pipe with the test DACL, and the pipe is gone after stop;
  - 8 clients × 5 requests at once;
  - garbage gets an error answer and the server carries on;
  - a second server can't take over the name;
  - the **service DACL refuses a non-elevated user** (and admits an elevated admin);
  - hardening a temp folder leaves only SY and BA on it and on files already inside, and a non-elevated user can no longer read them;
  - only an admin can hand a folder to Administrators;
  - hardening refuses a junction at the top and a junction inside, and leaves the junction's target untouched;
  - hardening resets files and folders that had their own permissions (`Everyone` full control) so they inherit SY and BA only;
  - owner, DACL and link status are read without following a junction;
  - a config in a folder others can write is not trusted, and the service then runs with defaults and watch-only off;
  - a folder planted before install (with a `config.toml` letting everyone in) is moved aside, kept, and replaced by a fresh admin-only folder;
  - elevated only (`#[ignore]`): a service start on a folder with an ignored config doesn't make that config trusted;
  - elevated only (`#[ignore]`): after `prepare_data_dir` the folder and everything inside are owned by Administrators, a second run keeps the folder, and its config is trusted.
- **SCM (5):** registration is LocalSystem, auto start, own process; recovery restarts and never reboots; install asks for the start right that restart actions need; a failed step after creating the service doesn't blame elevation; querying needs no elevation. **Install, start, stop and uninstall are not run by the tests.**
- **Smaller unit tests (19):** the pipe and data-folder DACL strings parse and admit only SYSTEM and Administrators, the admin-only check rejects anything else, which owners are trusted, what to do with an existing data folder (create, harden, move aside or refuse) for user-owned folders, folders others can write to, planted or unreadable contents, entries with their own grants to others, and junctions, when a config is trusted, dates in the log, and `poisav-service` argument parsing.
- **CLI:** parsing of every new command, the sample config equals the defaults, and install refuses without elevation.

## Needs an admin run to verify

These can't run in the non-elevated test suite and haven't been run on the development PC yet:

1. `poisav service install`, then `poisav service start`: check in `services.msc` that it shows LocalSystem, Automatic (Delayed Start), and restart on the Recovery tab, and that `%ProgramData%\PoisAV` has only SYSTEM and Administrators, owned by Administrators.
2. `poisav decoys plant --service --dir <test folder>`, then `poisav status`: the sensor should say running with the new decoys.
3. Write to a decoy with the simulator, then `poisav incidents`: one incident however many decoys it touched, and the decision applied.
4. A "suspend and ask" case, answered with `poisav decide <ID> resume` or `kill`.
5. `poisav service stop`: the log shows the sensor stopped, and `logman query -ets` lists no `PoisAV` session.
6. `poisav service uninstall`.

## Limits

- **One lock.** The pipeline runs under one mutex, so a long kill (hashing a large file for evidence) delays API answers for that long.
- **Incidents live in memory.** After a restart, earlier incidents are only on disk (`Evidence\`). A process left frozen by a "suspend and ask" before a restart stays frozen and isn't listed. Resume it with `poisav respond --pid <PID> --decision resume`.
- **Watch-only and frozen programs.** Resuming a program PoisAV froze earlier works in watch-only mode too; otherwise it would stay frozen.
- **Watch-only toggles don't persist.** `poisav watch-only` lasts until the service restarts; policy, the config file or the trial decide after that.
- **Planting decoys as SYSTEM.** Decoys planted through the service get the folder's inherited permissions, but their owner is SYSTEM or Administrators.
- **Squatting before start.** If a program grabs `\\.\pipe\PoisAV` before the service starts, the service refuses to share it and the API is unavailable (logged). Only SYSTEM and Administrators can then create instances of the real pipe.
- **No notifications yet.** Nothing pops up for the logged-in user; incidents are seen through `poisav` and the log. A tray notifier is future work.
