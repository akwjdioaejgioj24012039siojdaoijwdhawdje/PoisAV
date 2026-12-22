# Logging

PoisAV writes everything it does twice:

1. to the **Windows Application log**, source `PoisAV`, with the fixed event IDs below, so Event Viewer, Windows Event Forwarding and any SIEM agent pick it up with no extra setup;
2. to **JSON-lines files** in `%ProgramData%\PoisAV\Logs`, one object per line, for scripts and log shippers that prefer files.

Both get the same events with the same IDs and fields. Logging never stops protection: if a write fails it is dropped and PoisAV carries on.

Code: `crates/poisav-service/src/events.rs` (IDs, sinks, Event Log), `jsonlog.rs` (files), `host.rs` (`Logger`, which sends each event to both).

## Event source

`poisav service install` registers the source under

```
HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\PoisAV
  EventMessageFile  REG_EXPAND_SZ  %SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll
  TypesSupported    REG_DWORD      7
```

That message file ships with Windows (.NET Framework 4) and its text for every ID is just `%1`, so Event Viewer shows PoisAV's own text with no "description cannot be found" warning. PoisAV doesn't ship a message DLL of its own. `poisav service uninstall` removes the key.

If the source isn't registered (for example `poisav-service --console` on a machine where the service was never installed), Windows still stores the events; Event Viewer then prefixes them with a note that the description can't be found, and the text follows.

## Event text

Each event's text is one plain-English sentence or two, then a blank line, then one `name: value` line per field:

```
Killed invoice.exe (process 4812) and its child processes.

incident: 7
pid: 4812
image: C:\Users\user\Downloads\invoice.exe
killed: [4812, 4820]
sha256: 3f5a…
reasons: unsigned; runs from the user's Downloads folder; wrote 3 decoys
```

Lists are joined with `; `. Text over 31,000 characters is cut (the Event Log's limit is about 31,839).

## Event IDs

The IDs are fixed: an ID never changes meaning, and new kinds of events get new IDs. Ranges: 1xxx service and decoys, 2xxx detections and responses, 3xxx sensor and service health, 4xxx watch-only.

Every incident event (2000–2107, 4000) has `incident`, `pid` and `image`. A 2105 or 4000 about a file that wasn't running has `file` instead.

| ID | Level | Name | When | Extra fields |
|---|---|---|---|---|
| 1000 | Information | `service_started` | The service started. | `version`, `data_dir`, `watch_only`, `settings` (every setting with value and origin) |
| 1001 | Information | `service_stopped` | The service stopped. | |
| 1002 | Information | `watch_only_ended` | The first-install watch-only trial ended; PoisAV now acts. | `watch_only_days`, `origin` |
| 1100 | Information | `decoys_planted` | Decoys were planted (by an admin or for a policy decoy folder). | `folder`, `count`, `decoys` |
| 1101 | Warning | `decoy_integrity` | A decoy is missing, changed or unreadable when checked. | `decoy`, `problem` |
| 2000 | Information | `decoy_access` | A process touched a decoy and opened or escalated an incident. Not logged for every access: repeats inside an incident are counted, not logged. | `decoy`, `access`, `decision`, `reasons` |
| 2001 | Warning | `documents_damaged` | A process changed many ordinary documents and they no longer look like documents (see [document-damage.md](document-damage.md)). Opens or escalates an incident, unless the process has already exited and its id was reused. | `damaged`, `access`, `decision`, `reasons` |
| 2100 | Warning | `incident_opened` | The trust engine decided to act (any decision except ignore). The message names the reason that decided it, the same one `poisav incidents` shows. | `decoy`, `decision`, `escalated`, `accesses`, `deciding_reason`, `reasons` |
| 2101 | Information | `process_suspended` | The process tree was frozen. | `processes` |
| 2102 | Warning | `needs_decision` | Frozen and waiting for an administrator (`poisav decide <id> kill\|resume`). | `timeout_secs`, `on_timeout` (`StaySuspended` or `Resume`), `reasons` |
| 2103 | Error | `process_killed` | The process tree was killed. | `killed`, `sha256`, `reasons` |
| 2104 | Information | `autostart_removed` | One autostart entry of the killed program was removed (one event each). | `location`, `command` |
| 2105 | Information | `file_quarantined` | The program's file was quarantined (or quarantining failed: `ok` is false). | `ok`, `result` |
| 2106 | Information | `resolved_by_admin` | An administrator answered a 2102. | `choice`, `state` |
| 2107 | Warning | `decision_timed_out` | Nobody answered a 2102 in time. | `action` (`stay_suspended` or `resume`) |
| 2200 | Error | `malware_found` | A file is known malware (see [scanning.md](scanning.md)). Logged once per file; what was done follows as 2100 to 2105. | `file`, `sha256`, `engine`, `name`, `signature` |
| 2201 | Warning | `suspicious_file` | A file looks like something malware does. Nothing was done. | `file`, `sha256`, `engine`, `name`, `signature` |
| 2300 | Warning | `snapshots_deleted` | Snapshots PoisAV keeps for [recovery](recovery.md) were deleted by something else. | `drive`, `count` |
| 3000 | Warning | `etw_events_lost` | The kernel dropped file events (at most once a minute while it keeps happening). | `lost_events`, `lost_buffers` |
| 3001 | Error | `sensor_error` | The file sensor failed to start or stopped. PoisAV is blind until it recovers (retried every 30 s). | |
| 3002 | Error | `service_problem` | Anything else that went wrong: config, vault, allowlist, pipe, folder permissions. | |
| 4000 | Warning | `would_have_acted` | Watch-only: PoisAV would have frozen or killed this process but did nothing. | `decision`, `would_remove_autostarts`, `reasons` |

A typical kill produces 2000, 2100, 2101, 2103, one 2104 per autostart entry, then 2105. A "suspend and ask" produces 2000, 2100, 2101, 2102, then 2106 or 2107. In watch-only mode the same case produces 2000, 2100, 4000.

## JSON-lines files

Files: `%ProgramData%\PoisAV\Logs\poisav-YYYY-MM-DD.jsonl` (UTC date). When a day's file reaches the size cap the next lines go to `poisav-YYYY-MM-DD.1.jsonl`, `.2.jsonl` and so on.

Each event is one line:

```json
{"time":"2026-12-02 10:15:04.211Z","unix_ms":1796206504211,"event_id":2103,"event":"process_killed","severity":"error","message":"Killed invoice.exe (process 4812) and its child processes.","fields":{"incident":7,"pid":4812,"image":"C:\\…\\invoice.exe","killed":[4812,4820],"sha256":"3f5a…","reasons":["unsigned","…"]}}
```

Lines without `event_id` are notes (start-up details, retries) and have `time`, `unix_ms` and `note`.

Limits, from `config.toml` (and `LogRetentionDays` from policy):

| Key | Default | Meaning |
|---|---|---|
| `log_retention_days` | `30` | delete files older than this |
| `log_max_file_mb` | `10` | start a new part after this size |
| `log_max_total_mb` | `200` | delete the oldest files while the folder is bigger than this |

The file being written to is never deleted, and files in the folder with other names are left alone. The folder inherits the data folder's permissions: SYSTEM and Administrators only.

## Suggested SIEM alerts

| Alert on | Why |
|---|---|
| 2103 | Ransomware-like behaviour was stopped. Investigate the machine: where the program came from, what else ran. |
| 2102 | A process is frozen waiting for a person. Someone should answer within `ask_timeout_secs`. |
| 2200 | Known malware reached the machine. Check how. |
| 2300 | Ransomware may be preparing. Look for other events at that time, and check that you have a backup. |
| 2105 with `ok: false` | The program's file is still on disk. |
| 4000 | During a trial: check each one. A known-good program here needs an allowlist rule before the trial ends. |
| 1101 | Decoys changed while PoisAV wasn't watching (service stopped, sensor down). |
| 3001, or 1001 without a following 1000 | The machine is unprotected. |
| 3000 repeatedly | The machine is too busy for the sensor to keep up; detection may miss events. |
| No events at all from a machine with PoisAV for a day | The service may have been removed. |

Example Event Viewer custom view or WEF query:

```xml
<QueryList>
  <Query Id="0" Path="Application">
    <Select Path="Application">*[System[Provider[@Name='PoisAV'] and (EventID=2102 or EventID=2103 or EventID=3001 or EventID=4000)]]</Select>
  </Query>
</QueryList>
```

From PowerShell:

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'PoisAV'; Id = 2103 } -MaxEvents 20
```

## Testing

- `events.rs`: IDs are unique, inside their ranges, and the IDs promised above are unchanged; text and JSON formats; fan-out to several sinks.
- `jsonlog.rs`: one object per line, a new file each day, parts at the size cap, retention, the total cap, other files left alone (all with a fake clock).
- `tests/pipeline.rs`: a kill, a question and its answer, a timeout and a watch-only case each produce exactly the IDs listed above, in order, through an in-memory sink.
- `tests/eventlog.rs`: writes a real event under the unregistered source `PoisAV-Test` (works without admin) and reads it back with `wevtutil`. Registering a source needs admin, so that test is ignored by default; run it elevated with `cargo test -p poisav-service --test eventlog -- --ignored`.
