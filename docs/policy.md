# Policy and watch-only mode

Administrators can set PoisAV's most important settings centrally through Group Policy (or any tool that writes the registry, such as Intune or a configuration-management agent). Machine policy wins over `config.toml`, which wins over the built-in defaults.

Code: `crates/poisav-service/src/policy.rs` (registry reading, precedence, the trial), `config.rs` (settings and their origins), `host.rs` (applies them in the service). Template: [`packaging/admx/`](../packaging/admx/).

## Registry values

Key: `HKLM\SOFTWARE\Policies\PoisAV` (always the 64-bit view).

| Value | Type | Overrides (`config.toml`) | Meaning |
|---|---|---|---|
| `WatchOnly` | `REG_DWORD` | `watch_only` | 1: always watch-only. 0: never, even during the trial. |
| `WatchOnlyDays` | `REG_DWORD` | `watch_only_days` | Length of the first-install trial in days; 0 means no trial. |
| `DecoyFolders` | `REG_MULTI_SZ` | `decoy_folders` | Folders the service keeps five decoys in. |
| `ExtraAllowlist` | `REG_SZ` or `REG_EXPAND_SZ` | `extra_allowlist` | A TOML allowlist file whose rules are added after the built-in (or `allowlist`) ones. |
| `DisableAutostartCleanup` | `REG_DWORD` | `autostart_cleanup` (inverted) | 1: after a kill, leave autostart entries alone. |
| `LogRetentionDays` | `REG_DWORD` | `log_retention_days` | Delete JSON logs older than this. |
| `ScanPrograms` | `REG_DWORD` | `scan_programs` | 1: check programs against known malware. 0: don't. |
| `ClamdPort` | `REG_DWORD` | `clamd_port` | Port of the ClamAV daemon on this PC; 0 means ClamAV is not used. |
| `SnapshotHours` | `REG_DWORD` | `snapshot_hours` | Hours between snapshots for [recovery](recovery.md); 0 means none are taken. |

A value of the wrong type is ignored, with a warning in event 3002 and in `poisav status`; the config file or default then applies. An empty `ExtraAllowlist` counts as not set. Removing a value hands that setting back to the config file.

Policy is read when the service starts. After changing it, run `gpupdate`, then restart the service (`poisav service stop`, `poisav service start`).

## Precedence and `poisav status`

Every setting remembers where its value came from. `poisav status` lists them all:

```
Settings (policy > config file > default):
  watch_only           [default]    (not set: first-install trial)
  watch_only_days      [policy]     14
  decoy_folders        [policy]     D:\Shares\Finance; D:\Shares\HR
  extra_allowlist      [default]    (none)
  autostart_cleanup    [config file] false
  log_retention_days   [default]    30
  …
```

The same list, with origins, is in the `settings` field of event 1000 every time the service starts, so a SIEM shows which machines run with which settings.

## Watch-only mode and the first-install trial

In watch-only mode PoisAV does everything except act: it watches the decoys, scores every program that touches one, opens incidents, and writes event **4000** saying what it would have done ("would have killed `backup.exe`…"). It never suspends, kills, removes autostarts or quarantines.

A new installation starts in watch-only mode for **7 days** by default. This gives the administrator a week to see whether any legitimate software on that machine trips the decoys (backup, indexing or sync tools that read every file) and to allowlist it before PoisAV starts stopping things. When the trial ends the service switches itself over to protecting and writes event **1002**; no restart is needed (it checks every loop).

How the mode is decided, first match wins:

1. `poisav watch-only on|off` by an administrator: until the service restarts.
2. `WatchOnly` policy.
3. `watch_only` in `config.toml`.
4. The trial: on while less than `WatchOnlyDays` (policy) or `watch_only_days` (config, default 7) days have passed since installation. 0 days means no trial.

The trial counts from the first `poisav service install`, kept in `%ProgramData%\PoisAV\state.json` as `installed_unix_ms`. Reinstalling or upgrading keeps the original date, so a reinstall doesn't restart the trial; delete `state.json` to start a new one. If the file is missing when the service starts it is created then. If it exists but can't be read, the trial counts as over (protection is on) and a problem is logged.

`poisav status` shows the mode, the reason and, during the trial, the days left:

```
  mode           WATCH-ONLY (logs what it would do as event 4000, acts on nothing)
                 first-install trial: watch-only for 7 days after installation (default)
                 4.6 days left; protection switches on at 2026-12-06 14:02:11Z
```

`poisav service install` prints the same at the end.

## The ADMX template

[`packaging/admx/PoisAV.admx`](../packaging/admx/PoisAV.admx) and [`en-US/PoisAV.adml`](../packaging/admx/en-US/PoisAV.adml) describe the six values above for the Group Policy editor.

Deploying it:

- **One machine:** copy `PoisAV.admx` to `%SystemRoot%\PolicyDefinitions\` and `PoisAV.adml` to `%SystemRoot%\PolicyDefinitions\en-US\`, then open `gpedit.msc`. The MSI installs both files to `C:\Program Files\PoisAV\admx`.
- **A domain:** copy them to the Central Store, `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\` (and its `en-US\`), then edit a GPO in `gpmc.msc`.

The settings appear under **Computer Configuration › Administrative Templates › PoisAV**:

| Setting | Writes |
|---|---|
| Run in watch-only mode | `WatchOnly` = 1 (Enabled) or 0 (Disabled) |
| Length of the watch-only trial | `WatchOnlyDays` (0–365) |
| Folders to keep decoys in | `DecoyFolders` |
| Additional allowlist file | `ExtraAllowlist` |
| Leave autostart entries alone | `DisableAutostartCleanup` = 1 or 0 |
| Keep JSON logs for | `LogRetentionDays` (1–3650) |

"Not configured" removes the value, so `config.toml` decides again.

## Testing

- `policy.rs`, with a fake registry (`MapPolicy`): policy beats the config file and the config file beats defaults; removing a policy value hands it back; wrong types are ignored with a warning; `DisableAutostartCleanup` is inverted.
- `policy.rs`, with a fake clock: the 7-day trial ends exactly on day 7 and reports 1002 once when ticked hourly over ten days; a policy trial length and 0 days; a forced `WatchOnly`; an administrator's override wins over the trial; `state.json` is created once and kept.
- `policy.rs`: reads the real `HKLM\SOFTWARE\Policies\PoisAV` key (normally absent), which works without admin.
- `tests/admx.rs`: both template files are well-formed XML, every string and presentation the ADMX uses exists in the ADML, and the template writes exactly the six values the service reads, under the right key.

Needs an administrator to check on a real machine: a GPO's values reaching `poisav status` as `[policy]`, and the trial switching itself off (set `WatchOnlyDays` to 0 or 1 to try it quickly).
