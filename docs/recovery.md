# Getting damaged documents back

PoisAV stops ransomware quickly, but not before the first files are scrambled. In the end-to-end tests, a program that never touches a decoy damages about 11 of 60 documents before it is frozen. This is how those come back.

It is on by default (`snapshot_hours = 6` in `config.toml`).

## Snapshots

The service takes a Windows snapshot (Volume Shadow Copy) of the system drive every six hours and keeps the last four. A snapshot isn't a copy of the drive: Windows only stores the parts that change afterwards, so it takes seconds to make and usually little space.

- **After an attack**, the last snapshot from at least ten minutes before it is kept for a week. Newer ones would soon replace it otherwise, and those already contain the damage.
- **Only PoisAV's own snapshots are deleted**, never those of Windows' restore points or a backup program. PoisAV's are listed in `%ProgramData%\PoisAV\snapshots.json`.
- **With less than 10% of the drive free**, none is taken. Event 3002 says so once.
- **If they disappear**, event 2300 `snapshots_deleted` is logged and a new one is taken. Ransomware deletes snapshots to prevent recovery. Windows does it too when their space is full (`vssadmin list shadowstorage` shows the limit).

| Setting | Default | |
|---|---|---|
| `snapshot_hours` | `6` | hours between snapshots; 0 switches them off and deletes PoisAV's |
| `snapshots_kept` | `4` | how many are kept per drive, 1 to 32 |
| `snapshot_drives` | the system drive | for example `['C:', 'D:']`; the drive must be NTFS or ReFS. PoisAV's snapshots of a drive that is taken off the list are deleted |

`poisav status` shows how many there are and from when.

## Putting files back

In an administrator's prompt, once the attack has been dealt with:

```
poisav recover                          list what can be put back in C:\Users
poisav recover D:\Work                  the same for another folder
poisav recover D:\Work --restore        do it
poisav recover D:\Work\plan.docx --restore
```

For each document in the snapshots, PoisAV looks at the file as it is now:

| Now | What happens |
|---|---|
| looks like a document | nothing |
| no longer looks like one, or is empty while the snapshot has contents | the good version is put back |
| gone, with a scrambled copy such as `plan.docx.locked` next to it | the good version is put back |
| gone without a trace | only counted, because someone may have deleted or moved it; `--deleted` includes it |

"Looks like a document" is the same check that recognises the attack ([document-damage.md](document-damage.md)). The good version is taken from the newest snapshot in which the file passes it, so a snapshot taken during the attack does no harm. Files that can't be read are named in the output, except those that are only online.

**Nothing is overwritten.** A damaged file keeps its contents and gets `.damaged` added to its name. Scrambled copies are left alone too. Delete them when you are sure that you don't need them; some ransomware can be decrypted later.

A single file named on the command line is put back if it differs in any way from the newest snapshot. `--skip-newest 1` ignores that snapshot, to reach an older version.

It also works while the service is stopped, and with snapshots that something else made.

## How it is built

- `crates/poisav-recovery/src/keeper.rs` decides when to take and delete snapshots. `wmi.rs` does it through WMI's `Win32_ShadowCopy`, which also works on Windows Home.
- `find.rs` compares files with the snapshots.
- `poisav_vault::put_back` writes the file, with the protection the vault uses: it refuses folders that have been replaced by a junction, and the file appears under its name only once it is complete.

Links and junctions inside a snapshot are not followed. Otherwise a user could make one before the snapshot and have an administrator copy a file they can't read themselves into their own folder.

## Privacy

Snapshots stay on the drive. They contain everything that was on it, including files deleted since, for as long as they are kept: normally a day, a week after an attack. Each user can only read what they could read before. `poisav service uninstall --purge` deletes PoisAV's snapshots.

## Limits

- **Work since the last snapshot is lost**, up to six hours of it.
- **An attacker with administrator rights can delete the snapshots** before PoisAV stops them. Event 2300 reports it, at most five minutes later. Snapshots don't replace a backup on another device.
- **A broken drive** takes its snapshots with it.
- **Damage that leaves the start of a file intact** isn't recognised in a folder. Name such files one by one.
- **Only documents** are searched for in folders. Any other file can be named.
- **Permissions**: a file put back gets the permissions of its folder, not special ones it had.
- **OneDrive files that are only online** aren't in a snapshot. OneDrive has its own version history.

## Tests

The keeper is tested with a fake clock and fake snapshots, the search with ordinary folders in place of snapshots. `a_real_snapshot_brings_a_file_back` takes, uses and deletes a real one. `e2e_scrambled_files_are_recovered_from_a_snapshot` runs the whole chain: the service takes a snapshot, the simulator scrambles documents until it is frozen, and every one of them must come back byte for byte.
