# Installer

PoisAV ships as an MSI for 64-bit Windows. It needs an administrator to install.

## What it does

The MSI copies `poisav.exe`, `poisav-service.exe`, the license and the Group Policy templates (`admx\`) to `C:\Program Files\PoisAV`, and adds that folder to the system `PATH`. Then it runs, as LocalSystem:

```
poisav service install --watch-only-days "[WATCHONLYDAYS]" --decoy-folders "[DECOYFOLDERS]" --start
```

That command does the real setup:

- creates `%ProgramData%\PoisAV`, sets its permissions to SYSTEM and Administrators only (`D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, inheritance from `C:\ProgramData` removed) and makes Administrators the owner
- writes `config.toml` if there is none, and sets `watch_only_days` and `decoy_folders` in it when the properties are given
- records the install date for the watch-only trial (a reinstall keeps the first date)
- registers the `PoisAV` event source
- registers the service, or updates it if it already exists, and starts it

If that command fails, the install fails and rolls back. Its output is in the MSI log (`msiexec /l*v install.log`).

Repair and upgrade stop the service first, replace the files and run the same command again, so the service is updated rather than reinstalled. The settings in `config.toml` are kept.

Uninstall stops the service and runs `poisav service uninstall --purge`: it removes the service and the event source, deletes the decoys that are still unchanged (a changed decoy may hold someone's data now, so it is left), and deletes `%ProgramData%\PoisAV` except the quarantine vault (and any folder with a vault inside it). Problems are logged but never stop the uninstall. Removing the old version during an upgrade skips this.

## Properties

| Property | Meaning |
|---|---|
| `WATCHONLYDAYS` | Length of the first-install watch-only trial in days. `0` for none. Empty: keep `config.toml` as it is (default 7). |
| `DECOYFOLDERS` | Folders the service keeps decoys in, separated by `;`. Don't end the last one with `\`: it would escape the closing quote of the command line. Empty: keep `config.toml` as it is. |
| `REMOVEVAULT` | `1` on uninstall: delete the quarantine vault too. Quarantined files can't be restored afterwards. |

Group Policy (see [policy.md](policy.md)) still overrides `config.toml`.

## Examples

```
msiexec /i PoisAV-0.1.0-x64.msi /qn /l*v install.log
msiexec /i PoisAV-0.1.0-x64.msi /qn WATCHONLYDAYS=0 DECOYFOLDERS="D:\Shares\Finance;D:\Shares\HR"
msiexec /x PoisAV-0.1.0-x64.msi /qn REMOVEVAULT=1
```

## Building it

You need WiX 6 and its util extension:

```
dotnet tool install --global wix --version 6.0.2
wix extension add --global WixToolset.Util.wixext/6.0.2
```

Then, from the repository root:

```
.\packaging\build-msi.ps1
```

It builds the release binaries and writes `target\release\PoisAV-<version>-x64.msi`. The version is the workspace version in `Cargo.toml`.

CI builds the MSI on every pull request (job `package`) and keeps it as a run artifact. Pushing a tag `v<version>` runs `release.yml`, which tests, builds the MSI and a `SHA256SUMS.txt`, and creates a draft GitHub release with both.

WiX 7 needs its maintenance-fee EULA accepted, so the build stays on WiX 6.

## Not done yet

- The MSI isn't signed. Windows SmartScreen will warn about it.
- There is no installer UI beyond the standard progress dialog; settings are passed as properties.
- The install, repair, upgrade and uninstall paths haven't been run on a real machine yet.
