# Quarantine vault

`crates/poisav-vault` stores programs that PoisAV has killed. Each one is encrypted into the vault, checked, and only then deleted from where it was. It can later be restored (if it was a false alarm) or deleted for good.

A plain-language version is in [explained/06-quarantine-vault.md](explained/06-quarantine-vault.md).

## Layout

```
%ProgramData%\PoisAV\Quarantine\        (configurable; tests use a temp folder)
  vault.key                              the AES key, wrapped with DPAPI
  items\
    1796197243055-30dab326.pvq           encrypted file
    1796197243055-30dab326.json          its record
```

Item ids are `<milliseconds since 1970>-<8 random hex digits>`. Ids given to `get`, `restore`, `delete` and `decrypt` must be hex digits and `-` only, so an id like `..\..\x` can't point outside the vault.

## Encryption

- **Cipher:** AES-256-GCM (`aes-gcm` crate). GCM both encrypts and authenticates: decryption fails if a single bit of the blob changes.
- **Nonce:** 96 bits, fresh from the OS random generator for every item. A nonce is never reused with the same key.
- **Associated data:** the item id. It isn't encrypted, but it is authenticated, so a blob copied over another item's blob fails to decrypt under that item's id.
- **Blob format (`.pvq`):** `PoisAVq1` (8 bytes) · nonce (12 bytes) · ciphertext · GCM tag (16 bytes).

**Inert by construction.** The blob is ciphertext, so it contains none of the original bytes. It starts with `PoisAVq1`, not `MZ`, so Windows won't treat it as a program, and its extension is `.pvq`, which nothing is registered to open. Antivirus scanners won't match signatures inside it either. Tests check that a distinctive marker in the original never appears in the blob.

## The key and DPAPI

The vault key is 32 random bytes, generated the first time the vault is opened. It is stored in `vault.key` **wrapped with DPAPI** (`CryptProtectData`, `CRYPTPROTECT_UI_FORBIDDEN`, plus fixed extra entropy `PoisAV quarantine vault key v1`).

DPAPI is Windows' built-in way to protect secrets at rest. It encrypts the data with a key Windows derives and manages itself, so PoisAV never has to store a master password.

| Scope | Who can unwrap it | Used for |
|---|---|---|
| Machine (`CRYPTPROTECT_LOCAL_MACHINE`) | any process on this machine; no other machine | the PoisAV service, and the CLI by default |
| User | only this Windows user, on this machine | tests (`--user-key` on the CLI) |

What this buys: copying the vault folder to another computer (a backup, a stolen disk image, a careless share) gives encrypted blobs and a key nobody can unwrap. What it doesn't: with machine scope, any program running on *this* machine could ask DPAPI to unwrap the key. The vault folder's permissions have to keep ordinary users out. `poisav service install` and the service lock `%ProgramData%\PoisAV` to SYSTEM and Administrators (see [service.md](service.md#data-folder-programdatapoisav)). A vault created elsewhere by the CLI, before the service is installed, has ordinary permissions.

A damaged `vault.key`, or one from another machine or user, fails with "DPAPI could not unwrap the vault key". There's no recovery: items in that vault can no longer be restored.

## Quarantining a file

`Vault::quarantine(path, reason)`:

1. Open the file once with `CreateFileW` (read and delete access, others may only read, `FILE_FLAG_OPEN_REPARSE_POINT`). Refuse it if it is a link (a reparse point whose tag is a "name surrogate": junctions, symbolic links), or if `GetFinalPathNameByHandleW` says it really lives somewhere other than `path` (a folder on the way was swapped for a junction). Read it through that handle and compute its SHA-256. If it can be read but not deleted (another program holds it open without delete sharing, or its permissions forbid deleting), it is opened read-only (still checked the same way) and can only be stored, not deleted.
2. Encrypt it and write the blob (to `*.tmp`, then rename, so a crash never leaves a half-written blob under the real name).
3. **Verify**: read the blob back from disk, decrypt it in memory and compare the SHA-256 with step 1. If anything differs, the blob is removed and the original is left untouched.
4. Write the JSON record, with the original marked "not deleted yet", so a crash after this point can't lose track of the item.
5. Delete the original through the same handle (`SetFileInformationByHandle` with `FileDispositionInfoEx`: delete, POSIX semantics, ignore the read-only flag) and update the record:
   - `Deleted`;
   - `Remains { error }` if it couldn't be deleted. The original is still there, and the record says so.

Why the handle: the vault runs as SYSTEM, seconds after the process was suspended, on a path in a folder the user controls. Working by path would let the user swap that folder for a junction and have SYSTEM read or delete any file. Nothing is ever scheduled for deletion at restart any more: `MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)` resolves the path again at boot, through whatever junction is there by then. (`DeleteAtReboot` still exists only so records from older versions load.)

The record holds: `id`, `original_path`, `sha256`, `size`, `quarantined_at_unix_ms`, `reason` and `original` (the status above). When the response engine quarantines a killed program, `reason` names the process, the time its evidence was captured and the trust engine's reasons, linking the item to its evidence record.

The vault plugs into the response engine through `poisav_response::Quarantine`; `poisav respond` uses it, falling back to the stub (and saying so) if the vault can't be opened.

## Restoring and deleting

`Vault::restore(id, to, force)`:

1. Decrypt (fails on tampering or a wrong key) and check the SHA-256 against the record.
2. Pick the target: `to`, or the original path. If it exists and `force` isn't set, refuse.
3. Open every existing folder on the target's path without following links and refuse if any is a junction or link. Create missing folders one level at a time and check each. Then hold the target's folder open (without delete sharing, so it can't be renamed or swapped while restoring) and check its real path.
   Create a temporary file next to the target with `CREATE_NEW` and `FILE_FLAG_OPEN_REPARSE_POINT`, check with `GetFinalPathNameByHandleW` that it landed in that folder (if not, delete it through the handle and refuse), and write through that handle. Without this, a user could point their own folder at, say, the all-users Startup folder and have SYSTEM write a program there.
4. Read it back and check the SHA-256. Then rename it to the target's name by handle, relative to the held folder (`NtSetInformationFile`, `FileRenameInformation` with that folder as `RootDirectory`), replacing an existing file only with `force`. Until then the existing file is untouched, so a failed restore never loses it. On any failure the temporary file is deleted.
5. Remove the item from the vault. A restored file is no longer quarantined.

`Vault::delete(id)` removes the blob and the record.

`Vault::list()` returns every record, oldest first.

## Command line

```
poisav quarantine list
poisav quarantine restore <ID> [--to PATH] [--force]
poisav quarantine delete <ID>
poisav quarantine add <FILE> [--reason TEXT]       (testing)
    options: --vault DIR   --user-key
```

On the development PC (2 December 2026), with a temporary vault and user-scope key (paths shortened):

```
> poisav quarantine add ...\poisav-simulator.exe
Quarantined ...\poisav-simulator.exe as 1796197241692-0ff8846f (original deleted)

> poisav quarantine list
1 item(s) in ...\vault
1796197241692-0ff8846f
  from      ...\poisav-simulator.exe
  sha256    26bff2eecd305b1f7e10525b404a51270fce5da054a2a855529cee39c57f2208
  size      144384 bytes
  reason    added by hand with `poisav quarantine add`
  original  original deleted

> poisav quarantine restore 1796197241692-0ff8846f
Restored 1796197241692-0ff8846f to ...\poisav-simulator.exe (SHA-256 verified)
```

The restored file's hash matched the original (checked separately with `Get-FileHash`). The blob on disk started with `PoisAVq1`.

End to end with the response engine, against a running copy of `ping.exe` in the Temp folder:

```
> poisav respond --pid 21864 --decision kill
  suspended ping-copy.exe (process 21864)
  suspended child process 20008
  evidence captured
  terminated process 20008
  terminated process 21864
  no autostart entries run ...\ping-copy.exe
  quarantined ...\ping-copy.exe as item 1796197243055-30dab326 (original deleted)
Outcome:   Killed

> poisav quarantine list
1796197243055-30dab326
  from      ...\ping-copy.exe
  reason    killed by PoisAV (process 21864, evidence captured at 1796197242704 ms): chosen by hand with `poisav respond`
  original  original deleted
```

The copy is Microsoft-signed, but it ran from Temp, so it was not treated as a system binary and was quarantined. Process 20008 was its console host.

## Tests

Unit tests (13, temporary folders and fixed test keys):

- byte-for-byte round trip, with the original deleted and the hash and size recorded;
- the blob is inert: `.pvq`, starts with `PoisAVq1` not `MZ`, contains none of the original's marker bytes, no leftover temporaries;
- one flipped bit in the blob: restore fails with a decryption error and writes nothing;
- a blob copied under another item's id fails (id is authenticated);
- wrong key fails;
- restore refuses to overwrite without `force`, restores to another path (creating folders), and overwrites with `force`;
- list and delete;
- ids that try to escape the vault are refused;
- a read-only original is still deleted;
- the vault works through the response engine's `Quarantine` trait;
- path comparison ignores case, `\\?\` prefixes and trailing separators;
- a file at the root of a drive or share can be restored there.

Windows integration tests (9, no admin, plus 1 that needs admin):

- DPAPI user scope: the key file is created wrapped (not 32 raw bytes), reopening unwraps the same key and restores an item, and a damaged key file is refused;
- DPAPI machine scope: create and reopen;
- locked original: with the file held open without delete sharing (as a running program's image is), quarantine still stores and verifies the encrypted copy, records `Remains`, and the original is still there;
- quarantine of `Downloads\evil.exe` after `Downloads` was replaced by a junction to another folder is refused, and the file there is untouched;
- restore is refused (with and without `force`) when the target's folder, or a folder higher up, is a junction, and nothing is written under the junction's target;
- a file that can be read but not deleted (Everyone denied delete, and delete-child on its folder) is still stored, and recorded as `Remains`;
- a forced restore replaces the file and leaves no temporary files; a forced restore onto a folder fails, keeps the folder and the item;
- elevated only (`#[ignore]`, run with `--ignored` as admin): a locked original never appears in `PendingFileRenameOperations`.

## Limits

- **Folder permissions.** With a machine-scope key, the vault folder's ACL is what keeps other local users and programs from unwrapping the key and decrypting items. The service locks `%ProgramData%\PoisAV` down to SYSTEM and Administrators ([service.md](service.md)); a vault elsewhere isn't protected that way. Original file permissions (ACLs) aren't recorded yet; a restored file gets the default permissions of its folder.
- **Running programs.** A running program's file can't be deleted. The response engine kills first so this rarely matters, but a file in use by something else stays where it is (`Remains`); it is not deleted at restart.
- **Links on the way.** Quarantine and restore refuse paths that go through a junction or symbolic link, and paths whose real location differs (such as `subst` drives). OneDrive placeholders and other non-redirecting reparse points are fine. Restore a refused item with `--to` to a plain folder.
- **Untested here:** deleting on FAT/exFAT (falls back to the plain delete) and OneDrive folders weren't available on the test machine.
- **Whole file in memory.** Files are read and encrypted in memory, which is fine for programs but not for multi-gigabyte files.
- **No recovery without the key.** If `vault.key` is lost or damaged, or Windows' DPAPI keys are reset (for example by reinstalling Windows), the vault's contents can't be decrypted.
