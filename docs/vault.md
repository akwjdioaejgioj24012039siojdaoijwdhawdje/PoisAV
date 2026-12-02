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

1. Read the file and compute its SHA-256.
2. Encrypt it and write the blob (to `*.tmp`, then rename, so a crash never leaves a half-written blob under the real name).
3. **Verify**: read the blob back from disk, decrypt it in memory and compare the SHA-256 with step 1. If anything differs, the blob is removed and the original is left untouched.
4. Write the JSON record, with the original marked "not deleted yet", so a crash after this point can't lose track of the item.
5. Delete the original (clearing the read-only flag first if set) and update the record:
   - `Deleted`;
   - `DeleteAtReboot { error }` if the file is in use: `MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)` asks Windows to delete it at the next restart. This needs administrator rights;
   - `Remains { error }` if neither worked. The original is still there, and the record says so.

The record holds: `id`, `original_path`, `sha256`, `size`, `quarantined_at_unix_ms`, `reason` and `original` (the status above). When the response engine quarantines a killed program, `reason` names the process, the time its evidence was captured and the trust engine's reasons, linking the item to its evidence record.

The vault plugs into the response engine through `poisav_response::Quarantine`; `poisav respond` uses it, falling back to the stub (and saying so) if the vault can't be opened.

## Restoring and deleting

`Vault::restore(id, to, force)`:

1. Decrypt (fails on tampering or a wrong key) and check the SHA-256 against the record.
2. Pick the target: `to`, or the original path. If it exists and `force` isn't set, refuse.
3. Create missing parent folders, write the file (`*.tmp` then rename).
4. Read it back and check the SHA-256 again. On a mismatch the file is removed and an error returned.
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

Unit tests (11, temporary folders and fixed test keys):

- byte-for-byte round trip, with the original deleted and the hash and size recorded;
- the blob is inert: `.pvq`, starts with `PoisAVq1` not `MZ`, contains none of the original's marker bytes, no leftover temporaries;
- one flipped bit in the blob: restore fails with a decryption error and writes nothing;
- a blob copied under another item's id fails (id is authenticated);
- wrong key fails;
- restore refuses to overwrite without `force`, restores to another path (creating folders), and overwrites with `force`;
- list and delete;
- ids that try to escape the vault are refused;
- a read-only original is still deleted;
- the vault works through the response engine's `Quarantine` trait.

Windows integration tests (3, no admin):

- DPAPI user scope: the key file is created wrapped (not 32 raw bytes), reopening unwraps the same key and restores an item, and a damaged key file is refused;
- DPAPI machine scope: create and reopen;
- locked original: with the file held open without delete sharing (as a running program's image is), quarantine still stores and verifies the encrypted copy, records `Remains` (or `DeleteAtReboot` when elevated), and the original is still there.

## Limits

- **Folder permissions.** With a machine-scope key, the vault folder's ACL is what keeps other local users and programs from unwrapping the key and decrypting items. The service locks `%ProgramData%\PoisAV` down to SYSTEM and Administrators ([service.md](service.md)); a vault elsewhere isn't protected that way. Original file permissions (ACLs) aren't recorded yet; a restored file gets the default permissions of its folder.
- **Running programs.** A running program's file can't be deleted. The response engine kills first so this rarely matters, but a file in use by something else stays where it is until a restart (with admin) or for good (without admin). The record says which.
- **Restoring over a pending delete.** If an item's original is scheduled for deletion at restart and it is restored to the same path with `--force`, Windows will still delete it at the next restart.
- **Whole file in memory.** Files are read and encrypted in memory, which is fine for programs but not for multi-gigabyte files.
- **No recovery without the key.** If `vault.key` is lost or damaged, or Windows' DPAPI keys are reset (for example by reinstalling Windows), the vault's contents can't be decrypted.
