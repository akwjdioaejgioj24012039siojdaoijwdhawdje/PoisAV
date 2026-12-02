# How PoisAV locks away a malicious program

*A plain-language explanation of the quarantine vault, written as source material for a paper. The technical reference is [../vault.md](../vault.md).*

## 1. What quarantine means

Once PoisAV has killed a malicious program, the program's file is still sitting on the disk. If it's left there, it could be started again, by the user, by an autostart entry PoisAV missed, or by other malware.

The obvious fix is to delete it. But deleting has two problems:

- **Mistakes happen.** If PoisAV got it wrong and the program was legitimate, deleting it loses something the user needed. A security tool that destroys things it can't give back gets switched off.
- **Evidence matters.** An expert investigating the attack may want the actual file, to see what it did and how to recognise it.

**Quarantine** is the middle path: the file is taken out of circulation, made harmless and locked away, but kept, so it can be given back or examined later. The place it's kept is called the **vault**.

## 2. Why encrypt it

PoisAV doesn't just move the file into a folder. It **encrypts** it first, which scrambles its contents with a secret key so that, without the key, they look like random noise.

This makes the stored copy **inert**:

- **It can't run.** Windows recognises programs by the first bytes of the file. An encrypted file has none of those, so double-clicking it does nothing. It also gets a made-up file extension, `.pvq`, that no program is set up to open.
- **It can't be found by accident.** Other security tools scanning the disk won't keep raising alarms about it, because the malicious code isn't recognisable any more.
- **It can't be quietly changed.** The encryption method PoisAV uses (AES-256-GCM) also acts as a seal: if even one bit of the stored file is altered, decryption fails and PoisAV refuses to restore it, instead of handing back something that was tampered with.

Every file is encrypted with its own random starting value (a **nonce**), so two quarantined copies of the same program don't look alike in the vault.

## 3. Why DPAPI

Encryption is only as good as the place the key is kept. If the key sat next to the vault in plain form, anyone who copied the folder would have both the lock and the key.

Windows has a built-in service for exactly this problem, the **Data Protection API (DPAPI)**. A program hands DPAPI a secret, and DPAPI encrypts it with a key that Windows itself manages and never stores where programs can read it. Later, the program asks DPAPI to unlock it again, and Windows only agrees on the same computer (and, if chosen, for the same user).

PoisAV generates its vault key once, at random, and stores it protected by DPAPI. So:

- the vault and its key can't be used on another computer. A stolen backup or disk image is useless;
- PoisAV never has to ask the user for a password, or hide one in its own files.

There's an honest limit here. When PoisAV runs as a background service, it uses DPAPI's "this computer" setting, so that the key works whoever is logged in. That means any program on the same computer could ask DPAPI to unlock it, so the vault folder itself must be locked down so that only the system and administrators can read it. Installing the PoisAV service sets those folder permissions, as explained in [07-service.md](07-service.md).

## 4. Why verify before deleting

The order of steps matters more than anything else in the vault:

1. Read the original file and take its **fingerprint** (a SHA-256 hash, which changes completely if a single byte changes).
2. Encrypt it and save the encrypted copy in the vault.
3. **Read the encrypted copy back from disk, decrypt it, and compare its fingerprint with the original.**
4. Only if they match, **delete the original.**

Step 3 exists because writing to a disk can fail in quiet ways: a full disk, a faulty drive, another program interfering. If PoisAV deleted the original first and the saved copy turned out to be broken, the file would be lost for good, and with it any chance of undoing a false alarm. By checking that the copy really can be turned back into the exact original before deleting anything, PoisAV makes sure there is never a moment when the only good copy is gone.

PoisAV also writes down what it did *before* deleting the original. If the computer crashes halfway through, the vault still knows about the item.

### When the file can't be deleted

A program's file can't be deleted while it's running, or while something else has it open. The response engine kills the program first, so this is rare. If it happens anyway, PoisAV keeps the encrypted copy and asks Windows to delete the original at the next restart (which needs administrator rights). If even that isn't possible, it records that the original is still there, so the user can be told.

## 5. Each quarantined item's record

Next to every encrypted file, PoisAV keeps a small record:

- where the file came from;
- its fingerprint and size;
- when it was quarantined;
- **why**: which process was killed, when its evidence was collected, and the trust engine's reasons. This links the stored file back to the evidence record from the response engine;
- whether the original was deleted, will be deleted at restart, or is still there.

## 6. Giving it back, or getting rid of it

Three things can be done with a quarantined item:

- **List** everything in the vault.
- **Restore** it: PoisAV decrypts it, checks the fingerprint, and puts it back where it was or in a chosen folder. It won't overwrite a file that's already there unless told to. After writing, it checks the fingerprint once more, so the user knows the restored file is exactly the original. The item then leaves the vault.
- **Delete** it permanently.

## 7. Trying it

```
poisav quarantine list
poisav quarantine restore <ID> [--to PATH] [--force]
poisav quarantine delete <ID>
```

In testing on the development PC, PoisAV killed a running program in the Temp folder, encrypted it into the vault and deleted the original. The vault listed it with the reason it was killed. A test file restored from the vault matched the original exactly. The encrypted copy on disk started with PoisAV's own label rather than the bytes that mark a Windows program.

Automated tests check every time the code changes that:

- a file comes back byte for byte;
- the stored copy contains none of the original's contents;
- a single changed bit in the stored copy is detected;
- the wrong key can't open it;
- a file that is locked open is still safely stored and recorded.

## 8. Limits

- **The folder must be locked down.** As explained in section 3, the vault relies on folder permissions that the service sets when it is installed. A vault made by the command-line tool somewhere else has ordinary permissions.
- **Original permissions aren't kept.** A restored file gets the default permissions of the folder it's restored to.
- **Losing the key loses the vault.** If the key file is damaged or Windows is reinstalled, quarantined files can't be decrypted any more. That's the price of keeping them safe from everyone else.
- **Very large files** are encrypted in memory. That's fine for programs, but the vault isn't designed for multi-gigabyte files.
