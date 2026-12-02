# Decoy files

Decoys are the heart of PoisAV. They are fake files that look worth stealing or encrypting, such as `passwords.txt`, `bank_accounts.csv` or `crypto_wallet_seed.txt`. No legitimate program has a reason to open them, so when something does, that's a strong signal. The code lives in `crates/poisav-decoys`.

## What a decoy looks like

There are ten kinds of bait, all plain text or CSV for now: passwords, bank accounts, a wallet recovery phrase, tax notes, server access notes, VPN details, a client list, two-factor recovery codes, payroll and ID document notes.

The contents are generated when the decoy is planted: random names, made-up passwords, IBAN-shaped numbers with random check digits and `example.com` addresses. Nothing is real. The templates also avoid formats that secret scanners look for, such as cloud access keys or private key blocks, so the repository and the decoys don't set off other security tools.

Every decoy contains a unique canary token: 128 random bits written as hex. The token ties a file to its registry entry. A later version could also use it to recognise a decoy's contents if they turn up somewhere they shouldn't, for example in a file being uploaded. Nothing does that yet.

## Names that sort first or last

Ransomware usually walks a folder in the order the file system lists it and encrypts as it goes. If a decoy is the first file it reaches, PoisAV can stop it before it touches the user's real files.

So about half the decoys get a prefix that sorts before ordinary names, and some get one that sorts after:

- Early: `!`, `!!`, `0_`, `00_`. NTFS lists names in upper-cased code-point order, so `!` and digits come before letters. An underscore sorts after capital letters, so it's no good for this.
- Late: `zz_`, `zzz_`. These catch tools that walk folders in reverse.

Each name is picked at random from a small pool for its kind (three or four names), and the prefix is random too, so two installs usually end up with different file names. The random number generator can be seeded, which keeps tests reproducible.

## Why decoys aren't hidden

Hidden files are easy to skip. Some ransomware ignores hidden and system files to avoid breaking Windows, and data thieves look for files a person would open. A hidden decoy would be missed by exactly the programs it's meant to catch, so decoys are ordinary, visible files.

To keep them believable, their creation and modified times are set to a random point one to three years in the past.

They do get the "not content indexed" attribute. That stops Windows Search from reading them, so the indexer doesn't trigger a false alarm and decoys don't show up in the user's search results.

## Why sync folders are skipped

PoisAV refuses to plant in OneDrive, Dropbox or Google Drive folders and reports why. A decoy there would be:

- uploaded to the cloud and copied to the user's other devices, where PoisAV isn't tracking it
- read constantly by the sync client, which would look like an attack
- shared with anyone the folder is shared with

OneDrive folders come from the `OneDrive`, `OneDriveCommercial` and `OneDriveConsumer` environment variables. Any path containing a folder named `Dropbox`, `Google Drive`, `My Drive` or starting with `OneDrive` is also refused.

## The registry

Every decoy is recorded in a JSON file: its path, the SHA-256 of its contents, its token, its kind and when it was planted. The registry is written to a temporary file and then renamed over the old one, so a crash can't leave it half-written.

Operations:

- **plant** creates decoys in a folder that already exists. It never overwrites an existing file.
- **list** shows every decoy.
- **verify** reports each decoy as intact, missing or modified.
- **remove_all** is for uninstalling. It deletes only files that are in the registry *and* whose contents still match the recorded hash. A changed file might now hold something of the user's, so it's left alone and reported. Nothing outside the registry is ever deleted.
- **rotate** removes the current decoys and plants fresh ones in the same folders, with new names, contents and tokens.

## Where decoys go

The library takes explicit folders, which keeps it testable. A helper, `user_target_folders`, looks up the user's Documents, Desktop and Pictures folders through Windows' known-folder API. Nothing calls it yet: the service plants decoys only where an administrator points `poisav decoys plant --service`.

## Trying it

The `poisav` CLI has developer commands. Use a throwaway folder; it has to exist first:

```
mkdir C:\Temp\decoy-test
poisav decoys plant --dir C:\Temp\decoy-test --count 5
poisav decoys list
poisav decoys verify
poisav decoys remove
```

`--registry <FILE>` picks the registry file. The default is `poisav-decoys.json` in the current folder.
