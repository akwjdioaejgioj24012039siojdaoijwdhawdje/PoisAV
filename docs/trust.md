# Trust engine

`crates/poisav-trust` decides what to do when a process touches a decoy. The sensor reports *who* (process id and executable path) and *what* (open, read, write, rename, delete). The trust engine adds three facts about the program, then applies a fixed decision table.

A plain-language version is in [explained/04-trust-engine.md](explained/04-trust-engine.md).

## Pipeline

```
executable path ──► signature check ──┐
                ──► location class  ──┼──► Facts ──► decide() ──► Verdict { decision, reasons, deciding_reason }
                ──► allowlist match ──┤
parent path     ──► genuine Explorer? ┘
```

- `SignatureVerifier` (trait) checks the signature. `WindowsVerifier` is the real one and calls `WinVerifyTrust`.
- `Locations::classify` labels the path as protected or user-writable.
- `Allowlist::find` matches the path *and* the verified signer against the rules.
- `policy::decide` is pure: it never touches Windows, so every row of the table is unit-tested with made-up facts.
- `TrustEngine` ties these together and caches signature results.

## Signatures

Windows programs are signed in one of two ways, and the verifier checks both.

**Embedded (Authenticode).** The signature sits inside the file, in the PE certificate table. `WinVerifyTrust` with `WTD_CHOICE_FILE` hashes the file (excluding the signature itself), checks the hash against the signed one, then builds and checks the certificate chain.

**Catalog.** Many files that ship with Windows carry no signature at all. Instead, their hash is listed in a signed catalog file (`.cat`) under `System32\CatRoot`. The verifier:

1. opens a catalog admin context with `CryptCATAdminAcquireContext2`, SHA-256 first, then SHA-1 for older catalogs;
2. hashes the file with `CryptCATAdminCalcHashFromFileHandle2`;
3. finds a catalog that lists that hash with `CryptCATAdminEnumCatalogFromHash`;
4. verifies the catalog's own signature with `WinVerifyTrust` and `WTD_CHOICE_CATALOG`, naming the file as the member.

The embedded check runs first. Only if Windows reports *no signature* does the catalog lookup run.

The leaf signer's name comes from the verified state (`WTHelperProvDataFromStateData`, then `WTHelperGetProvSignerFromChain`, then `CertGetNameStringW`). The state is always released with `WTD_STATEACTION_CLOSE`.

### Result

| `SignatureStatus` | Meaning |
|---|---|
| `Signed { signer, source, revocation_unchecked }` | The signature holds. `source` is `Embedded` or `Catalog`. |
| `Unsigned` | No embedded signature, and no catalog lists the file's hash. |
| `Invalid { reason }` | There is a signature, but it doesn't hold. |

`Invalid` covers: a revoked certificate, an expired certificate without a valid timestamp, an untrusted root, a broken chain, a file changed after signing (bad digest), an explicitly distrusted certificate, and a certificate not valid for code signing. An `Invalid` program is treated exactly like an unsigned one.

### Revocation

Revocation is checked for the whole chain except the root (`WTD_REVOKE_WHOLECHAIN` plus `WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT`), using cached data only (`WTD_CACHE_ONLY_URL_RETRIEVAL`). The trust engine runs while a possible attack is in progress, so it must not wait on the network.

- A certificate **known** to be revoked is always `Invalid`.
- If Windows **can't tell** (offline with nothing cached), the result is `Signed` with `revocation_unchecked: true`, and the verdict's reasons say so. Treating "unknown" as "revoked" would turn every offline laptop into a stream of false alarms.

### Expiry

Code-signing certificates expire, but a signature made while the certificate was valid stays valid if it was **timestamped** by a trusted time-stamping service. `WinVerifyTrust` enforces this: an expired certificate with no timestamp returns `CERT_E_EXPIRED`, which becomes `Invalid`.

### What this PC showed

Checked on Windows 11 (build 26300) with `Get-AuthenticodeSignature` and with the integration tests:

| Program | Signer | How |
|---|---|---|
| `System32\notepad.exe`, `SearchIndexer.exe` and friends | Microsoft Windows | catalog |
| `explorer.exe` | Microsoft Windows | embedded |
| `Program Files\Windows Defender\*.exe` | Microsoft Windows | catalog |
| `ProgramData\Microsoft\Windows Defender\Platform\*\*.exe` | Microsoft Windows Publisher or, since late 2026, Microsoft Windows | embedded |

Two Microsoft signer names exist, which is why the allowlist rules for Defender list both.

## Location

`Locations::classify` returns `Protected { root }` or `UserWritable { reason }`.

**Protected roots:** `%SystemRoot%`, `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramW6432%`, and `%ProgramData%\Microsoft\Windows Defender\Platform`. Only administrators (or TrustedInstaller) can write there.

**User-writable, checked first:**

- network shares (`\\server\...`) and removable drives;
- folders *inside* Windows that ordinary users can write to, such as `Windows\Temp`, `Windows\Tasks`, `Windows\Tracing`, `System32\Tasks` and `System32\spool\drivers\color`. Malware likes these because the parent folder looks official;
- the user's Temp, Downloads, Desktop, Documents and AppData folders.

Anything else outside the protected roots is also user-writable, by default.

Paths are compared after normalising: lower case, `/` turned into `\`, `\\?\` prefixes removed, trailing `\` dropped, and a folder only matches whole components (`C:\Windows2` is not under `C:\Windows`).

## Allowlist

The allowlist is TOML. Every rule needs a **signer list and a path glob**:

```toml
[[rule]]
name = "Windows Explorer"
signers = ["Microsoft Windows"]
path = '%SystemRoot%\explorer.exe'
```

A program matches a rule only if its signature is `Signed` by one of the listed signers **and** its path matches the glob. The built-in rules (`crates/poisav-trust/default-allowlist.toml`) cover Explorer, Windows Search (`SearchIndexer`, `SearchProtocolHost`, `SearchFilterHost`) and Microsoft Defender in both its install locations.

PoisAV's own `poisav.exe` and `poisav-service.exe` count as allowlisted too, because `poisav scan` reads every file in a folder. They aren't signed yet, so this only applies to the exact files next to the running service, and only if they are in a protected folder.

Rules are checked when loaded. A rule is refused if:

- it has no signer. A name or path alone is never enough;
- its path doesn't start with a literal drive and a literal first folder (so `*\explorer.exe` or `C:\*\x.exe` are refused: they would match a copy anywhere);
- it uses an unknown `%VARIABLE%`.

Globs are case-insensitive, `*` never crosses a `\`, and `{a,b}` lists alternatives.

### Why a name is never trusted alone

Any program can be called `explorer.exe`. A signature alone isn't enough either: catalog signatures are looked up by **hash**, so a byte-for-byte copy of `notepad.exe` dropped into `%TEMP%` is still "signed by Microsoft Windows". The integration test `copy_of_notepad_in_temp_is_a_masquerade` confirms this on a real machine. A Microsoft-signed tool can be misused (for example a signed scripting host running a malicious script), so even a genuine signature says who *built* the program, not what it is *doing*. Only the pair, *right signer in the right protected place*, earns an exemption.

## Decision table

`Decision` is ordered `Ignore < Warn < SuspendAndAsk < Kill`. `decide()` goes through these rows in order and stops at the first that applies:

| # | Condition | Decision |
|---|---|---|
| 1 | pid 0 or 4 (the kernel, "System") | **Warn**: needs more context |
| 2 | executable unknown (process gone, or protected) | **SuspendAndAsk** |
| 3 | matches an allowlist rule | **Ignore** if it opened or read the decoy, **Warn** if it wrote, renamed or deleted it |
| 4 | unsigned, invalid signature, or user-writable location | **Kill** |
| 5 | write, rename or delete | **SuspendAndAsk** |
| 6 | parent is the genuine Explorer (open or read only) | **Warn** |
| 7 | anything else (signed, protected, not allowlisted) | **SuspendAndAsk** |

One more access, `Damage`, means the process damaged many ordinary documents ([document-damage.md](document-damage.md)). Rows 1 to 3 apply to it (an allowlisted program gets **Warn**); everything else is **SuspendAndAsk**, never a kill.

Notes:

- **Row 1.** Kernel-File events are sometimes credited to the System process for work it does on behalf of others, such as cache write-backs and closing files after the last handle goes. The kernel can't be suspended or killed, and the event says nothing about who is really responsible. The response layer will need to link the event to the process that opened the file.
- **Row 4** applies to any access, even a read. Reading a decoy is how a thief finds valuables; a program running from Downloads has no business there.
- **Row 5.** Changing, renaming or deleting a decoy is never normal, even for a trusted program started by the user. The process is frozen, not killed, because a trusted program can be hijacked, and the user should decide.
- **Row 6.** "Parent is Explorer" means the parent's path is exactly `%SystemRoot%\explorer.exe` *and* it is validly signed. A fake `explorer.exe` elsewhere doesn't count. This is the "user double-clicked the file" case.
- Every verdict carries plain-language `reasons`, in the order they were considered, for the user-facing report, and a `deciding_reason`: the one that decided the row. For a kill that is the untrusted fact (unsigned, invalid signature, user-writable location; joined with "; " if more than one); for the other rows it is the reason added for that row. The service log and `poisav incidents` show this one.

## Cache

Checking a signature means hashing the file and possibly searching catalogs, so results are cached. The key is `(normalized path, size, last-write time)`: if the file is replaced or modified, the key changes and it is checked again. The parent Explorer check uses the same cache.

## Trying it

```
poisav trust check <EXE> [--parent <EXE>] [--access open|read|write|rename|delete] [--pid N] [--allowlist FILE]
```

No administrator rights are needed. On the development PC (2 December 2026):

```
> poisav trust check C:\Windows\System32\notepad.exe
Program:   C:\Windows\System32\notepad.exe
Signer:    signed by "Microsoft Windows" (catalog signature)
Location:  protected (under C:\WINDOWS)
Allowlist: no matching rule
Access:    read
Decision:  suspend the process and ask the user
Reasons:
  - the program is signed by "Microsoft Windows" (catalog signature)
  - it is installed in a protected folder (C:\WINDOWS)
  - it read a decoy file
  - it is signed and installed, but not on the allowlist

> poisav trust check %TEMP%\poisav-masq\notepad.exe        (a copy of notepad)
Signer:    signed by "Microsoft Windows" (catalog signature)
Location:  user-writable (in the Temp folder)
Allowlist: no matching rule
Decision:  kill the process

> poisav trust check target\debug\poisav-simulator.exe
Signer:    unsigned
Location:  user-writable (in the Downloads folder)
Decision:  kill the process

> poisav trust check C:\Windows\explorer.exe
Allowlist: rule "Windows Explorer"
Decision:  ignore (log only)

> poisav trust check C:\Windows\System32\notepad.exe --parent C:\Windows\explorer.exe
Parent:    C:\Windows\explorer.exe (genuine Windows Explorer)
Decision:  warn the user

> ... the same with --access write
Decision:  suspend the process and ask the user

> poisav trust check C:\Windows\System32\notepad.exe --pid 4 --access write
Decision:  warn the user
  - process 4 is the Windows kernel (System); it wrote to the decoy, possibly on behalf of another program. ...
```

(Some lines trimmed.)

## Tests

- Unit tests: every row of the decision table, the masquerade case, allowlist parsing and refusals, location classes, and the cache.
- 5 Windows integration tests (`tests/windows_signatures.rs`) using real files: notepad is catalog-signed and protected; Explorer is allowlisted; a temp copy of notepad still verifies but is killed; a fresh Rust binary is unsigned; a copy of notepad with one byte flipped does not verify.

## Limits

- **Revocation is cache-only.** A certificate revoked recently, on a machine that hasn't refreshed its revocation lists, still passes. The verdict says when revocation couldn't be checked at all.
- **Signer names, not certificates.** Rules match the leaf certificate's subject name. A stolen or fraudulently issued certificate with the same name would pass. Pinning certificate thumbprints or issuer chains is a possible later step.
- **The path is the one the sensor saw.** If a process's image is replaced on disk after it started, the check reads the new file. The cache key changes, but the running code may differ from the file.
- **Hijacked trusted programs.** A signed, protected, allowlisted program that has been injected into can still read decoys unnoticed, and changing them is only a warning, because freezing Explorer when someone deletes a decoy by hand would freeze the desktop. The allowlist is kept small for that reason.
- **Parent information** comes from the service, not the sensor: it looks up the parent's image when an event arrives, and only if the parent started before the child (see [service.md](service.md#the-pipeline)). `poisav trust check` takes it by hand with `--parent`.
