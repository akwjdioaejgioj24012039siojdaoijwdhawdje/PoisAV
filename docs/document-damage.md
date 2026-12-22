# Watching for damaged documents

The decoy trap needs ransomware to touch a decoy. This second detector covers the case where it doesn't: it notices a program that changes many of the user's documents, checks whether they still look like documents, and freezes the program if they don't.

It is on by default (`watch_documents = true` in `config.toml`) and works with or without decoys. The watch-only trial applies to it like to everything else.

## How it works

1. **Counting** (`crates/poisav-sensor-etw/src/changes.rs`). The file sensor already receives every open, write, rename and delete on the PC. For each process, `ChangeTracker` counts how many *different* documents it changed. A document is a file with one of about 50 common extensions, such as `.docx`, `.pdf`, `.jpg` or `.zip`. Added suffixes are looked past, so `report.docx.locked` counts as `report.docx`.
2. **When to look.** At 10 changed documents, the process gets a closer look. If its files are fine, the next look comes after 20 more, then 40, 80 and from then on every 160, so a backup of thousands of files costs little. After a minute without a look it starts at 10 again. Changes add up as long as the process changes something at least every 10 minutes, so going slowly doesn't avoid it.
3. **Looking** (`crates/poisav-service/src/damage.rs`). PoisAV reads the first 4 KB of the latest 16 documents. For one that is gone or emptied, it reads the copies with a suffix added to the name instead; next to an intact document, a scrambled copy may be an encrypted backup. A file passes if it starts like a known file type or is readable text. Encrypted data does neither: about one byte in nine is a control character, while text has almost none. A video, archive or PDF that is all zeros isn't judged, because downloads reserve their space first.
4. **Acting.** If at least 5 no longer look like documents, the decision table gets a `Damage` access.

| Program | Decision |
|---|---|
| on the allowlist | **Warn** |
| anything else, signed or not | **SuspendAndAsk** |

Even an unsigned program from Downloads is frozen, not killed. File contents are strong evidence but not as clear as a touched decoy. A freeze stops the damage at once, and if it was a mistake an administrator can resume the program with nothing lost. If the same program also touches a decoy, the incident escalates and the usual rules apply, which can mean a kill.

The check runs on its own thread, with at most four at a time. A slow disk, or a program that makes opening its files hang, can't hold up the decoy trap. If a check has to be skipped, event 3002 says so.

## Who changed the file

Windows writes cached and memory-mapped data to disk from its own System process (pid 4). Such a write is counted for the program that opened the file. How reliably this catches memory-mapped writing has not been measured yet.

## Privacy

Only the first 4 KB of changed documents are read, only in memory, and only to answer "does this still look like a document?". Contents are never logged, stored or sent. The *names* of damaged files are written to the log and the incident record. Files that exist only in the cloud are not downloaded.

## Limits

- **A few files are lost first.** The first look comes after 10 documents.
- **It looks only at the start of a file.** Ransomware that leaves the first 4 KB alone, puts a believable header in front, or writes its output as text (such as Base64) passes.
- **Completely new names.** If a file is replaced by one with an unrelated name, there is nothing to compare, so it isn't counted as damaged.
- **Wiped videos and archives.** Files of these types that are overwritten with zeros pass, because they look like unfinished downloads.
- **One process at a time.** Work spread over many short-lived processes is counted separately for each.
- **Other file types.** Source code, databases without a common extension and similar files aren't watched.
- **False alarms are not measured yet.** A program that encrypts many documents on purpose, keeping their names, looks the same as ransomware and will be frozen.

## Tests

Unit tests cover counting, the look at file contents (real formats, text in several encodings, noise, zeros) and the pipeline. Two end-to-end tests run in CI: `e2e_encrypt_without_decoys_is_frozen` runs the simulator in a folder without decoys, and `e2e_copying_and_zipping_documents_is_left_alone` copies, zips and renames 60 documents and expects silence. See [testing.md](testing.md).
