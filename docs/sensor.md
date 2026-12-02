# File-access sensor

The sensor watches file activity on the whole machine through Event Tracing for Windows (ETW) and reports when a process touches a decoy. The code lives in `crates/poisav-sensor-etw`. For a plain-language walk-through, see [explained/03-etw-sensor.md](explained/03-etw-sensor.md).

## Pipeline

```
Kernel ──ETW──▶ EtwSource ──RawFileEvent──▶ Tracker ──DecoyAccess──▶ channel ──▶ poisav watch / service
                 (parse)                   (map + filter)
```

- **`EtwSource`** runs a real-time ETW session named `PoisAV-FileSensor` on the Microsoft-Windows-Kernel-File provider. It parses each event into a `RawFileEvent`.
- **`Tracker`** decides whether an event concerns a decoy and turns it into a `DecoyAccess { pid, tid, path, kind, timestamp }`.
- **`Sensor`** wires a source to a tracker and returns a `Receiver<DecoyAccess>`.

The source is behind the `EventSource` trait, so the tracker and sensor are unit-tested with scripted events, without ETW or admin rights.

## What the provider offers

Everything below was read from the provider manifest on this Windows 11 machine with `wevtutil gp Microsoft-Windows-Kernel-File /ge /gm /f:xml` and `Get-WinEvent -ListProvider Microsoft-Windows-Kernel-File`, not taken from memory.

- Provider: `Microsoft-Windows-Kernel-File`, GUID `EDD08927-9CC4-4E65-B970-C2560FB5C289`, analytic channel only.

Keywords:

| Keyword | Mask | Enables |
|---|---|---|
| `KERNEL_FILE_KEYWORD_FILENAME` | 0x10 | NameCreate (10), NameDelete (11) |
| `KERNEL_FILE_KEYWORD_FILEIO` | 0x20 | Create, Cleanup, Close, Read, Write, SetInformation, SetDelete, Rename, DirEnum, Flush, QueryInformation, FSCTL, DirNotify and more |
| `KERNEL_FILE_KEYWORD_OP_END` | 0x40 | OperationEnd (24) |
| `KERNEL_FILE_KEYWORD_CREATE` | 0x80 | Create (12) |
| `KERNEL_FILE_KEYWORD_READ` | 0x100 | Read (15) |
| `KERNEL_FILE_KEYWORD_WRITE` | 0x200 | Write (16) |
| `KERNEL_FILE_KEYWORD_DELETE_PATH` | 0x400 | DeletePath (26) |
| `KERNEL_FILE_KEYWORD_RENAME_SETLINK_PATH` | 0x800 | RenamePath (27), SetLinkPath (28) |
| `KERNEL_FILE_KEYWORD_CREATE_NEW_FILE` | 0x1000 | CreateNewFile (30) |

Events the sensor uses (fields as in version 1 of each event):

| ID | Task | Fields |
|---|---|---|
| 12 | Create | Irp, FileObject, IssuingThreadId, CreateOptions, CreateAttributes, ShareAccess, **FileName** |
| 14 | Close | Irp, FileObject, FileKey, IssuingThreadId |
| 15 | Read | ByteOffset, Irp, FileObject, FileKey, IssuingThreadId, IOSize, IOFlags, ExtraFlags |
| 16 | Write | same as Read |
| 18 | SetDelete | Irp, FileObject, FileKey, ExtraInformation, IssuingThreadId, InfoClass |
| 19 | Rename | same as SetDelete |
| 26 | DeletePath | as SetDelete, plus **FilePath** |
| 27 | RenamePath | as Rename, plus **FilePath** |

Version 0 of these events has `ThreadId` (a pointer-sized field) in place of `IssuingThreadId`. The sensor takes the process and thread ids from the ETW event header instead, which is the same in both versions.

## Session setup

- **Keywords:** FILEIO | CREATE | READ | WRITE | DELETE_PATH | RENAME_SETLINK_PATH. FILEIO is needed because Close, SetDelete and Rename are only enabled by it.
- **Event-ID filter:** FILEIO also turns on many events we don't need, such as directory listings and metadata queries. An event-ID filter (12, 14, 15, 16, 18, 19, 26, 27) drops those inside the kernel, before they reach the buffers.
- **Buffers:** 64 KB each, 32 minimum, 256 maximum, flushed every second.
- **Named session:** `PoisAV-FileSensor`. ETW sessions outlive the process that started them, so on start the sensor stops any stale session with the same name. Stopping the sensor, or dropping it, stops the session. `poisav watch` stops it on Ctrl+C.
- **Admin rights:** kernel providers can only be enabled by an elevated process. The sensor checks the process token first and returns a clear `NotElevated` error rather than a raw ETW failure.

## Mapping events to decoys

Only Create (and the two `*Path` events) name the file. Reads, writes, renames, deletes and closes carry only `FileObject`, the kernel address of one open instance of a file. So:

1. On **Create**, the path is converted from `\Device\HarddiskVolumeN\...` to `C:\...`, using `QueryDosDeviceW` for each drive letter. It is then lower-cased and looked up in a hash map of decoy paths. If it's a decoy, the `FileObject` is remembered.
2. **Read / Write / SetDelete / Rename** look up their `FileObject`. If it belongs to a decoy, they become `Read`, `Write`, `Delete` or `Rename`.
3. **DeletePath / RenamePath** use the `FileObject` if known. Otherwise they match the `FilePath` field directly, which catches files opened before the sensor started.
4. **Close** forgets the `FileObject`. Its address can be reused for another file afterwards. A Create for a non-decoy on a remembered address also forgets it, in case a Close was missed.

Memory stays small because only decoy opens are remembered, not every file. The map is also capped (4096 entries by default) and drops the oldest entry when full.

Each kind of access is reported **once per open**. A program that reads a decoy in a hundred chunks produces one `Read`, not a hundred. A new open of the same file is reported again.

The sensor ignores its own process by default, so PoisAV reading its own decoys (for example `verify`) doesn't raise alarms.

## What can and can't be told apart

- **Open without reading.** The Create event has no `DesiredAccess` field, so the sensor can't tell from the open alone whether the caller wants to read, write or only look at attributes. Explorer, thumbnailers, search, backup and antivirus open files without reading them. So by default an open is **not** reported; only what happens next (read, write, rename, delete) is. `poisav watch --opens` shows opens too.
- **Opens that destroy content.** These are visible from `CreateOptions`. A disposition of supersede, overwrite or overwrite-if (top byte 0, 4 or 5) truncates the file, so it's reported as `Write`. `FILE_DELETE_ON_CLOSE` (0x1000) is reported as `Delete`.
- **SetDelete.** This is reported as `Delete`, though in principle a program can set and then clear the delete flag. The event's `InfoClass` doesn't say which.
- **Rename paths.** It isn't yet confirmed whether `FilePath` in RenamePath is the old or the new name. The sensor relies on the `FileObject` mapping where it can, so this only matters for files opened before the sensor started.
- **Alternate data streams.** A path such as `bait.txt:Zone.Identifier` is not treated as the decoy itself.

## Limits

- **After the fact.** ETW reports an operation after the kernel has handled it. A user-mode sensor can't block the first read or write; it can only react quickly. This is the trade-off accepted in [ADR 0001](adr/0001-user-mode-first.md). Decoys that sort first keep the damage before the reaction small.
- **Delivery delay.** Real-time sessions deliver events in buffers, flushed at least once a second. Measured steady-state delay is about 12 ms (see [Measurements](#measurements)). The first event after the session starts took about half a second. When the machine is quiet, a lone event can wait for the one-second flush.
- **Dropped events.** If the system produces events faster than the sensor consumes them, ETW drops whole buffers and counts them as lost. At the measured load (2000 decoy reads in under 0.1 s, on top of normal desktop activity) nothing was lost. Much heavier load is still untested. A future version should read the session's lost-event count and raise an alert, because heavy file activity is itself suspicious.
- **Memory-mapped files.** A program that maps a file into memory reads it through page faults, not read requests. Not yet tested; it may only show the Create.
- **Process attribution.** The process id comes from the event header. For synchronous I/O that is the caller. Some operations, such as lazy writes from the cache or closes after the last handle goes away, can be attributed to the System process (pid 4). Kernel-level ransomware is out of scope.
- **Needs admin.** This is fine for the eventual Windows service, which runs as LocalSystem. Developers must run `poisav watch` from an elevated terminal.

## Running it

```
# elevated terminal
poisav decoys plant --dir C:\Temp\bait --count 5
poisav watch
```

Live tests (elevated):

```
cargo test -p poisav-sensor-etw --test live_etw -- --ignored --nocapture --test-threads=1
```

`reading_a_decoy_is_reported_within_two_seconds` plants a decoy, starts the sensor, reads the file and expects a `Read` (or `Open`) within two seconds. `throughput_and_latency` reads decoys 2000 times and prints how many reads were reported and the kernel-to-sensor delay.

## Measurements

Pois ran the live tests on 2 December 2026 on an Acer Nitro laptop running Windows 11, with Rust 1.100.1. This was an unoptimized debug build; release-build numbers are still to be measured.

| Test | Result |
|---|---|
| First decoy read after the session started | Reported as `Read` after 520.9 ms |
| 2000 decoy reads (one open, read and close each) | Done in 88.5 ms |
| Read events reported | 2000 of 2000 (100%), all received 103.3 ms after the first read |
| Kernel-to-sensor delay | median 12.12 ms, 95th percentile 16.09 ms, max 16.38 ms |

How to read these:

- **The first event is slower** because the session is still warming up. The provider is being enabled and the first buffer has to fill or be flushed. The test waits 1.5 s after starting before reading, and the first event still took about half a second.
- **Steady state is about 12 ms** from the kernel logging the read to the sensor holding a `DecoyAccess`. The spread is small: 95% arrived within 16 ms.
- **Cached reads are seen.** Rereading five small files 2000 times is almost certainly served from the file cache after the first read of each, and every read still produced a Read event. So Kernel-File reports cached reads, not just reads that go to disk. This settles one open question for normal reads; memory-mapped reads are still untested.
- **No loss at this load.** 2000 events in under a tenth of a second were all delivered.
