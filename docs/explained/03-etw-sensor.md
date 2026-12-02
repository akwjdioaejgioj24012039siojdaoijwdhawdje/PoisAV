# How PoisAV notices someone touching a decoy

*A plain-language explanation of the file-access sensor, written as source material for a paper. The technical reference is [../sensor.md](../sensor.md).*

## 1. The problem

PoisAV plants decoy files: fake `passwords.txt`, `bank_accounts.csv` and so on. No legitimate program has a reason to read them. If something does, it's probably ransomware working through the user's files, or a thief looking for valuables.

That only helps if PoisAV can **see** the moment a decoy is touched. That's the sensor's job. It answers one question, continuously: *which process just read, changed, renamed or deleted one of our decoys?*

## 2. What ETW is

Windows has a built-in system called **Event Tracing for Windows (ETW)**. Think of it as a set of microphones placed throughout Windows by Microsoft. Each microphone is called a **provider**, and it describes one area: networking, processes, the registry, files and so on.

Normally the microphones are switched off and cost almost nothing. A program can create a **session**, a recording that says "turn on these providers and send me what they report". From then on, Windows writes events into memory buffers, and the program reads them in near real time.

ETW is the same machinery Microsoft's own tools use, including parts of Defender. It is:

- **Built in.** Nothing extra to install, and no kernel driver to write or sign.
- **Fast.** The kernel only does work for providers that someone is listening to.
- **Rich.** For file activity it reports who opened which file and what they did with it.

The provider PoisAV listens to is **Microsoft-Windows-Kernel-File**. It reports file operations as the Windows kernel handles them: opens, reads, writes, renames, deletes and closes.

## 3. Reading the manual first

Every ETW provider ships a **manifest**: a description of its events, their numbers and the fields each one carries. Rather than trusting memory or blog posts, we asked this machine's Windows for the manifest (`wevtutil` and `Get-WinEvent -ListProvider`). It confirmed:

- event 12 is **Create** (a file being opened) and carries the file's name
- events 15 and 16 are **Read** and **Write**, but carry *no* name
- event 14 is **Close**
- events 18, 19, 26 and 27 cover deleting and renaming

It also gave the **keywords**: switches that turn groups of events on. This mattered, because it showed an awkward fact: reads and writes don't say which file they are about. Section 5 explains how the sensor deals with that.

## 4. One decoy read, step by step

Say a ransomware process opens `C:\Users\Pois\Documents\!passwords.txt` and reads it.

1. **The kernel opens the file.** Windows creates a *file object*, its internal record of "this process has this file open", and the Kernel-File provider logs a **Create** event. The event contains the file object's address in memory and the file's name, written the way the kernel sees it: `\Device\HarddiskVolume3\Users\Pois\Documents\!passwords.txt`.
2. **The sensor translates the name.** The kernel doesn't use drive letters; `C:` is a convenience for people. The sensor asks Windows (`QueryDosDevice`) which device each letter stands for, and rewrites the path to `c:\users\pois\documents\!passwords.txt`. Windows file names ignore case, so it's lower-cased as well.
3. **The sensor checks the decoy list.** Every decoy path from the registry is kept in a hash table, a structure that answers "is this one of ours?" in a single step, however many decoys there are. This one is, so the sensor notes: *file object 0xFFFF…A0 is the passwords decoy.*
4. **The process reads.** The kernel logs a **Read** event with the same file object address, but no name.
5. **The sensor connects the two.** It looks up the address, finds the passwords decoy and emits a `DecoyAccess`: process id, thread id, decoy path, kind = Read, and the time.
6. **The file is closed.** A **Close** event arrives for the file object, and the sensor forgets it. Windows may reuse that address later for a different file.

`poisav watch` prints each access with the name of the program that did it.

## 5. The coat-check problem

Steps 3 to 6 work like a coat check. When you hand over your coat (open a file), you get a ticket number (the file object address). Later you only show the ticket (read, write, close), never the coat. The sensor has to keep the ticket stubs to know whose coat is whose.

There are two risks:

- **Running out of memory** if we keep a stub for every file opened on the machine. Busy computers open thousands of files a second.
- **Wrong matches** if a ticket number is reused for someone else's coat.

The design handles both:

- The sensor **only keeps stubs for decoys**. Opens of ordinary files are looked at once and forgotten. In practice the table holds a handful of entries.
- It's still **capped** (4096 by default), dropping the oldest entry if it ever fills up. A flood of decoy opens can't exhaust memory.
- Stubs are **removed on Close**. If an address shows up in a new open for a different file, the old stub is dropped too.

## 6. Avoiding noise

A sensor that cries wolf gets switched off. Several choices keep the output meaningful.

- **Opens alone aren't reported.** Windows Explorer, the search indexer, thumbnail makers, backup tools and antivirus all open files without reading their contents. Unfortunately the Create event doesn't say *why* a file was opened. It has no "access requested" field, as the manifest showed. So the sensor waits to see what the program does next. Reads, writes, renames and deletes are reported; a bare open isn't, unless you ask with `--opens`. Decoys are also marked so the search indexer skips them (see the decoy design).
- **Some opens are reported because they're destructive.** If a file is opened in "overwrite" mode, its contents are wiped at that moment, so that open is reported as a Write. If it's opened with "delete when closed", it's reported as a Delete.
- **One report per kind per open.** A program might read a file in a hundred small pieces. That's one Read, not a hundred messages.
- **PoisAV ignores itself.** When PoisAV checks its own decoys, that isn't an attack.
- **Kernel-side filtering.** The provider's general "file I/O" switch also enables events we don't need, such as folder listings and metadata queries. The session tells the kernel to drop those event numbers before they're even written to the buffers. This saves work on every file operation on the machine.

## 7. Why it works this way

**Why ETW and not a kernel driver?** A driver could stop a read *before* it happens, but shipping one needs a paid Extended Validation certificate and Microsoft's signature, and a bug can crash the whole computer. Microsoft is also moving security vendors out of the kernel. ETW gives most of the visibility from ordinary user mode. See [ADR 0001](../adr/0001-user-mode-first.md).

**The price: we see things just after they happen.** ETW is a report, not a gate. The first read of a decoy will succeed; PoisAV's job is to notice it within a fraction of a second and stop the process before it gets far. That's why decoys are named to sort first in a folder: ransomware hits them before the user's real files.

**Why a named session?** ETW sessions keep running even if the program that started them crashes. With a fixed name, `PoisAV-FileSensor`, PoisAV can find and stop a leftover session on start, instead of leaking sessions. Windows only allows a limited number.

**Why administrator rights?** Watching the kernel's file activity reveals what every user on the machine is doing, so Windows restricts it to administrators. The final PoisAV service will run as a system service and have these rights. For now, `poisav watch` must be run from an elevated terminal and says so clearly if it isn't.

**Why a trait around the event source?** The logic that matters most (translating paths, matching decoys, the coat-check table, noise rules) doesn't need real ETW to be tested. The code takes "something that produces file events" as a plug-in. The real one is ETW; the tests use a scripted one that plays back a fixed list of events. Most of the sensor's tests therefore run anywhere, without admin rights, in milliseconds. Two extra tests use real ETW and must be run as administrator.

## 8. Known limits

Being honest about limits matters as much as the features:

- **Detection, not prevention.** See section 7.
- **A short delay.** ETW hands events over in batches. In the measurements below, a read normally reached the sensor in about 12 ms. The first event after starting took about half a second, and a lone event on a quiet machine can wait up to a second for the next batch.
- **Events can be lost** under extreme load, if events arrive faster than they're read. Windows counts the losses. In the test below none were lost, but heavier load hasn't been tried. A future version will watch that count, because a sudden flood of file activity is itself a warning sign.
- **Memory-mapped reads** (a program mapping a file into memory instead of reading it) may show up only as an open. Not yet tested.
- **Some operations are credited to "System"** rather than the real program, for example writes that Windows' cache flushes later.
- **A rename's path field** hasn't yet been confirmed as the old or the new name. The sensor mostly relies on the coat-check ticket instead.

## 9. How fast is it?

Pois ran the two live tests as administrator on 2 December 2026, on an Acer Nitro laptop with Windows 11. The program was an unoptimized debug build, so a release build should be at least as fast; those numbers are still to be measured.

- **The very first read** was reported after **0.52 seconds**. That one is slow because the recording has only just started: Windows is still switching the provider on and handing over its first batch of events.
- **After that**, in a burst of **2000 reads** of decoys, **all 2000 were reported**. Nothing was missed, even though the reads took less than a tenth of a second in total.
- **The usual delay** between the kernel noticing a read and the sensor knowing about it was **about 12 milliseconds** (median 12.1 ms). 95% arrived within 16 ms, and the slowest took 16.4 ms.

In everyday terms: once PoisAV is running, a program that opens and reads a decoy is spotted within a few hundredths of a second. That's well before a person could notice anything, and it gives the response step time to act while ransomware is still near the first files in a folder.

The test also answered a question from section 8. Rereading the same small files 2000 times almost certainly came from Windows' file cache rather than the disk, and every read was still reported. So programs can't hide a read by relying on the cache.

## 10. Glossary

- **ETW (Event Tracing for Windows):** Windows' built-in system for reporting what's happening inside it.
- **Provider:** one source of ETW events, for example Microsoft-Windows-Kernel-File.
- **Session:** a running recording that turns providers on and collects their events.
- **Manifest:** a provider's description of its events and fields.
- **Keyword:** a switch that enables a group of a provider's events.
- **File object:** the kernel's record of one open of a file. Its memory address works like a ticket number.
- **Device path:** the kernel's name for a file, such as `\Device\HarddiskVolume3\...`, before drive letters are applied.
- **Elevated / administrator:** a process running with full admin rights, after the Windows "Run as administrator" prompt.
- **User mode / kernel mode:** ordinary programs run in user mode. The core of Windows and drivers run in kernel mode, with full control and full risk.
