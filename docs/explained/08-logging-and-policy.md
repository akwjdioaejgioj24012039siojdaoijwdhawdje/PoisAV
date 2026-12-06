# How PoisAV reports what it does, and how administrators control it

*A plain-language explanation of PoisAV's logging, central settings and watch-only trial, written as source material for a paper. The technical references are [../logging.md](../logging.md) and [../policy.md](../policy.md).*

## 1. Why a security tool has to explain itself

When PoisAV kills a program, someone will eventually ask why. It might be a user whose software stopped, an IT administrator looking at an alert, or an investigator piecing together an attack afterwards. A tool that acts silently can't be trusted, and a tool that can't be trusted gets switched off.

So every decision PoisAV takes is written down: what touched a decoy, what the trust engine concluded and why, what was done about it, and whether it worked. The record has to be readable by a person and by the software organisations use to collect security alerts.

## 2. Two copies of every record

PoisAV writes each record in two places.

**The Windows Event Log.** Every Windows computer keeps a central diary called the Event Log, viewed with the Event Viewer program. Windows, drivers and many applications write to it. Its big advantage is that organisations already collect it: tools called SIEMs (Security Information and Event Management systems) gather the Event Logs of thousands of computers into one place, where analysts search them and set alarms. By writing to the Event Log, PoisAV works with those tools without anyone installing anything extra. PoisAV appears there under its own name, as the "source" PoisAV.

**JSON log files.** PoisAV also writes the same records to plain text files in its own folder, one record per line in a structured format called JSON. These are easy for scripts and log-collection tools to read, and they keep the full detail even when the Event Log has overwritten old entries.

Writing a record must never get in the way of protection. If a log write fails (a full disk, say), PoisAV drops that record and carries on.

## 3. Numbered events

Every kind of record has a fixed number, its **event ID**. For example, 2103 always means "PoisAV killed a program", and 4000 always means "PoisAV would have acted, but it is in watch-only mode". The numbers are grouped: the 1000s are about the service and the decoys, the 2000s about detections and responses, the 3000s about problems with PoisAV itself, and 4000 is watch-only.

Fixed numbers matter because alarms are built on them. An administrator can tell their SIEM "wake someone up for every 2103 from any machine", and that rule keeps working through every future version of PoisAV. A number never changes meaning; new kinds of event get new numbers. The full list is in [../logging.md](../logging.md).

Each record starts with a sentence in plain English, such as *"Killed invoice.exe (process 4812) and its child processes."*, followed by the details as name–value pairs: the incident number, the program's location, its fingerprint (hash), and the reasons the trust engine gave. A single attack produces a short, readable story: something touched a decoy (2000), an incident was opened (2100), the program was frozen (2101), killed (2103), its autostart entries were removed (2104) and its file was locked away in the vault (2105).

To stop logs from filling the disk, the JSON files start a new file each day, split large days into parts, delete files older than 30 days, and keep the whole folder under 200 MB. Administrators can change all three limits.

## 4. Central settings with Group Policy

A company with hundreds of computers can't edit a settings file on each one. Windows has a built-in way to manage settings across many machines, called **Group Policy**: an administrator sets a value once, and Windows copies it to every computer in a group. Under the hood, the values land in a special part of the Windows registry reserved for policies, which only administrators can change.

PoisAV reads six settings from there: whether watch-only mode is on, how long the first-install trial lasts, which folders should always hold decoys, an extra list of trusted programs, whether to leave autostart entries alone after a kill, and how long to keep logs.

To make these settings appear in the familiar Group Policy editor, PoisAV ships a **policy template** (an ADMX file, with a matching ADML file holding the English text). Copying the two files into the right Windows folder adds a "PoisAV" section with an explanation for each setting.

The rule for which value wins is simple: **policy, then the settings file, then the built-in default**. A setting from the company beats a setting made on the machine, which beats what PoisAV would choose on its own. Because a mix of three sources can be confusing, `poisav status` lists every setting together with where it came from, and the same list is recorded each time the service starts.

## 5. Watch-only mode and the first week

PoisAV can freeze and kill programs. The worst thing it could do is kill a legitimate one: a backup program that reads every file, for example, could look like ransomware to a tool that only sees it touching a decoy. PoisAV's trust engine tries hard to avoid this, but every organisation runs different software.

**Watch-only mode** lets PoisAV do everything except act. It watches, judges, and writes down exactly what it would have done (event 4000: *"Watch-only: PoisAV would have acted on backup.exe … Nothing was done. If this program is legitimate, add it to the allowlist."*), but it never freezes, kills or removes anything.

New installations start in watch-only mode for **seven days**. During that week, the administrator reviews the 4000 events, adds any legitimate programs to the list of trusted programs, and so tunes PoisAV to that machine before it is given the power to act. When the week is over, PoisAV switches itself to full protection without anyone having to remember to do it, and records that it did so (event 1002). `poisav status` counts down the days left.

The trial's length can be changed, set to zero (protect from the first minute), or overridden entirely by forcing watch-only on or off through policy. The trial is counted from the very first installation, so reinstalling PoisAV doesn't quietly restart it.

The trade-off is deliberate. During the trial a real attack would be recorded but not stopped. Organisations that would rather risk a false alarm than miss an attack can set the trial to zero; those worried about disrupting their own software can make it longer.

## 6. How this was tested

- Every event the service sends during an attack, a question to the administrator, an unanswered question and a watch-only case was captured in memory and compared with the documented list of numbers, in order.
- A real event was written to this computer's Event Log and read back with Windows' own `wevtutil` tool. Registering the PoisAV name in the Event Log needs administrator rights, so that test is run separately by an administrator.
- The log files were tested with a fake clock, so days could pass in milliseconds: a new file each day, splitting at the size limit, and deleting old files.
- Policy was tested with a fake registry: policy beats the settings file, which beats the defaults, and badly typed values are ignored with a warning.
- The seven-day trial was tested with the fake clock ticking every hour for ten days: watch-only switched off exactly at seven days, and the "trial ended" event was written exactly once.
- The policy template files were checked to be valid XML, every piece of text they refer to exists, and they set exactly the six values PoisAV reads.
