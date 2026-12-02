# How PoisAV runs in the background

*A plain-language explanation of the PoisAV service, written as source material for a paper. The technical reference is [../service.md](../service.md).*

## 1. What a Windows service is

Most programs run because someone started them: they open a window, and they stop when the window closes or the user signs out. A security tool can't work like that. It has to be watching before anyone signs in, keep watching while the user switches accounts, and carry on when nobody is at the computer.

Windows has a special kind of program for this, called a **service**. Services have no window. Windows starts them itself, usually as the computer boots, and keeps them running in the background whoever is signed in. A part of Windows called the **Service Control Manager** keeps the list of services, starts and stops them, and can restart one that crashes. The Services console (`services.msc`) shows that list.

PoisAV's service is that background program. The earlier parts of the project (decoys, sensor, trust engine, response engine and vault) are all built into it.

## 2. Why it runs as LocalSystem

Every program runs under some account, and the account decides what it may do. A service can run as an ordinary user, as a restricted service account, or as **LocalSystem**, the account Windows uses for its own core work.

PoisAV runs as LocalSystem, because the job requires it:

- Watching every file access on the computer through the sensor needs administrator-level rights.
- Ransomware often runs with administrator rights. Freezing or killing a program needs at least as much power as that program has, and LocalSystem has more than any user.
- Removing autostart entries that apply to every user, and using the vault's machine-wide key, need system rights too.

That power is a responsibility. A LocalSystem program that can be talked into doing the wrong thing is a gift to attackers. This is why the next sections spend so much effort on who is allowed to give PoisAV instructions, and why the response engine's safety rails (never touch critical Windows processes) matter.

The service starts automatically, but slightly delayed after boot so it doesn't slow down signing in. If it crashes, Windows restarts it after 5 seconds, then after 30, then every minute.

## 3. How the parts are wired together

Inside the service, each event passes along a chain:

1. **The sensor** notices that a program touched a decoy file: which program, which decoy, and whether it read, wrote, renamed or deleted it.
2. **The trust engine** looks at that program (who signed it, where it is installed, who started it) and decides: ignore, warn, freeze and ask, or kill.
3. **The incident log** groups events (next section) and decides whether this event needs action at all.
4. **The response engine** carries out the decision: freeze the program and its helpers, record evidence, then let it go, wait for an answer, or kill it and clean up.
5. **The vault** locks away the file of a program that was killed.

Every incident is also written to disk as a record, so it survives a restart and can be examined later.

## 4. One incident, not fifty alarms

Ransomware doesn't touch one file. It goes through folders as fast as it can. If PoisAV has planted 50 decoys and the ransomware reaches all of them, the sensor reports 50 events, or more if it touches each one several times.

Treating each event separately would be a mess: 50 attempts to freeze a program that is already frozen, 50 evidence records, 50 alarms. So PoisAV groups events into **incidents**: everything one program does to the decoys within ten minutes is one incident. The incident counts how many accesses there were and how many different decoys were hit, but the program is frozen, examined and dealt with **once**.

Two details make this grouping reliable:

- **Programs are recognised by their number *and* their start time.** Windows identifies a running program by a number, the **process id**, but reuses those numbers once a program ends. Adding the start time means a new, innocent program that happens to get an old number is never mixed up with the ransomware that had it before.
- **An incident can get worse, but never better.** If a program first only *reads* a decoy (which might be a backup tool) and then starts *changing* decoys, the trust engine's answer becomes stronger. The same incident is then escalated, and the stronger response is carried out. A later, milder event never softens a decision already taken.

Events also keep arriving for a moment after a program is killed, because the sensor is slightly behind. These stragglers are added to the incident of the program that was just killed, instead of starting new alarms about an "unknown program".

## 5. Asking an administrator

For some programs the trust engine can't be sure, for example a properly signed and installed program that suddenly changes a decoy. PoisAV then freezes it and **asks**. The question waits in the service. An administrator sees it with `poisav incidents` and answers with `poisav decide <number> kill` or `poisav decide <number> resume`.

Before acting on the answer, PoisAV checks that the frozen program is still the same program (same number, same start time). If it has disappeared, nothing is done, so an answer given late can never hit a different program.

If nobody answers within two minutes, the program **stays frozen** by default. A frozen program can do no harm, and the question can still be answered later. PoisAV can be configured to let it continue instead, but there is deliberately no option to kill a program just because nobody replied.

## 6. Talking to the service: the locked pipe

Since the service has no window, administrators talk to it through the `poisav` command-line tool. The tool and the service exchange short messages through a **named pipe**, a kind of private mailbox that Windows provides for programs on the same computer. A request such as "list the incidents" or "kill the program in incident 3" goes in, and an answer comes back.

That mailbox is very powerful: whoever can use it can kill programs, take malware back out of quarantine, or switch protection to watch-only. If malware could use it, it could simply tell PoisAV to stand down. So the pipe is locked:

- **Only the system itself and administrators may open it.** Windows enforces this with an access list on the pipe, checked by Windows itself, not by PoisAV.
- **Even an administrator must confirm.** On Windows, an administrator normally works with reduced rights, and only gets full rights after confirming a User Account Control prompt ("Run as administrator"). The pipe only accepts full rights. Malware running quietly in the user's session doesn't have them, so it can't send instructions.
- **Nothing from the network.** Other computers can't connect.
- **No impostors.** Before PoisAV's service starts, a malicious program could try to open a mailbox with the same name and pretend to be PoisAV. The service refuses to share the name with anyone, and keeps it occupied the whole time it runs. The `poisav` tool also connects in a way that stops a fake service from acting with the administrator's identity.

## 7. Locking PoisAV's own folder

PoisAV keeps its files in `C:\ProgramData\PoisAV`: the quarantine vault and its key, the settings, the logs and the evidence records. By default, every user may create files in `C:\ProgramData`. And the vault key is protected so that any program on *this* computer may unlock it (section 3 of the vault chapter explains why). Together, that means the folder's permissions are what really keeps the quarantined malware and the evidence safe.

When PoisAV is installed, it locks the folder so that only the system and administrators can open, read or change anything in it, and makes the administrators the folder's owner. Owners can always change a folder's permissions. Without this step, a user who created the folder before PoisAV was installed could quietly open it up again. The service repeats both steps every time it starts, which also undoes any tampering.

## 8. Trying it

```
poisav service install        (as administrator)
poisav service start
poisav decoys plant --service --dir C:\Users\...\Documents
poisav status
poisav incidents
poisav decide 3 resume
```

Automated tests check this on every code change, without needing administrator rights:

- A simulated ransomware program touching 50 decoys gives **one** incident and **one** kill. Its helper is stopped too, the program that launched it (Explorer) is left alone, its autostart entry is removed, and it is quarantined once.
- A frozen program waits for an answer, can be resumed or killed, can't be decided twice, and is never killed if its process number has been reused.
- A program that first reads and then writes decoys escalates the same incident.
- Real pipes carry requests and answers, many at once, and survive garbage input. The administrators-only lock really **refuses an ordinary user**, and the folder lock really leaves only the system and administrators.

Installing the service on a real machine needs an administrator, so that last step is checked by hand.

## 9. Limits

- **No pop-up yet.** The service doesn't show messages on the user's screen. Incidents are seen through the `poisav` tool and the log. A notification for the signed-in user is future work.
- **Restarts forget open questions.** If the service restarts while a program is frozen and waiting for an answer, the program stays frozen, but the question no longer appears in the list. It can be released by hand.
- **One thing at a time.** While PoisAV is killing a program and recording evidence, requests from the `poisav` tool wait a moment.
- **Admins are trusted.** Everything here assumes that someone with full administrator rights is on PoisAV's side. Malware that already has those rights can stop any security tool, PoisAV included.
