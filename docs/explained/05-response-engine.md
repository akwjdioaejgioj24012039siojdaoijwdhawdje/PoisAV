# How PoisAV stops a program

*A plain-language explanation of the response engine, written as source material for a paper. The technical reference is [../response.md](../response.md).*

## 1. The problem

By this point, the sensor has seen a program touch a decoy, and the trust engine has decided what to do about it: ignore it, warn the user, freeze it and ask, or kill it. The response engine carries that decision out.

It has to be fast, because ransomware encrypts files quickly. It has to be careful, because stopping the wrong program can crash Windows or destroy someone's work. And it has to leave a record, so the user (or an expert) can see afterwards what happened.

## 2. Freeze first, then decide

Every program is made of one or more **threads**: the parts that actually run instructions. Windows can **suspend** a program, which pauses all its threads at once. A suspended program uses no processor time and can do nothing: it can't encrypt another file, delete a backup or send data. But it isn't damaged. Resuming it later continues exactly where it stopped, as if nothing had happened.

That makes suspending the ideal first move. PoisAV freezes the program *before* deciding anything else, so it can take its time (gathering evidence, checking the decision, asking the user) without racing the attacker. If the program turns out to be innocent, it is resumed and nothing is lost. If it's malicious, it was stopped at the earliest moment.

### The family tree

Ransomware rarely works alone. It often starts helpers: a command prompt to delete Windows' backup copies, or many copies of itself to encrypt faster. Every program records which program started it (its **parent**), so the programs on a computer form a family tree.

PoisAV freezes the whole branch:

1. It freezes the suspicious program first, so it can't start any new helpers.
2. It lists the programs that program started, and freezes them.
3. It looks again for anything *those* started, and repeats until nothing new turns up (at most four rounds).

There's a trap here. Each program is identified by a number, its **process id**, and Windows reuses these numbers once a program ends. So if a program's recorded parent has exited, a completely unrelated program might now have the parent's old number. To avoid freezing an innocent bystander, PoisAV checks the start times: a real child can't have started before its parent. Anything that fails the check is left alone.

## 3. Gathering evidence

While the program is frozen, PoisAV writes down everything useful about it, in a file format called JSON that both people and programs can read.

| What | Why it matters |
|---|---|
| **The program file and its location** | Which program it was, and whether it lives in a protected system folder or somewhere anyone could have put it. |
| **A fingerprint of the file** (SHA-256) | Identifies the exact file, even if it's renamed. Security services can look the fingerprint up to see if the program is known malware. |
| **Who signed it** | From the trust engine: a known publisher, or nobody. |
| **The command line** | The instructions the program was started with, for example which folder to encrypt or which script to run. |
| **When it started** | To line it up with the decoy alert and other logs. |
| **Which user account ran it** | Whose files are at risk, and whose account may be compromised. |
| **Its parents, up to five generations** | How the attack started. A chain like *email program → Word → PowerShell → unknown program* tells the story of a malicious attachment. |
| **Its network connections** | Who it was talking to: a server receiving stolen files, or an attacker controlling it. |
| **The decision and the reasons** | Why PoisAV acted. |

Collecting this while the program is frozen matters: nothing can change, close or hide while PoisAV is looking.

## 4. Carrying out the decision

- **Ignore**: write it in the log. Nothing is frozen.
- **Warn**: gather evidence while it runs, and log a warning. It isn't frozen, because this can be Explorer, and freezing that would freeze your whole desktop.
- **Suspend and ask**: freeze, gather evidence, and leave it frozen while the user decides. If nobody answers, it **stays frozen**. PoisAV will never kill a program just because nobody replied: a frozen program can't do harm, and the user may want it.
- **Kill**: freeze, gather evidence, then end every program in the branch (helpers first, so none is left running on its own), and clean up.

## 5. Cleaning up: autostart entries

Ransomware often makes sure it starts again after a restart. Windows has several places that list programs to start automatically:

- **Run keys** in the registry, Windows' settings database;
- the **Startup folder**;
- **scheduled tasks**, which run programs at set times or events;
- **services**, which run in the background.

After killing a program, PoisAV looks through all of these for entries that would start **exactly the same file**, and removes them. "Exactly" is important. An entry for a different file with the same name, or one that merely mentions the file, is left alone. Many legitimate programs have common names, and removing the wrong entry would break something the user relies on.

There's one more exception. Attackers often misuse programs that come with Windows, such as the command prompt (`cmd.exe`). If the killed program lives in a protected Windows folder, PoisAV doesn't touch its autostart entries and doesn't quarantine it. Those entries belong to Windows and to installed software, and Windows needs the file.

**Everything can be undone.** For each removal, PoisAV records what is needed to put it back:

- a registry entry's exact contents;
- a Startup file is *moved* to a safe folder, not deleted;
- a scheduled task's full definition is saved before it is removed;
- a service is *disabled*, not deleted, and its old setting is recorded.

Before removing anything, PoisAV checks that the entry hasn't changed since it was listed.

Finally, the program file itself is handed over to **quarantine**, a locked, encrypted store for malicious files, explained in [06-quarantine-vault.md](06-quarantine-vault.md).

## 6. Safety rails

Some programs must never be frozen or stopped, whatever the trust engine says:

- **The Windows kernel** (process ids 0 and 4).
- **Critical Windows processes**: `csrss.exe`, `wininit.exe`, `winlogon.exe`, `lsass.exe`, `services.exe` and `smss.exe`. Stopping any of these crashes Windows or locks the user out.
- **PoisAV itself, and the program that started it.**

These rules are checked for the suspicious program *and* for every member of its family tree, because a program's recorded parent can be forged. If a critical process appears in the tree, it is skipped. The check goes by name alone, so it errs on the side of doing nothing.

There's also a **watch-only mode**. PoisAV gathers evidence and writes down what it *would* have done, but never freezes, kills or removes anything. It's for trying PoisAV out, and for cautious organisations that want to see its decisions before trusting it.

Every step, and the reason for it, goes into the log.

## 7. Trying it

The `poisav` tool can carry out a decision on any process by hand:

```
poisav respond --pid 16852 --decision suspend
```

In testing on the development PC, PoisAV froze a test program and its two helpers, recorded the evidence, resumed them, froze them again and then killed all three. It refused to touch `lsass.exe` and the kernel. Automated tests check the same things every time the code changes. They confirm that a frozen program's processor time stops increasing, that killing removes every member of the tree, and that cleanup removes exactly one planted Run-key entry and nothing else, then puts it back.

## 8. Limits

- **What's done is done.** PoisAV reacts when a decoy is touched. Files encrypted before that moment stay encrypted. That's why decoys are named to sort first in folders: ransomware usually works through files in order, so it reaches a decoy early.
- **Rights matter.** The PoisAV service runs as LocalSystem. Run by hand without administrator rights, `poisav respond` can't freeze a program running as administrator, or another user's program. Some specially protected programs refuse even administrators. Malware running deep inside Windows (as a driver) is out of reach entirely.
- **Some helpers aren't in the tree.** A program can ask Windows to start another program on its behalf, through a scheduled task, a service or a management tool. That helper's parent is then a Windows component, not the malware, so it isn't part of the family tree.
- **Freezing isn't a lock.** Another program with enough rights can unfreeze it.
- **Autostart cleanup covers the common places, not all of them.** More obscure hiding places (WMI subscriptions, certain registry keys, browser extensions) aren't checked yet, and neither are entries that start the file indirectly through a script.
