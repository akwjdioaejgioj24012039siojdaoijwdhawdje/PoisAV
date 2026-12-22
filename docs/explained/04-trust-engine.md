# How PoisAV decides whether to trust a program

*A plain-language explanation of the trust engine, written as source material for a paper. The technical reference is [../trust.md](../trust.md).*

## 1. The problem

The sensor tells PoisAV that *some program* just touched a decoy file. Most of the time, that is bad news. But not always:

- **Windows Search** opens files to index their contents, decoys included.
- **Microsoft Defender** scans files, decoys included.
- **The user** might double-click a decoy out of curiosity, and Notepad opens it.

If PoisAV killed every one of these, people would uninstall it within a day. If it trusted them too easily, ransomware would simply pretend to be one of them. The trust engine has to tell these cases apart, quickly, while a possible attack is in progress.

It answers one question: *given this program and what it did, should PoisAV ignore it, warn the user, freeze it and ask, or kill it?*

## 2. Three facts about the program

The engine looks at three things.

1. **Who made it?** Is the program digitally signed, and by whom?
2. **Where does it live?** In a system folder only administrators can change, or somewhere any program can write?
3. **Is it on the allowlist?** Does it match a short list of programs known to touch files for good reasons?

It also notes **what the program did** (opened, read, wrote, renamed or deleted the decoy), and, when known, **which program started it**.

## 3. Digital signatures

A digital signature is a seal on a program. The publisher computes a fingerprint of the file (a *hash*: a short number that changes completely if even one byte of the file changes), then seals that fingerprint with a private key only they hold. A trusted authority vouches for the publisher's identity with a **certificate**.

When Windows checks a signature, it asks:

- Does the file's fingerprint still match the sealed one? If not, the file was changed after signing.
- Is the certificate genuine, and does it trace back to an authority Windows trusts?
- Has the certificate been **revoked** (cancelled, for example because the key was stolen)?
- Had the certificate **expired** when the program was signed? A signature can carry a **timestamp** from a trusted clock, proving it was made while the certificate was still valid. Without one, an expired certificate isn't accepted.

PoisAV asks Windows to do these checks with a function called `WinVerifyTrust`, the same one Windows uses when it shows "Verified publisher" in a security prompt. The answer is one of three:

- **Signed**, with the signer's name, for example "Microsoft Windows".
- **Unsigned**: no signature at all.
- **Invalid**: there is a signature, but it fails one of the checks. PoisAV treats this exactly like unsigned. A broken seal is no seal.

### Two places a signature can be

**Embedded.** Most programs carry their signature inside the file itself. This is called Authenticode.

**Catalog.** Many programs that come with Windows have no signature inside them at all. Microsoft signs huge lists of fingerprints instead, called **catalog files**, stored in a Windows folder. To check such a program, PoisAV computes its fingerprint, asks Windows which catalog lists that fingerprint, and checks the catalog's signature. If the catalog is genuine and lists the fingerprint, the program counts as signed.

On the development PC, Notepad and Windows Search are catalog-signed, while Explorer and the Defender engine carry embedded signatures. PoisAV tries the embedded signature first and falls back to catalogs, so both kinds are handled.

### When Windows can't be sure

Checking revocation normally means downloading a list of cancelled certificates from the internet. PoisAV doesn't wait for the network, since it may be in the middle of stopping an attack. It uses whatever Windows has already saved.

- If Windows **knows** the certificate was revoked, the program is treated as untrusted. Always.
- If Windows **can't tell** (for example, the laptop is offline and nothing is saved), PoisAV accepts the signature but says so in its explanation. Treating "don't know" as "revoked" would cause false alarms on every offline laptop.

## 4. Where the program lives

Windows has folders only administrators can change: the Windows folder and Program Files. A program installed there was put there by someone with administrator rights, usually an installer the user agreed to.

Other folders, such as Downloads, the Desktop, Documents, the Temp folder and AppData, can be written by any program the user runs, including malware. So can USB sticks and network shares. Ransomware almost always starts from one of these places.

There's a trap here. A few folders *inside* the Windows folder can be written by ordinary users, for example `Windows\Temp` and `Windows\Tasks`. Malware likes them because the path looks official. PoisAV knows these exceptions and treats them as user-writable.

So each program is put into one of two classes: **protected** or **user-writable**.

## 5. The allowlist

The allowlist names the few programs that may read decoys without any alarm: Explorer, Windows Search and Microsoft Defender. It is a small text file, and every rule must say **two** things:

- **who must have signed the program**, and
- **exactly where it must be installed**.

```
Windows Explorer: signed by "Microsoft Windows", at C:\Windows\explorer.exe
```

A rule with only a name is refused when the file is loaded. So is a rule whose path could match anywhere, like "any folder, then explorer.exe".

### Why a name is never trusted alone

Anyone can name a program `explorer.exe`. A name proves nothing.

A signature on its own isn't enough either, and this is the most interesting case. Remember that catalog signatures are checked by **fingerprint**. If an attacker copies the real `notepad.exe` into the Temp folder, the copy has the same fingerprint, so Windows still says "signed by Microsoft Windows". PoisAV's tests do exactly this on a real Windows 11 machine and confirm it.

Why would an attacker copy a genuine Microsoft program? Some Microsoft tools can be made to do harmful things, for example a script host running a malicious script, or a program tricked into loading the attacker's code. A genuine signature proves who *built* the program. It doesn't prove what the program is *doing* right now.

What the attacker can't easily do, without administrator rights, is put that copy into the Windows folder or Program Files. So PoisAV trusts only the **pair**: the right signer **in** the right protected place. The copy in Temp gets no exemption, and because it runs from a user-writable folder, it is killed.

## 6. The decision table

PoisAV has four possible responses, from mildest to strongest:

- **Ignore**: write it in the log and do nothing.
- **Warn**: freeze the program just long enough to record evidence, then let it carry on, and log a warning.
- **Suspend and ask**: freeze the program instantly, then ask the user whether to let it continue or stop it. A frozen program can't do any more damage, but nothing is lost if it turns out to be innocent.
- **Kill**: stop the program at once.

The engine goes down this list and stops at the first line that fits:

| # | Situation | Response | Why |
|---|---|---|---|
| 1 | The "program" is the Windows kernel itself (process 0 or 4) | Warn | See below. |
| 2 | The program can't be identified | Suspend and ask | It may have exited, or be protected. Freeze it, if possible, and let the user decide. |
| 3 | It's on the allowlist (right signer, right place) | Ignore if it only opened or read the decoy; warn if it changed it | Search, Defender and Explorer read files for good reasons. Changing a decoy is unusual even for them, but you may have deleted one yourself in Explorer, so it is a warning, not a freeze. |
| 4 | Unsigned, a broken signature, **or** running from a user-writable folder | Kill | This is what ransomware and data thieves look like. Even just *reading* a decoy counts: reading is how a thief finds valuables. |
| 5 | It wrote to, renamed or deleted the decoy | Suspend and ask | No legitimate program changes a decoy. But it is signed and properly installed, so it may have been hijacked rather than malicious. Let the user decide. |
| 6 | It only opened or read the decoy, and was started by the real Explorer | Warn | The user probably double-clicked the file. |
| 7 | Anything else: signed, properly installed, not on the allowlist | Suspend and ask | Probably fine, but there is no good reason for it to read a decoy. |

**Why the kernel gets a warning, not a kill.** Windows sometimes reports file activity under the name of the kernel ("System", process 4), for example when it writes cached data to disk on behalf of another program. The kernel can't be frozen or killed, and the report on its own doesn't say which program was really responsible. PoisAV warns and records it; a later part of PoisAV will trace the activity back to the program that opened the file.

**Why "started by Explorer" needs the real Explorer.** The parent only counts if it is exactly `C:\Windows\explorer.exe` *and* validly signed. A fake `explorer.exe` in Downloads doesn't count.

**Why destructive actions override the Explorer rule.** Even if the user started the program, changing or deleting a decoy is a warning sign of encryption in progress. Row 5 comes before row 6 for that reason.

Every decision comes with a list of reasons in plain words, such as "the program is not digitally signed" or "it runs from a user-writable location: in the Temp folder". These go straight into the report the user sees.

## 7. Remembering results

Checking a signature takes time: the whole file has to be fingerprinted, and catalogs may have to be searched. Ransomware touches files quickly, and the same program may touch many decoys.

So PoisAV remembers each answer, filed under the program's path, size and last-changed time. If any of those change, for example because the file was replaced, the old answer no longer applies and the file is checked again.

## 8. Trying it

The `poisav` command-line tool can run the engine on any program:

```
poisav trust check C:\Windows\System32\notepad.exe
```

Results on the development PC (2 December 2026), for a decoy being read:

| Program | Signer | Location | Response |
|---|---|---|---|
| `C:\Windows\explorer.exe` | Microsoft Windows | protected | Ignore (allowlisted) |
| `C:\Windows\System32\notepad.exe` | Microsoft Windows (catalog) | protected | Suspend and ask |
| the same, started from Explorer | Microsoft Windows (catalog) | protected | Warn |
| the same, started from Explorer, but *writing* | Microsoft Windows (catalog) | protected | Suspend and ask |
| a copy of notepad in the Temp folder | Microsoft Windows (catalog) | user-writable | **Kill** |
| PoisAV's own test "attacker" program, freshly built | unsigned | user-writable (Downloads) | **Kill** |
| anything reported as process 4 (the kernel) | n/a | n/a | Warn |

The copy of Notepad is the key row: a genuine Microsoft signature, in the wrong place, is killed.

## 9. Limits

- **Revocation uses saved data only.** A certificate cancelled very recently might not be known yet on a machine that hasn't updated its lists.
- **Rules match the signer's name.** A certificate stolen from a real company, or wrongly issued in its name, would pass. Checking the exact certificate is a possible later improvement.
- **A trusted program can be hijacked.** If malware injects itself into Explorer, it can still read decoys without an alarm, and changing them only gives a warning. That is why the allowlist is kept very short, and why the other trusted cases freeze rather than ignore.
- **The parent comes from the service.** The sensor doesn't report which program started which; the service looks it up when an event arrives, and ignores a parent that started after the child (its number was reused). By hand, `poisav trust check` takes it with `--parent`.
