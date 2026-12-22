# Step 14: getting files back

## The problem

PoisAV has to see ransomware do something before it can stop it. By then, a few documents are already scrambled. Stopping the program doesn't bring them back.

## Snapshots

Windows can remember what a drive looked like at a certain moment. This is called a snapshot, or shadow copy. It sounds as if it needs a second drive, but it doesn't: at first the snapshot is empty. Only when a part of the drive is about to change does Windows put the old contents aside. So a snapshot costs about as much space as what changes after it.

PoisAV takes one every six hours and keeps four.

## Which version is the good one?

After an attack, the newest snapshot may already contain damaged files. So for each document, PoisAV starts with the newest snapshot and goes back until it finds a version that still looks like a document. It uses the same check that noticed the attack.

There is another trap: the four snapshots are replaced within a day. If nobody looks at the PC over a weekend, all the good versions would be gone. That is why PoisAV sets the last snapshot from before the attack aside for a week.

## Doing no harm

A recovery tool that makes a mistake can destroy more than the ransomware did. So:

- `poisav recover` first only shows a list. Nothing happens until you add `--restore`.
- The damaged file is renamed, not deleted.
- Files that are simply missing are mentioned but not put back, because you may have deleted them yourself.

## Words used here

- **Snapshot** or **shadow copy:** the state of a drive at one moment.
- **Copy-on-write:** saving the old contents only when something is about to change. This is why snapshots are small.
- **WMI:** the way programs ask Windows to do administrative things, such as taking a snapshot.

## What it can't do

A snapshot is on the same drive as your files. If the drive breaks, both are gone, and ransomware with administrator rights can delete snapshots. PoisAV warns you when that happens, but a backup on another device is still necessary.
