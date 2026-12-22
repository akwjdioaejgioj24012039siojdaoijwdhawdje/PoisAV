# Step 12: noticing damaged documents

## The problem

The decoy trap is like a tripwire in a dark room. It works very well if the burglar walks into it. If the burglar happens to walk around it, nothing happens.

Ransomware could skip the decoys by luck, or by working in a folder that has none. But there is one thing it can never skip: it has to change your files. That is what this step watches for.

## How PoisAV notices

**First it counts.** Windows already tells PoisAV about every file that is opened, written, renamed or deleted. PoisAV counts how many different documents each program changes.

Counting is not enough. A backup program changes thousands of files, and so does OneDrive. Freezing those would make PoisAV useless.

**Then it looks.** When a program has changed 10 documents, PoisAV reads the first few lines of them. Every kind of file starts in its own way: a PDF starts with `%PDF`, a Word file with `PK`, and a text file with readable text. An encrypted file starts with random noise.

- A backup or zip program leaves files that still look like files.
- Ransomware leaves noise.

If at least 5 of the documents have turned into noise, PoisAV freezes the program.

## Why freeze and not kill?

When something touches a decoy, it is almost certainly up to no good, because nobody has a reason to. Here PoisAV is making a judgement about real files, so it is a little less sure. A frozen program can't do any more damage, and if PoisAV was wrong it can simply continue. If the frozen program had also touched a decoy, the normal rules apply and it can be killed.

## Words used here

- **File signature** (or "magic bytes"): the fixed bytes a file type starts with.
- **Control character:** a byte that isn't a letter, digit or symbol. Text has almost none; random data has about one in nine.
- **False positive:** an alarm about something harmless.

## What it can't do

About 10 files are changed before the first look. Clever ransomware can leave the start of each file alone, or fake it. That is why this works alongside the decoys and doesn't replace them.
