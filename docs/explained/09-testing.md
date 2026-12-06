# How PoisAV is tested against "ransomware"

*A plain-language explanation of PoisAV's simulator and end-to-end tests, written as source material for a paper. The technical reference is [../testing.md](../testing.md).*

## 1. The problem with testing a ransomware trap

The obvious way to test a ransomware trap is to let ransomware loose and see whether the trap catches it. That is a bad idea. Real ransomware is built to do damage: it encrypts files with keys nobody can recover, spreads to other computers, deletes backups and sometimes steals data first. Handling it safely needs an isolated lab, and even then it is risky, legally awkward and hard to repeat exactly.

PoisAV takes a different route. It doesn't recognise ransomware by what it *is* (a fingerprint of known malware), only by what it *does*: touching the decoy files nobody should touch. So for testing, a program that *behaves* the way ransomware behaves, without being able to do any real harm, is just as good as the real thing.

## 2. The simulator: fake ransomware with the teeth removed

The project includes a small program, the **simulator**, that acts out three kinds of attack:

- **Steal:** it opens and reads every file in a folder, the way a data thief looks for passwords and bank details. It throws what it reads away; it has no way to send anything anywhere.
- **Encrypt:** it goes through the files one by one, in alphabetical order, scrambles each one, renames it with a `.poisav-locked` ending, and leaves a "ransom note", the way ransomware does.
- **Slow:** the same, but one file every few seconds, the way some ransomware tries to stay unnoticed.

What it *doesn't* do matters as much:

- **It only works in a folder that has been marked for testing.** The folder must contain an empty file with a special name (`.poisav-test-folder`). Without it, the simulator refuses to start. Someone has to create that file deliberately, so the simulator can't wander into real data by accident.
- **It refuses important places outright**, even if they are marked: Windows itself, installed programs, the root of a drive, and a user's whole profile, Documents, Desktop, Pictures and so on. A test folder *inside* Documents is allowed; Documents itself is not.
- **The "encryption" isn't real encryption.** It is a simple scrambling with a fixed key printed in the program's source code, and a single command (`--undo`) reverses it exactly.
- **It can't lose a file, even if it is killed half-way.** It writes the scrambled copy completely before deleting the original, so stopping it at any moment, which is exactly what PoisAV does, leaves every file recoverable.
- It doesn't hide, spread, start itself again after a restart, ask for administrator rights, or touch anything outside its folder.

Because it acts like ransomware, Microsoft Defender may block it. That is an honest outcome: it shows Defender's behaviour monitoring at work, and the tests report it as such rather than as a PoisAV result.

## 3. The end-to-end test

The other tests in the project each check one part on its own: the trust engine's decisions, the vault's encryption, the log's rotation. The **end-to-end test** checks that all the parts work together on a real Windows machine, the way they will for a user.

Each run builds a small, throwaway world in a temporary folder:

1. A test folder with the marker file and 60 ordinary documents.
2. PoisAV itself, running exactly as the service runs: the real file sensor, trust engine, response engine and vault. Watch-only mode is off, so it really acts. It plants its five decoys in the test folder itself, as it would on a real machine.
3. A copy of the simulator in a temporary folder, where downloaded programs usually end up. Like most malware, it isn't digitally signed.

Then the simulator attacks, and the test checks what happened:

- **It was stopped:** the simulator never finished its work.
- **Quickly:** it did nothing more than one second after touching its first decoy.
- **Once:** however many decoys it touched, PoisAV recorded one incident, not one per file.
- **Completely:** the program's file was taken away into the encrypted quarantine vault, and the expected sequence of numbered events (detected, incident opened, frozen, killed, quarantined) was written to the log.
- **Reversibly:** after the encrypt attack, the simulator's undo command puts every ordinary file back, and the test compares each one byte for byte with the original.

A third test checks the opposite: that **normal activity is left alone**. It lists the folder the way a command prompt and File Explorer do, reads the decoys' attributes, has Microsoft Defender scan the folder (which reads every file, decoys included), and checks that the decoys are marked so Windows Search won't read them. None of this may freeze or kill anything; at most PoisAV may note a harmless "warning".

These tests need administrator rights, because watching every file access and stopping other programs does. They run automatically on GitHub's build servers after every change, and by hand in a test virtual machine.

## 4. Measuring "files lost before the kill"

The most important number for a ransomware trap is how much damage gets done before it acts. The end-to-end test measures it directly.

The simulator writes down every step it takes, with a precise time: "at this millisecond I started on this file". When PoisAV kills it, that list stops. The test then compares the list with what it knows:

- which files were decoys and which were ordinary documents;
- when the simulator touched its first decoy;
- when PoisAV logged the detection and the kill.

From that it reports:

- **Ordinary files touched before the kill:** the number of real documents the attacker started on. This is the "files lost" figure; for the encrypt attack, the test also counts how many were actually scrambled.
- **Files before the first decoy:** how far the attacker got before it reached a decoy at all. PoisAV gives decoys names that sort to the top of a folder listing (starting with `!` or `0_`, for example), because most ransomware goes through files in order. When a decoy sorts to the bottom instead, this number shows the cost.
- **Detection time** and **time to kill:** milliseconds from the first decoy access to PoisAV noticing it and to the program being dead.
- **How long it kept going:** from the simulator's own clock, how long it carried on after touching its first decoy.

The simulator pauses briefly (50 milliseconds) between files in the test. Real ransomware is faster, but the pause makes the measurement meaningful: without it, a 60-file folder would be finished before any security tool could react, and the number would say nothing about PoisAV. With the pause, "files touched after the first decoy" converts directly into time, and that time tells you how much damage faster ransomware would do. If PoisAV needs 0.1 seconds to stop a program, ransomware that scrambles 100 files a second gets through about 10 more files.

## 5. What these tests don't prove

The simulator is a stand-in, and the paper should say so. Real ransomware may use many threads at once, may avoid the folders where decoys sit, may start with network shares, or may switch off security tools first. The tests show that PoisAV's chain works as designed, on a real machine, against the behaviour it is designed to catch. They don't show it catches every ransomware family; that would need testing against real samples in an isolated lab, which is future work.
