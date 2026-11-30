# 1. User mode first

Status: accepted

## Context

Security tools often use a Windows kernel driver to watch and block file activity. Shipping a kernel driver means getting it signed by Microsoft, which needs a paid Extended Validation (EV) code-signing certificate. A bug in a driver can also crash the whole machine. Microsoft is also moving antivirus vendors out of the kernel and into user mode.

## Decision

PoisAV runs entirely in user mode. It watches file access through Event Tracing for Windows (ETW) and uses standard Windows APIs to respond. There is no kernel driver.

## Consequences

- Anyone can build and run PoisAV without paying for a certificate.
- A bug in PoisAV can't crash Windows.
- ETW reports events after they happen, so PoisAV reacts quickly rather than blocking the very first write. Decoy files are designed to be hit early, which keeps the damage small.
- We may revisit a driver later, in a new decision record, if user mode proves too slow.
