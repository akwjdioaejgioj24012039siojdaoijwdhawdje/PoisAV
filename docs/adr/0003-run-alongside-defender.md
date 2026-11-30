# 3. Run alongside Microsoft Defender

Status: accepted

## Context

When a program registers with Windows Security Center as the system antivirus, Windows turns Microsoft Defender's real-time protection off. Defender is good at catching known malware, and replacing it would leave users less safe.

## Decision

PoisAV doesn't register as the system antivirus. It runs as an extra layer next to Defender and focuses on what signatures miss: behavior against decoy files.

## Consequences

- Defender stays on, so users keep its protection.
- PoisAV doesn't show up as the antivirus in Windows Security. Our documentation needs to explain this.
- PoisAV must avoid fighting with Defender, for example by not both quarantining the same file at once.
