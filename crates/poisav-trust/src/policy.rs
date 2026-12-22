//! The decision table: what to do when a process touches a decoy.
//!
//! This module is pure: it takes facts that have already been gathered (signature,
//! location, allowlist match, parent) and returns a decision with reasons. It never
//! touches Windows, so every row of the table is unit-tested.

use std::fmt;
use std::path::PathBuf;

use crate::location::LocationClass;
use crate::signature::SignatureStatus;

/// What the process did to the decoy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Access {
    /// Opened it.
    Open,
    /// Read from it.
    Read,
    /// Wrote to it.
    Write,
    /// Renamed it.
    Rename,
    /// Deleted it.
    Delete,
    /// Damaged many documents that are not decoys (see `poisav_service::damage`).
    Damage,
}

impl Access {
    /// What it was done to, for messages.
    fn target(self) -> &'static str {
        match self {
            Access::Damage => "many documents",
            _ => "the decoy",
        }
    }

    /// Write, rename and delete change or destroy the file.
    pub fn is_destructive(self) -> bool {
        matches!(
            self,
            Access::Write | Access::Rename | Access::Delete | Access::Damage
        )
    }
}

impl fmt::Display for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Access::Open => "opened",
            Access::Read => "read",
            Access::Write => "wrote to",
            Access::Rename => "renamed",
            Access::Delete => "deleted",
            Access::Damage => "damaged",
        })
    }
}

/// What PoisAV should do. Ordered from mildest to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Decision {
    /// Expected; just log it.
    Ignore,
    /// Tell the user, but don't interfere.
    Warn,
    /// Freeze the process and ask the user what to do.
    SuspendAndAsk,
    /// Stop the process now.
    Kill,
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Decision::Ignore => "ignore (log only)",
            Decision::Warn => "warn the user",
            Decision::SuspendAndAsk => "suspend the process and ask the user",
            Decision::Kill => "kill the process",
        })
    }
}

/// Everything the policy needs to know about one decoy access.
#[derive(Debug, Clone)]
pub struct Facts {
    /// Process id, if known. 0 and 4 are the kernel's.
    pub pid: Option<u32>,
    /// The process's executable, if it could be found.
    pub image: Option<PathBuf>,
    /// Its signature (absent if there was no image to check).
    pub signature: Option<SignatureStatus>,
    /// Its location class (absent if there was no image).
    pub location: Option<LocationClass>,
    /// Name of the allowlist rule it matched, if any.
    pub allow_rule: Option<String>,
    /// True if the parent is the genuine Windows Explorer, which usually means the
    /// user double-clicked something.
    pub parent_is_explorer: bool,
    /// What was done to the decoy.
    pub access: Access,
}

/// The decision with its reasons, in the order they were considered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// What to do.
    pub decision: Decision,
    /// Why, in plain words: every fact considered, in order.
    pub reasons: Vec<String>,
    /// The reason that decided it, out of `reasons` (several joined with "; "
    /// when more than one fact made a program untrustworthy). This is the one to
    /// show when there is room for only one.
    pub deciding_reason: String,
}

impl Verdict {
    /// A verdict whose last reason is the deciding one.
    fn from_last(decision: Decision, reasons: Vec<String>) -> Verdict {
        let deciding_reason = reasons.last().cloned().unwrap_or_default();
        Verdict {
            decision,
            reasons,
            deciding_reason,
        }
    }
}

/// Applies the decision table.
pub fn decide(f: &Facts) -> Verdict {
    let mut reasons = Vec::new();

    // The kernel itself. Kernel-File events can be credited to the System process
    // for work done on behalf of others (cache flushes, closes after the last handle
    // goes away). It can't be suspended or killed, and on its own says nothing about
    // who is really responsible.
    if matches!(f.pid, Some(0 | 4)) {
        reasons.push(format!(
            "process {} is the Windows kernel (System); it {} {}, possibly on behalf of another program. This needs more context (for example the program that opened the file) before acting",
            f.pid.unwrap_or_default(),
            f.access,
            f.access.target()
        ));
        return Verdict::from_last(Decision::Warn, reasons);
    }

    let (Some(image), Some(signature), Some(location)) = (&f.image, &f.signature, &f.location)
    else {
        reasons.push(format!(
            "an unidentified program {} {}: its executable could not be found (it may have exited, or be protected)",
            f.access,
            f.access.target()
        ));
        return Verdict::from_last(Decision::SuspendAndAsk, reasons);
    };

    if let Some(rule) = &f.allow_rule {
        reasons.push(format!(
            "{} matches allowlist rule \"{rule}\" (right signer and right location)",
            image.display()
        ));
        if f.access.is_destructive() {
            reasons.push(format!(
                "it {} {}, and the allowlist only covers opening and reading: malware may be running inside this program",
                f.access,
                f.access.target()
            ));
            return Verdict::from_last(Decision::Warn, reasons);
        }
        return Verdict::from_last(Decision::Ignore, reasons);
    }

    // Facts that make the program untrustworthy on their own (their places in
    // `reasons`).
    let mut untrusted = Vec::new();
    match signature {
        SignatureStatus::Unsigned => {
            untrusted.push(reasons.len());
            reasons.push("the program is not digitally signed".into());
        }
        SignatureStatus::Invalid { reason } => {
            untrusted.push(reasons.len());
            reasons.push(format!("the program's signature is not valid: {reason}"));
        }
        SignatureStatus::Signed {
            revocation_unchecked,
            ..
        } => {
            reasons.push(format!("the program is {signature}"));
            if *revocation_unchecked {
                reasons.push(
                    "Windows could not confirm the certificate is not revoked (no cached revocation data)".into(),
                );
            }
        }
    }
    match location {
        LocationClass::UserWritable { reason } => {
            untrusted.push(reasons.len());
            reasons.push(format!("it runs from a user-writable location: {reason}"));
        }
        LocationClass::Protected { root } => {
            reasons.push(format!("it is installed in a protected folder ({root})"));
        }
    }
    // Damage is judged from file contents, which is strong evidence but not as clear
    // as touching a decoy, so even an untrusted program is frozen rather than killed:
    // that stops the damage, and a wrong call can be undone.
    if f.access == Access::Damage {
        reasons.push(
            "it changed many documents in a short time and they no longer look like documents, which is what ransomware does".into(),
        );
        return Verdict::from_last(Decision::SuspendAndAsk, reasons);
    }
    reasons.push(format!("it {} a decoy file", f.access));

    if !untrusted.is_empty() {
        let deciding_reason = untrusted
            .iter()
            .map(|&i| reasons[i].as_str())
            .collect::<Vec<_>>()
            .join("; ");
        return Verdict {
            decision: Decision::Kill,
            reasons,
            deciding_reason,
        };
    }
    let decision = if f.access.is_destructive() {
        reasons.push("changing, renaming or deleting a decoy is never normal".into());
        Decision::SuspendAndAsk
    } else if f.parent_is_explorer {
        reasons.push(
            "it was started from Windows Explorer, so the user probably opened the file on purpose"
                .into(),
        );
        Decision::Warn
    } else {
        reasons.push("it is signed and installed, but not on the allowlist".into());
        Decision::SuspendAndAsk
    };
    Verdict::from_last(decision, reasons)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature::SignatureSource;

    fn signed() -> SignatureStatus {
        SignatureStatus::Signed {
            signer: "Contoso Ltd".into(),
            source: SignatureSource::Embedded,
            revocation_unchecked: false,
        }
    }
    fn protected() -> LocationClass {
        LocationClass::Protected {
            root: r"C:\Program Files".into(),
        }
    }
    fn writable() -> LocationClass {
        LocationClass::UserWritable {
            reason: "in the Downloads folder".into(),
        }
    }

    fn facts(sig: SignatureStatus, loc: LocationClass, access: Access) -> Facts {
        Facts {
            pid: Some(1234),
            image: Some(r"C:\Program Files\Contoso\app.exe".into()),
            signature: Some(sig),
            location: Some(loc),
            allow_rule: None,
            parent_is_explorer: false,
            access,
        }
    }

    fn d(f: &Facts) -> Decision {
        decide(f).decision
    }

    const ALL: [Access; 5] = [
        Access::Open,
        Access::Read,
        Access::Write,
        Access::Rename,
        Access::Delete,
    ];

    #[test]
    fn allowlisted_reads_are_ignored() {
        for a in [Access::Open, Access::Read] {
            let mut f = facts(signed(), protected(), a);
            f.allow_rule = Some("Windows Explorer".into());
            let v = decide(&f);
            assert_eq!(v.decision, Decision::Ignore);
            assert!(v.reasons[0].contains("Windows Explorer"));
        }
    }

    #[test]
    fn allowlisted_program_changing_a_decoy_is_a_warning() {
        // The allowlist says who may look at decoys. Malware running inside an
        // allowlisted program (injected into Explorer, say) must not get a free
        // pass to encrypt them.
        for a in [Access::Write, Access::Rename, Access::Delete] {
            let mut f = facts(signed(), protected(), a);
            f.allow_rule = Some("Windows Explorer".into());
            let v = decide(&f);
            assert_eq!(v.decision, Decision::Warn, "{a:?}");
            assert!(v
                .deciding_reason
                .contains("only covers opening and reading"));
        }
    }

    #[test]
    fn damaging_documents_freezes_any_program_that_is_not_allowlisted() {
        for sig in [signed(), SignatureStatus::Unsigned] {
            for loc in [protected(), writable()] {
                for parent in [false, true] {
                    let mut f = facts(sig.clone(), loc.clone(), Access::Damage);
                    f.parent_is_explorer = parent;
                    let v = decide(&f);
                    assert_eq!(v.decision, Decision::SuspendAndAsk);
                    assert!(v.deciding_reason.contains("no longer look like documents"));
                }
            }
        }
        let mut f = facts(signed(), protected(), Access::Damage);
        f.allow_rule = Some("Windows Explorer".into());
        assert_eq!(d(&f), Decision::Warn);
    }

    #[test]
    fn user_opened_signed_protected_read_is_warn() {
        for a in [Access::Open, Access::Read] {
            let mut f = facts(signed(), protected(), a);
            f.parent_is_explorer = true;
            assert_eq!(d(&f), Decision::Warn);
        }
    }

    #[test]
    fn user_opened_but_destructive_is_suspend() {
        for a in [Access::Write, Access::Rename, Access::Delete] {
            let mut f = facts(signed(), protected(), a);
            f.parent_is_explorer = true;
            assert_eq!(d(&f), Decision::SuspendAndAsk, "{a:?}");
        }
    }

    #[test]
    fn signed_protected_not_allowlisted_is_suspend() {
        for a in ALL {
            assert_eq!(d(&facts(signed(), protected(), a)), Decision::SuspendAndAsk);
        }
    }

    #[test]
    fn unsigned_invalid_or_writable_is_kill_for_any_access() {
        let invalid = SignatureStatus::Invalid {
            reason: "revoked".into(),
        };
        for a in ALL {
            assert_eq!(
                d(&facts(SignatureStatus::Unsigned, protected(), a)),
                Decision::Kill
            );
            assert_eq!(d(&facts(invalid.clone(), protected(), a)), Decision::Kill);
            assert_eq!(d(&facts(signed(), writable(), a)), Decision::Kill);
            assert_eq!(
                d(&facts(SignatureStatus::Unsigned, writable(), a)),
                Decision::Kill
            );
        }
    }

    #[test]
    fn explorer_parent_does_not_save_an_untrusted_program() {
        let mut f = facts(SignatureStatus::Unsigned, writable(), Access::Read);
        f.parent_is_explorer = true;
        assert_eq!(d(&f), Decision::Kill);
    }

    #[test]
    fn masquerade_signed_copy_in_user_folder_is_kill() {
        // A genuine Microsoft-signed binary copied into Downloads: signature fine,
        // location wrong, not allowlisted.
        let ms = SignatureStatus::Signed {
            signer: "Microsoft Windows".into(),
            source: SignatureSource::Catalog,
            revocation_unchecked: false,
        };
        let v = decide(&facts(ms, writable(), Access::Read));
        assert_eq!(v.decision, Decision::Kill);
        assert!(v.reasons.iter().any(|r| r.contains("user-writable")));
    }

    #[test]
    fn kernel_needs_context() {
        for pid in [0, 4] {
            let mut f = facts(signed(), protected(), Access::Write);
            f.pid = Some(pid);
            let v = decide(&f);
            assert_eq!(v.decision, Decision::Warn);
            assert!(v.reasons[0].contains("kernel"));
        }
    }

    #[test]
    fn unidentified_program_is_suspend() {
        let mut f = facts(signed(), protected(), Access::Read);
        f.image = None;
        f.signature = None;
        f.location = None;
        assert_eq!(d(&f), Decision::SuspendAndAsk);
    }

    #[test]
    fn destructive_never_below_suspend_unless_allowlisted() {
        for a in [Access::Write, Access::Rename, Access::Delete] {
            for sig in [signed(), SignatureStatus::Unsigned] {
                for loc in [protected(), writable()] {
                    for parent in [false, true] {
                        let mut f = facts(sig.clone(), loc.clone(), a);
                        f.parent_is_explorer = parent;
                        assert!(d(&f) >= Decision::SuspendAndAsk);
                    }
                }
            }
        }
    }

    fn deciding(f: &Facts) -> String {
        let v = decide(f);
        assert!(
            v.reasons
                .iter()
                .any(|r| v.deciding_reason.contains(r.as_str())),
            "the deciding reason comes from the reasons: {v:?}"
        );
        v.deciding_reason
    }

    #[test]
    fn deciding_reason_for_each_row() {
        // Kernel.
        let mut f = facts(signed(), protected(), Access::Read);
        f.pid = Some(4);
        assert!(deciding(&f).contains("kernel"));

        // Unidentified program.
        let mut f = facts(signed(), protected(), Access::Read);
        f.image = None;
        assert!(deciding(&f).contains("unidentified program"));

        // Allowlisted.
        let mut f = facts(signed(), protected(), Access::Read);
        f.allow_rule = Some("Backup tool".into());
        assert!(deciding(&f).contains("allowlist rule \"Backup tool\""));

        // Kill: the untrusted facts, never the signature.
        assert_eq!(
            deciding(&facts(SignatureStatus::Unsigned, protected(), Access::Read)),
            "the program is not digitally signed"
        );
        let invalid = SignatureStatus::Invalid {
            reason: "revoked".into(),
        };
        assert_eq!(
            deciding(&facts(invalid, protected(), Access::Read)),
            "the program's signature is not valid: revoked"
        );
        assert_eq!(
            deciding(&facts(signed(), writable(), Access::Read)),
            "it runs from a user-writable location: in the Downloads folder"
        );
        assert_eq!(
            deciding(&facts(SignatureStatus::Unsigned, writable(), Access::Read)),
            "the program is not digitally signed; it runs from a user-writable location: in the Downloads folder"
        );

        // Signed and protected, destructive.
        assert_eq!(
            deciding(&facts(signed(), protected(), Access::Write)),
            "changing, renaming or deleting a decoy is never normal"
        );

        // Started from Explorer.
        let mut f = facts(signed(), protected(), Access::Read);
        f.parent_is_explorer = true;
        assert!(deciding(&f).contains("started from Windows Explorer"));

        // Signed, protected, not allowlisted.
        assert_eq!(
            deciding(&facts(signed(), protected(), Access::Read)),
            "it is signed and installed, but not on the allowlist"
        );
    }

    #[test]
    fn a_signed_copy_in_a_user_folder_is_not_explained_by_its_signature() {
        let ms = SignatureStatus::Signed {
            signer: "Microsoft Windows".into(),
            source: SignatureSource::Catalog,
            revocation_unchecked: false,
        };
        let v = decide(&facts(ms, writable(), Access::Read));
        assert!(v.reasons[0].contains("signed by"), "{:?}", v.reasons);
        assert!(v.deciding_reason.contains("user-writable"));
        assert!(!v.deciding_reason.contains("signed"));
    }

    #[test]
    fn reasons_are_given() {
        let v = decide(&facts(SignatureStatus::Unsigned, writable(), Access::Write));
        assert!(v.reasons.iter().any(|r| r.contains("not digitally signed")));
        assert!(v.reasons.iter().any(|r| r.contains("Downloads")));
        assert!(v.reasons.iter().any(|r| r.contains("wrote to")));
    }
}
