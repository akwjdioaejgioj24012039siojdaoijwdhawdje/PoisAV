//! Real signature checks against files on this Windows machine. No admin needed.
#![cfg(windows)]

use std::path::PathBuf;

use poisav_trust::{
    system_engine, Access, Decision, SignatureSource, SignatureStatus, SignatureVerifier,
    WindowsVerifier,
};

fn system32(name: &str) -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(root).join("System32").join(name)
}

#[test]
fn notepad_is_catalog_signed_by_microsoft_and_protected() {
    let notepad = system32("notepad.exe");
    let status = WindowsVerifier.verify(&notepad);
    match &status {
        SignatureStatus::Signed { signer, source, .. } => {
            assert!(signer.starts_with("Microsoft"), "signer: {signer}");
            assert_eq!(*source, SignatureSource::Catalog);
        }
        other => panic!("notepad.exe should be signed, got {other}"),
    }
    let e = system_engine(None).evaluate(Some(1000), Some(&notepad), None, Access::Read);
    assert!(e.facts.location.unwrap().is_protected());
    // Signed and protected but not on the allowlist.
    assert_eq!(e.verdict.decision, Decision::SuspendAndAsk);
}

#[test]
fn explorer_is_allowlisted() {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let explorer = PathBuf::from(root).join("explorer.exe");
    let e = system_engine(None).evaluate(Some(1000), Some(&explorer), None, Access::Read);
    assert_eq!(
        e.verdict.decision,
        Decision::Ignore,
        "{:?}",
        e.verdict.reasons
    );
}

#[test]
fn copy_of_notepad_in_temp_is_a_masquerade() {
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("notepad.exe");
    std::fs::copy(system32("notepad.exe"), &copy).unwrap();

    // The catalog lists the file by hash, so the copy is still "Microsoft-signed".
    let status = WindowsVerifier.verify(&copy);
    assert!(
        status.signer().is_some_and(|s| s.starts_with("Microsoft")),
        "copy should still verify: {status}"
    );
    let e = system_engine(None).evaluate(Some(1000), Some(&copy), None, Access::Read);
    assert!(!e.facts.location.as_ref().unwrap().is_protected());
    assert!(e.facts.allow_rule.is_none());
    assert_eq!(e.verdict.decision, Decision::Kill);
}

#[test]
fn freshly_built_rust_binary_is_unsigned() {
    // This test executable is built by cargo and never signed.
    let me = std::env::current_exe().unwrap();
    assert_eq!(WindowsVerifier.verify(&me), SignatureStatus::Unsigned);
}

#[test]
fn tampered_signed_file_is_not_trusted() {
    // Flip a byte near the end of a signed copy: the catalog hash no longer matches
    // and there is no embedded signature, so it must not come back as signed.
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("notepad.exe");
    let mut bytes = std::fs::read(system32("notepad.exe")).unwrap();
    let i = bytes.len() / 2;
    bytes[i] ^= 0xFF;
    std::fs::write(&copy, bytes).unwrap();
    let status = WindowsVerifier.verify(&copy);
    assert!(
        status.signer().is_none(),
        "tampered copy verified: {status}"
    );
}
