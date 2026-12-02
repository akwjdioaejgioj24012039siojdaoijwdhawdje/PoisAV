//! Real DPAPI and file-locking tests. No admin needed (user-scope DPAPI).
#![cfg(windows)]

use std::os::windows::fs::OpenOptionsExt;

use poisav_vault::{Dpapi, OriginalStatus, Scope, Vault, VaultError};

const FILE_SHARE_READ: u32 = 1;

#[test]
fn dpapi_key_is_created_once_and_reused() {
    let dir = tempfile::tempdir().unwrap();
    let vdir = dir.path().join("vault");
    let user = Dpapi { scope: Scope::User };

    let original = dir.path().join("payload.exe");
    std::fs::write(&original, b"MZ fake payload for the vault test").unwrap();
    let id = Vault::open(&vdir, &user)
        .unwrap()
        .quarantine(&original, "test")
        .unwrap()
        .id;

    // The key file is a DPAPI blob, not 32 raw bytes.
    let key_file = std::fs::read(vdir.join("vault.key")).unwrap();
    assert!(key_file.len() > 32, "key file looks unwrapped");

    // Reopening unwraps the same key and can decrypt.
    let reopened = Vault::open(&vdir, &user).unwrap();
    reopened.restore(&id, None, false).unwrap();
    assert_eq!(
        std::fs::read(&original).unwrap(),
        b"MZ fake payload for the vault test"
    );

    // A damaged key file can't be unwrapped.
    let mut bad = key_file.clone();
    let i = bad.len() - 5;
    bad[i] ^= 0xFF;
    std::fs::write(vdir.join("vault.key"), bad).unwrap();
    assert!(matches!(Vault::open(&vdir, &user), Err(VaultError::Key(_))));
}

#[test]
fn machine_scope_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let vdir = dir.path().join("vault");
    let machine = Dpapi {
        scope: Scope::Machine,
    };
    Vault::open(&vdir, &machine).unwrap();
    // Opening again with the same scope unwraps the stored key.
    Vault::open(&vdir, &machine).unwrap();
}

#[test]
fn locked_original_is_kept_encrypted_and_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::with_key(dir.path().join("vault"), [3u8; 32]);
    let original = dir.path().join("running.exe");
    std::fs::write(&original, b"MZ pretend this program is running").unwrap();

    // Hold the file open the way a running program's image is held: others may
    // read it, but not delete it.
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&original)
        .unwrap();

    let item = v.quarantine(&original, "test").unwrap();
    match &item.original {
        // Elevated runs can schedule the delete for the next restart.
        OriginalStatus::DeleteAtReboot { .. } | OriginalStatus::Remains { .. } => {}
        OriginalStatus::Deleted => panic!("a locked file can't have been deleted"),
    }
    assert!(original.exists());
    // The record on disk says so too, and the encrypted copy is intact.
    assert_eq!(v.get(&item.id).unwrap().original, item.original);
    assert_eq!(
        v.decrypt(&item.id).unwrap(),
        b"MZ pretend this program is running"
    );
    drop(lock);
}
