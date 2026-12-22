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
    // Never handed to delete-at-reboot: that path follows junctions at restart.
    assert!(
        matches!(item.original, OriginalStatus::Remains { .. }),
        "{:?}",
        item.original
    );
    assert!(original.exists());
    // The record on disk says so too, and the encrypted copy is intact.
    assert_eq!(v.get(&item.id).unwrap().original, item.original);
    assert_eq!(
        v.decrypt(&item.id).unwrap(),
        b"MZ pretend this program is running"
    );
    // For the response engine that is a failure, so it is tried again, and tries by
    // exact contents leave no copies behind.
    let q: &dyn poisav_response::quarantine::Quarantine = &v;
    assert!(q.quarantine(&original, "test").is_err());
    let copies = v.list().unwrap().len();
    let hash = v.get(&item.id).unwrap().sha256;
    let hash: [u8; 32] =
        std::array::from_fn(|i| u8::from_str_radix(&hash[2 * i..2 * i + 2], 16).unwrap());
    assert!(q.quarantine_exact(&original, &hash, "test").is_err());
    assert_eq!(v.list().unwrap().len(), copies);
    drop(lock);
}

/// Makes `link` a directory junction to `target`. Junctions don't need admin.
fn junction(link: &std::path::Path, target: &std::path::Path) {
    let out = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(out.status.success(), "mklink /J failed: {out:?}");
}

#[test]
fn quarantine_refuses_a_file_reached_through_a_swapped_folder() {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::with_key(dir.path().join("vault"), [3u8; 32]);
    // A file the attacker must not be able to get deleted.
    let system = dir.path().join("system");
    std::fs::create_dir(&system).unwrap();
    std::fs::write(system.join("evil.exe"), b"precious system file").unwrap();
    // The malware ran from Downloads\evil.exe; after it was suspended the user
    // replaced the Downloads folder with a junction to the system folder.
    let downloads = dir.path().join("downloads");
    junction(&downloads, &system);

    let result = v.quarantine(&downloads.join("evil.exe"), "test");

    assert!(
        matches!(result, Err(VaultError::Unsafe { .. })),
        "{result:?}"
    );
    assert_eq!(
        std::fs::read(system.join("evil.exe")).unwrap(),
        b"precious system file"
    );
    assert!(v.list().unwrap().is_empty());
}

#[test]
fn restore_refuses_a_target_under_a_junction() {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::with_key(dir.path().join("vault"), [3u8; 32]);
    let downloads = dir.path().join("downloads");
    std::fs::create_dir(&downloads).unwrap();
    let original = downloads.join("evil.exe");
    std::fs::write(&original, b"MZ attacker binary").unwrap();
    let id = v.quarantine(&original, "test").unwrap().id;

    // The user swaps Downloads for a junction to a folder they can't write,
    // such as the all-users Startup folder, then asks for a restore.
    let startup = dir.path().join("startup");
    std::fs::create_dir(&startup).unwrap();
    std::fs::remove_dir(&downloads).unwrap();
    junction(&downloads, &startup);

    for force in [false, true] {
        let r = v.restore(&id, None, force);
        assert!(matches!(r, Err(VaultError::Unsafe { .. })), "{r:?}");
        assert!(!startup.join("evil.exe").exists(), "force={force}");
    }
    assert_eq!(v.list().unwrap().len(), 1, "the item stays in the vault");
}

#[test]
fn restore_refuses_a_junction_higher_up_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::with_key(dir.path().join("vault"), [3u8; 32]);
    let user = dir.path().join("user");
    std::fs::create_dir_all(user.join("tools")).unwrap();
    let original = user.join("tools").join("evil.exe");
    std::fs::write(&original, b"MZ attacker binary").unwrap();
    let id = v.quarantine(&original, "test").unwrap().id;

    // `user` becomes a junction; `tools` doesn't exist under its target, so a
    // plain create_dir_all would create it there.
    let protected = dir.path().join("protected");
    std::fs::create_dir(&protected).unwrap();
    std::fs::remove_dir_all(&user).unwrap();
    junction(&user, &protected);

    let r = v.restore(&id, None, false);
    assert!(matches!(r, Err(VaultError::Unsafe { .. })), "{r:?}");
    assert!(!protected.join("tools").exists());
}

/// Elevated only: PendingFileRenameOperations can only be written by admins, so
/// this proves nothing unless run as one.
#[test]
#[ignore = "needs administrator rights"]
fn locked_original_is_never_scheduled_for_delete_at_reboot() {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::with_key(dir.path().join("vault"), [3u8; 32]);
    let original = dir.path().join("held-open.exe");
    std::fs::write(&original, b"MZ held open").unwrap();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&original)
        .unwrap();
    let _ = v.quarantine(&original, "test");
    drop(lock);
    let out = std::process::Command::new("reg")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
            "/v",
            "PendingFileRenameOperations",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
    let name = original
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_lowercase();
    assert!(!text.contains(&name), "scheduled at reboot: {text}");
}

fn icacls(args: &[&std::ffi::OsStr]) {
    let out = std::process::Command::new("icacls")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "icacls failed: {out:?}");
}

#[test]
fn a_file_that_can_be_read_but_not_deleted_is_still_quarantined() {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::with_key(dir.path().join("vault"), [3u8; 32]);
    let folder = dir.path().join("locked");
    std::fs::create_dir(&folder).unwrap();
    let original = folder.join("evil.exe");
    std::fs::write(&original, b"MZ can't delete me").unwrap();
    // Everyone: no delete on the file, no delete-child on its folder.
    icacls(&[
        original.as_os_str(),
        "/deny".as_ref(),
        "*S-1-1-0:(DE)".as_ref(),
    ]);
    icacls(&[
        folder.as_os_str(),
        "/deny".as_ref(),
        "*S-1-1-0:(DC)".as_ref(),
    ]);

    let result = v.quarantine(&original, "test");

    icacls(&[
        folder.as_os_str(),
        "/remove:d".as_ref(),
        "*S-1-1-0".as_ref(),
    ]);
    icacls(&[
        original.as_os_str(),
        "/remove:d".as_ref(),
        "*S-1-1-0".as_ref(),
    ]);
    let item = result.unwrap();
    assert!(matches!(item.original, OriginalStatus::Remains { .. }));
    assert!(original.exists());
    assert_eq!(v.decrypt(&item.id).unwrap(), b"MZ can't delete me");
}

#[test]
fn forced_restore_replaces_the_file_and_leaves_no_temporaries() {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::with_key(dir.path().join("vault"), [3u8; 32]);
    let folder = dir.path().join("downloads");
    std::fs::create_dir(&folder).unwrap();
    let original = folder.join("tool.exe");
    std::fs::write(&original, b"MZ the real tool").unwrap();
    let id = v.quarantine(&original, "test").unwrap().id;
    std::fs::write(&original, b"something newer").unwrap();

    v.restore(&id, None, true).unwrap();

    assert_eq!(std::fs::read(&original).unwrap(), b"MZ the real tool");
    let names: Vec<_> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["tool.exe"]);
}

#[test]
fn forced_restore_onto_a_folder_fails_and_keeps_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::with_key(dir.path().join("vault"), [3u8; 32]);
    let folder = dir.path().join("downloads");
    std::fs::create_dir(&folder).unwrap();
    let original = folder.join("tool.exe");
    std::fs::write(&original, b"MZ the real tool").unwrap();
    let id = v.quarantine(&original, "test").unwrap().id;
    // Something else now has that name, and it isn't a file.
    std::fs::create_dir(&original).unwrap();
    std::fs::write(original.join("keep.txt"), b"keep").unwrap();

    assert!(v.restore(&id, None, true).is_err());

    assert_eq!(std::fs::read(original.join("keep.txt")).unwrap(), b"keep");
    assert_eq!(
        std::fs::read_dir(&folder).unwrap().count(),
        1,
        "no temporaries"
    );
    assert_eq!(v.list().unwrap().len(), 1, "the item stays in the vault");
}
