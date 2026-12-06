//! The simulator binary refuses unmarked folders and round-trips a marked one.

use std::fs;
use std::process::Command;

const EXE: &str = env!("CARGO_BIN_EXE_poisav-simulator");

#[test]
fn refuses_an_unmarked_folder_and_touches_nothing() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("precious.txt"), b"keep me").unwrap();
    let out = Command::new(EXE)
        .args(["--mode", "encrypt", "--target"])
        .arg(d.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("refusing"));
    assert_eq!(fs::read(d.path().join("precious.txt")).unwrap(), b"keep me");
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
}

#[test]
fn encrypts_and_undoes_a_marked_folder() {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join(".poisav-test-folder"), b"").unwrap();
    fs::write(d.path().join("a.txt"), b"alpha").unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(EXE)
            .args(args)
            .arg("--target")
            .arg(d.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let text = run(&["--mode", "encrypt"]);
    assert!(text.contains(" lock 5 "), "{text}");
    assert!(!d.path().join("a.txt").exists());
    let text = run(&["--undo"]);
    assert!(text.contains(" restore 5 "), "{text}");
    assert_eq!(fs::read(d.path().join("a.txt")).unwrap(), b"alpha");
}
