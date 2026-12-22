//! Searching and putting back, with ordinary folders standing in for snapshots.

use std::fs;
use std::path::{Path, PathBuf};

use poisav_recovery::find::{find, Why};
use poisav_recovery::Snapshot;

struct Disk {
    _dir: tempfile::TempDir,
    base: PathBuf,
    snapshots: Vec<Snapshot>,
}

/// Bytes that look encrypted.
fn noise(seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..4096)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn text(what: &str) -> Vec<u8> {
    format!("{what}\n").repeat(50).into_bytes()
}

impl Disk {
    fn new() -> Disk {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().to_path_buf();
        fs::create_dir_all(base.join("live").join("docs")).unwrap();
        Disk {
            _dir: dir,
            base,
            snapshots: Vec::new(),
        }
    }

    fn docs(&self) -> PathBuf {
        self.base.join("live").join("docs")
    }

    fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let path = self.docs().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();
        path
    }

    fn snapshot(&mut self) {
        fn copy(from: &Path, to: &Path) {
            fs::create_dir_all(to).unwrap();
            for e in fs::read_dir(from).unwrap().flatten() {
                let to = to.join(e.file_name());
                if e.path().is_dir() {
                    copy(&e.path(), &to);
                } else {
                    fs::copy(e.path(), to).unwrap();
                }
            }
        }
        let n = self.snapshots.len() as u64 + 1;
        let root = self.base.join(format!("snapshot-{n}"));
        copy(&self.base.join("live"), &root);
        self.snapshots.push(Snapshot {
            id: format!("{{{n}}}"),
            drive: self.base.join("live"),
            root,
            taken_unix_ms: n * 1000,
        });
    }

    fn found(&self) -> Vec<(String, Why, u64)> {
        let found = find(&self.docs(), &self.snapshots);
        assert_eq!(found.problems, Vec::<String>::new());
        found
            .documents
            .iter()
            .map(|d| {
                let name = d.path.file_name().unwrap().to_string_lossy().into_owned();
                (name, d.why, d.from_unix_ms)
            })
            .collect()
    }
}

#[test]
fn finds_scrambled_replaced_and_missing_documents_and_nothing_else() {
    let mut disk = Disk::new();
    for name in ["a.docx", "b.docx", "c.docx", "sub/d.docx", "program.dat"] {
        disk.write(name, &text(name));
    }
    disk.snapshot();
    disk.write("a.docx", &noise(1));
    fs::remove_file(disk.docs().join("b.docx")).unwrap();
    disk.write("b.docx.locked", &noise(2));
    disk.write("c.docx", &text("edited since, and fine"));
    fs::remove_file(disk.docs().join("sub/d.docx")).unwrap();
    disk.write("program.dat", &noise(3));
    disk.write("new.docx", &noise(4)); // in no snapshot
    assert_eq!(
        disk.found(),
        [
            ("a.docx".into(), Why::Damaged, 1000),
            ("b.docx".into(), Why::Replaced, 1000),
            ("d.docx".into(), Why::Missing, 1000),
        ]
    );
}

#[test]
fn the_newest_good_version_wins() {
    let mut disk = Disk::new();
    disk.write("a.docx", &text("first"));
    disk.snapshot();
    disk.write("a.docx", &text("second"));
    disk.snapshot();
    // This snapshot was taken after the attack.
    disk.write("a.docx", &noise(1));
    disk.snapshot();
    assert_eq!(disk.found(), [("a.docx".into(), Why::Damaged, 2000)]);
}

#[test]
fn a_copy_that_was_renamed_by_hand_is_not_ransomware() {
    let mut disk = Disk::new();
    disk.write("a.docx", &text("a"));
    disk.snapshot();
    fs::rename(disk.docs().join("a.docx"), disk.docs().join("a.docx.old")).unwrap();
    assert_eq!(disk.found(), [("a.docx".into(), Why::Missing, 1000)]);
}

#[test]
fn a_file_asked_for_by_name_only_has_to_differ() {
    let mut disk = Disk::new();
    let file = disk.write("notes.xyz", &text("one"));
    disk.snapshot();
    disk.write("notes.xyz", &text("two"));
    disk.snapshot();
    let found = |n: usize| -> Vec<(Why, u64)> {
        let found = find(&file, &disk.snapshots[..n]).documents;
        found.iter().map(|d| (d.why, d.from_unix_ms)).collect()
    };
    assert_eq!(found(2), [], "it is the newest version");
    assert_eq!(found(1), [(Why::Asked, 1000)], "without the newest");
}

#[test]
fn a_damaged_file_asked_for_by_name_comes_from_before_the_attack() {
    let mut disk = Disk::new();
    let file = disk.write("a.docx", &text("good"));
    disk.snapshot();
    disk.write("a.docx", &noise(1));
    disk.snapshot();
    let found = find(&file, &disk.snapshots).documents;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].from_unix_ms, 1000);
}

#[test]
fn emptied_and_cut_off_documents_are_damaged() {
    let mut disk = Disk::new();
    for name in ["cut.docx", "empty.docx", "edited.txt", "was-empty.txt"] {
        disk.write(name, &text(name));
    }
    disk.write("short.txt", b"PIN 1234");
    disk.write("was-empty.txt", b"");
    disk.snapshot();
    disk.write("cut.docx", &[0; 20]);
    disk.write("empty.docx", b"");
    disk.write("edited.txt", b"done");
    disk.write("short.txt", &noise(2));
    let damaged = |name: &str| (name.to_string(), Why::Damaged, 1000);
    assert_eq!(
        disk.found(),
        [
            damaged("cut.docx"),
            damaged("empty.docx"),
            damaged("short.txt")
        ]
    );
}

#[cfg(windows)]
#[test]
fn files_that_cannot_be_read_are_mentioned() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut disk = Disk::new();
    let a = disk.write("a.docx", &text("a"));
    disk.snapshot();
    let _in_use = fs::File::options()
        .read(true)
        .share_mode(0)
        .open(&a)
        .unwrap();
    let found = find(&disk.docs(), &disk.snapshots);
    assert!(found.documents.is_empty());
    assert_eq!(found.problems.len(), 1, "{:?}", found.problems);
}

#[test]
fn other_drives_are_not_searched() {
    let mut disk = Disk::new();
    disk.write("a.docx", &text("a"));
    disk.snapshot();
    let found = find(&disk.base.join("elsewhere"), &disk.snapshots);
    assert!(found.documents.is_empty());
}

#[cfg(unix)]
#[test]
fn links_in_a_snapshot_are_not_followed() {
    let mut disk = Disk::new();
    let secret = disk.base.join("secret");
    fs::create_dir(&secret).unwrap();
    fs::write(secret.join("private.docx"), text("private")).unwrap();
    disk.write("a.docx", &text("a"));
    disk.snapshot();
    let root = disk.snapshots[0].root.join("docs");
    std::os::unix::fs::symlink(&secret, root.join("link")).unwrap();
    assert_eq!(disk.found(), []);
    let inside = find(&disk.docs().join("link"), &disk.snapshots);
    let through = find(&disk.docs().join("link/private.docx"), &disk.snapshots);
    assert!(inside.documents.is_empty() && through.documents.is_empty());
}

#[cfg(windows)]
mod windows {
    use super::*;
    use poisav_recovery::find::put_back;

    #[test]
    fn puts_the_good_version_back_and_keeps_the_damaged_one() {
        let mut disk = Disk::new();
        let a = disk.write("a.docx", &text("good"));
        let gone = disk.write("sub/gone.docx", &text("gone"));
        disk.snapshot();
        let saved = a.metadata().unwrap().modified().unwrap();
        disk.write("a.docx", &noise(1));
        disk.write("a.docx.damaged", b"from an earlier time");
        fs::remove_dir_all(gone.parent().unwrap()).unwrap();
        let found = find(&disk.docs(), &disk.snapshots).documents;
        assert_eq!(found.len(), 2);
        fs::File::options()
            .write(true)
            .open(&found[0].source)
            .unwrap()
            .set_modified(saved)
            .unwrap();
        let aside = put_back(&found[0]).unwrap().unwrap();
        assert_eq!(aside.file_name().unwrap(), "a.docx.damaged-2");
        assert_eq!(fs::read(&aside).unwrap(), noise(1));
        assert_eq!(fs::read(&a).unwrap(), text("good"));
        assert_eq!(a.metadata().unwrap().modified().unwrap(), saved);
        assert_eq!(put_back(&found[1]).unwrap(), None);
        assert_eq!(fs::read(&gone).unwrap(), text("gone"));
        assert_eq!(disk.found(), [], "nothing left to do");
        let names: Vec<_> = fs::read_dir(disk.docs()).unwrap().flatten().collect();
        assert_eq!(names.len(), 4, "no temporary files: {names:?}");
    }

    /// Needs an elevated prompt: takes a real snapshot of the system drive.
    #[test]
    #[ignore = "needs administrator rights; takes and deletes a snapshot of the system drive"]
    fn a_real_snapshot_brings_a_file_back() {
        use poisav_recovery::{Snapshots, WindowsSnapshots};
        let mut disk = Disk::new();
        disk.base = fs::canonicalize(&disk.base).unwrap();
        let long = disk.base.to_string_lossy().replace(r"\\?\", "");
        disk.base = long.into();
        let a = disk.write("a.docx", &text("good"));
        let drive: PathBuf = a.components().take(2).collect();
        let windows = WindowsSnapshots;
        assert!(windows.free_percent(&drive).unwrap() <= 100);
        let id = windows.create(&drive).unwrap();
        let result = std::panic::catch_unwind(|| {
            let mine: Vec<Snapshot> = windows
                .list()
                .unwrap()
                .into_iter()
                .filter(|s| s.id.eq_ignore_ascii_case(&id))
                .collect();
            assert_eq!(mine.len(), 1);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            assert!(now.abs_diff(mine[0].taken_unix_ms) < 120_000, "{mine:?}");
            fs::write(&a, noise(1)).unwrap();
            let found = find(a.parent().unwrap(), &mine).documents;
            assert_eq!(found.len(), 1);
            put_back(&found[0]).unwrap();
            assert_eq!(fs::read(&a).unwrap(), text("good"));
        });
        windows.delete(&id).unwrap();
        let left = windows.list().unwrap();
        assert!(!left.iter().any(|s| s.id.eq_ignore_ascii_case(&id)));
        result.unwrap();
    }
}
