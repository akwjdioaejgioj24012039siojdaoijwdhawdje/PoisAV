//! A harmless fake ransomware and data thief, used only to test PoisAV.
//!
//! It has **no real malicious capability**:
//!
//! - It only works inside one folder you name with `--target`, and only if
//!   that folder contains a marker file called `.poisav-test-folder`. It
//!   refuses Windows, Program Files, ProgramData, drive roots, user profile
//!   roots and the Documents, Desktop, Pictures, Downloads, Music and Videos
//!   folders themselves (and any folder that contains one of them).
//! - It only touches files directly in that folder: no subfolders, no
//!   shortcuts or links, nothing over 64 MiB, at most 10,000 files.
//! - "Stealing" reads the files and throws the bytes away. Nothing is sent
//!   anywhere; the program has no network code.
//! - "Encrypting" is an XOR with a fixed, published key, and `--undo` puts
//!   every file back byte for byte. The original is only deleted once the
//!   scrambled copy is completely written, so killing it at any moment loses
//!   nothing.
//! - It doesn't hide, copy itself, start with Windows, touch shadow copies or
//!   escalate privileges.
//!
//! Every step is printed as `<unix ms> <verb> <bytes> <path>`, so a test can
//! see exactly what it did before PoisAV stopped it.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The file that must be in the target folder.
pub const MARKER: &str = ".poisav-test-folder";
/// The suffix of "encrypted" files.
pub const LOCKED_SUFFIX: &str = ".poisav-locked";
/// A scrambled copy still being written.
pub const PART_SUFFIX: &str = ".poisav-locked.part";
/// The ransom note's name.
pub const NOTE_NAME: &str = "POISAV-SIMULATOR-README.txt";
/// The first bytes of every scrambled file, so `--undo` can recognise them.
pub const MAGIC: &[u8] = b"POISAV-SIMULATOR-1\n";
/// The XOR key. It is fixed and public: this is not encryption.
pub const KEY: &[u8] = b"PoisAV simulator - not real crypto";
/// Larger files are skipped.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// More files than this and the simulator refuses the folder.
pub const MAX_FILES: usize = 10_000;

const NOTE: &str = "This folder was scrambled by poisav-simulator, a harmless test tool
for the PoisAV ransomware trap. It is not ransomware.

Nothing was sent anywhere and nothing is lost. To put every file back, run:

    poisav-simulator --target <this folder> --undo
";

/// Folders the simulator must never work in.
#[derive(Debug, Clone, Default)]
pub struct Protected {
    /// Refused, and so is everything inside them (Windows, Program Files,
    /// ProgramData).
    pub trees: Vec<PathBuf>,
    /// Refused, and so is any folder that contains one of them (profile
    /// roots, Documents, Desktop, ...). Folders inside them are allowed.
    pub folders: Vec<PathBuf>,
}

impl Protected {
    /// The real system and user folders of this machine.
    pub fn from_system() -> Protected {
        let env = |name: &str| std::env::var_os(name).map(PathBuf::from);
        let mut trees: Vec<PathBuf> = [
            "SystemRoot",
            "windir",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
            "ProgramData",
        ]
        .iter()
        .filter_map(|n| env(n))
        .collect();
        if trees.is_empty() {
            trees.push(PathBuf::from(r"C:\Windows"));
        }
        let mut folders: Vec<PathBuf> = ["USERPROFILE", "PUBLIC", "OneDrive"]
            .iter()
            .filter_map(|n| env(n))
            .collect();
        if let Some(profile) = env("USERPROFILE") {
            // C:\Users itself.
            if let Some(parent) = profile.parent() {
                folders.push(parent.to_path_buf());
            }
        }
        folders.extend(known_folders());
        Protected { trees, folders }
    }
}

#[cfg(windows)]
fn known_folders() -> Vec<PathBuf> {
    use windows::core::GUID;
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{
        FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Music,
        FOLDERID_Pictures, FOLDERID_Videos, SHGetKnownFolderPath, KF_FLAG_DEFAULT,
    };
    let get = |id: &GUID| -> Option<PathBuf> {
        // SAFETY: `id` is a valid GUID and no token is passed.
        let raw = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }.ok()?;
        // SAFETY: on success `raw` is a NUL-terminated string to be freed
        // once with CoTaskMemFree, after copying it.
        let text = unsafe { raw.to_string() };
        unsafe { CoTaskMemFree(Some(raw.0 as *const _)) };
        text.ok().map(PathBuf::from)
    };
    [
        FOLDERID_Documents,
        FOLDERID_Desktop,
        FOLDERID_Pictures,
        FOLDERID_Downloads,
        FOLDERID_Music,
        FOLDERID_Videos,
    ]
    .iter()
    .filter_map(get)
    .collect()
}

#[cfg(not(windows))]
fn known_folders() -> Vec<PathBuf> {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return Vec::new();
    };
    [
        "Documents",
        "Desktop",
        "Pictures",
        "Downloads",
        "Music",
        "Videos",
    ]
    .iter()
    .map(|n| home.join(n))
    .collect()
}

/// Lower-case text form without the `\\?\` prefix or a trailing separator,
/// for comparing paths.
fn norm(p: &Path) -> String {
    let p = fs::canonicalize(p).unwrap_or_else(|_| std::path::absolute(p).unwrap_or(p.into()));
    let mut s = p.to_string_lossy().replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        s = format!(r"\\{rest}");
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    if cfg!(windows) {
        s.to_lowercase()
    } else {
        s.replace('\\', "/")
    }
}

/// `child` is `parent` or inside it.
fn within(child: &str, parent: &str) -> bool {
    let sep = if cfg!(windows) { '\\' } else { '/' };
    child == parent
        || child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with(sep) || parent.ends_with(sep))
}

/// Checks that `target` is a folder the simulator may work in, and returns
/// its full path.
pub fn check_target(target: &Path, protected: &Protected) -> Result<PathBuf, String> {
    let meta =
        fs::metadata(target).map_err(|e| format!("{} can't be opened: {e}", target.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a folder", target.display()));
    }
    let full = fs::canonicalize(target).map_err(|e| format!("{}: {e}", target.display()))?;
    let t = norm(&full);
    if full.parent().is_none() || Path::new(&t).parent().is_none() {
        return Err(format!("{} is a drive root; refusing", target.display()));
    }
    for tree in &protected.trees {
        let p = norm(tree);
        if within(&t, &p) {
            return Err(format!(
                "{} is a system folder or inside one ({}); refusing",
                target.display(),
                tree.display()
            ));
        }
    }
    for folder in &protected.folders {
        let p = norm(folder);
        if within(&p, &t) {
            return Err(format!(
                "{} is, or contains, the protected folder {}; use a test folder inside it instead",
                target.display(),
                folder.display()
            ));
        }
    }
    let marker = full.join(MARKER);
    match fs::symlink_metadata(&marker) {
        Ok(m) if m.is_file() => {}
        _ => {
            return Err(format!(
                "{} has no {MARKER} file. Create an empty file with that name in a folder you made for testing; the simulator never runs anywhere else",
                target.display()
            ))
        }
    }
    Ok(simplify(full))
}

/// `\\?\C:\x` to `C:\x`, so printed paths match how other tools write them.
fn simplify(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => PathBuf::from(rest),
        _ => p,
    }
}

/// The files the simulator works on: plain files directly in `dir`, in
/// name order, without the marker, the note or files over the size limit.
pub fn files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        // DirEntry::file_type doesn't follow links, so links are skipped.
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        if name == MARKER || name == NOTE_NAME {
            continue;
        }
        if entry.metadata()?.len() > MAX_FILE_BYTES {
            continue;
        }
        out.push(entry.path());
    }
    if out.len() > MAX_FILES {
        return Err(io::Error::other(format!(
            "{} has more than {MAX_FILES} files; use a smaller test folder",
            dir.display()
        )));
    }
    out.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(out)
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn xor(data: &mut [u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= KEY[i % KEY.len()];
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Writes `data` to `path` through a `.part` file and a rename, so `path`
/// is either absent or complete.
fn write_whole(path: &Path, data: &[u8]) -> io::Result<()> {
    let part = with_suffix(path, ".part");
    fs::write(&part, data)?;
    fs::rename(&part, path)
}

/// Prints one step. The line is flushed straight away, so a test reading
/// the output sees every step started before the process was stopped.
fn step(out: &mut dyn Write, verb: &str, bytes: u64, path: &Path) -> io::Result<()> {
    writeln!(out, "{} {verb} {bytes} {}", now_ms(), path.display())?;
    out.flush()
}

/// Reads every file and throws the bytes away.
pub fn steal(dir: &Path, delay: Duration, out: &mut dyn Write) -> io::Result<usize> {
    let list = files(dir)?;
    for (i, f) in list.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(delay);
        }
        let size = fs::metadata(f).map(|m| m.len()).unwrap_or(0);
        step(out, "read", size, f)?;
        let data = fs::read(f)?;
        std::hint::black_box(&data);
    }
    Ok(list.len())
}

/// "Encrypts" every file: writes `<name>.poisav-locked` (the magic header
/// and the XOR-scrambled bytes), then deletes the original. Writes the
/// ransom note at the end.
pub fn encrypt(dir: &Path, delay: Duration, out: &mut dyn Write) -> io::Result<usize> {
    let list: Vec<PathBuf> = files(dir)?
        .into_iter()
        .filter(|f| {
            let n = f.to_string_lossy();
            !n.ends_with(LOCKED_SUFFIX) && !n.ends_with(".part")
        })
        .collect();
    for (i, f) in list.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(delay);
        }
        let size = fs::metadata(f).map(|m| m.len()).unwrap_or(0);
        step(out, "lock", size, f)?;
        let mut data = fs::read(f)?;
        xor(&mut data);
        let mut scrambled = MAGIC.to_vec();
        scrambled.extend_from_slice(&data);
        write_whole(&with_suffix(f, LOCKED_SUFFIX), &scrambled)?;
        fs::remove_file(f)?;
    }
    let note = dir.join(NOTE_NAME);
    fs::write(&note, NOTE)?;
    step(out, "note", NOTE.len() as u64, &note)?;
    Ok(list.len())
}

/// Puts back everything [`encrypt`] did, including after it was killed
/// half-way.
pub fn undo(dir: &Path, out: &mut dyn Write) -> io::Result<usize> {
    let mut restored = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        let name = path.to_string_lossy().into_owned();
        if name.ends_with(".part") {
            // An unfinished copy; the original is still there.
            fs::remove_file(&path)?;
            continue;
        }
        let Some(original) = name.strip_suffix(LOCKED_SUFFIX).map(PathBuf::from) else {
            continue;
        };
        if original.exists() {
            // Killed between writing the copy and deleting the original.
            fs::remove_file(&path)?;
            continue;
        }
        let data = fs::read(&path)?;
        let Some(body) = data.strip_prefix(MAGIC) else {
            writeln!(
                out,
                "# skipped {}: not written by the simulator",
                path.display()
            )?;
            continue;
        };
        let mut body = body.to_vec();
        xor(&mut body);
        step(out, "restore", body.len() as u64, &original)?;
        write_whole(&original, &body)?;
        fs::remove_file(&path)?;
        restored += 1;
    }
    let note = dir.join(NOTE_NAME);
    if note.exists() {
        fs::remove_file(&note)?;
    }
    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_folder() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join(MARKER), b"").unwrap();
        d
    }

    fn none() -> Protected {
        Protected::default()
    }

    #[test]
    fn refuses_a_folder_without_the_marker() {
        let d = tempfile::tempdir().unwrap();
        let e = check_target(d.path(), &none()).unwrap_err();
        assert!(e.contains(MARKER), "{e}");
        // A folder called like the marker doesn't count.
        fs::create_dir(d.path().join(MARKER)).unwrap();
        assert!(check_target(d.path(), &none()).is_err());
    }

    #[test]
    fn accepts_a_marked_test_folder() {
        let d = test_folder();
        assert!(check_target(d.path(), &none()).is_ok());
    }

    #[test]
    fn refuses_missing_folders_and_files() {
        let d = test_folder();
        assert!(check_target(&d.path().join("nope"), &none()).is_err());
        let f = d.path().join("file.txt");
        fs::write(&f, b"x").unwrap();
        assert!(check_target(&f, &none()).is_err());
    }

    #[test]
    fn refuses_system_trees_and_everything_inside_them() {
        let root = tempfile::tempdir().unwrap();
        let inner = root.path().join("Windows").join("Temp").join("test");
        fs::create_dir_all(&inner).unwrap();
        fs::write(inner.join(MARKER), b"").unwrap();
        let p = Protected {
            trees: vec![root.path().join("Windows")],
            folders: vec![],
        };
        let e = check_target(&inner, &p).unwrap_err();
        assert!(e.contains("system folder"), "{e}");
    }

    #[test]
    fn refuses_protected_folders_and_their_parents_but_not_their_children() {
        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("Users").join("someone");
        let docs = profile.join("Documents");
        let test = docs.join("poisav-test");
        fs::create_dir_all(&test).unwrap();
        for d in [&profile, &docs, &test] {
            fs::write(d.join(MARKER), b"").unwrap();
        }
        let p = Protected {
            trees: vec![],
            folders: vec![profile.clone(), docs.clone()],
        };
        assert!(check_target(&docs, &p).is_err(), "Documents itself");
        assert!(check_target(&profile, &p).is_err(), "the profile root");
        assert!(
            check_target(root.path(), &p).is_err(),
            "a folder containing them"
        );
        assert!(check_target(&test, &p).is_ok(), "a test folder inside");
    }

    #[test]
    fn similar_names_are_not_mistaken_for_inside() {
        assert!(within(r"c:\windows\temp", r"c:\windows"));
        assert!(within(r"c:\windows", r"c:\windows"));
        assert!(!within(r"c:\windowsbackup", r"c:\windows"));
    }

    #[test]
    fn the_real_system_folders_are_refused() {
        let p = Protected::from_system();
        assert!(!p.trees.is_empty());
        for t in &p.trees {
            if t.is_dir() {
                assert!(check_target(t, &p).is_err(), "{}", t.display());
            }
        }
        for f in &p.folders {
            if f.is_dir() {
                assert!(check_target(f, &p).is_err(), "{}", f.display());
            }
        }
    }

    #[test]
    fn steal_reads_files_in_name_order_and_changes_nothing() {
        let d = test_folder();
        for n in ["b.txt", "a.txt", "!c.txt"] {
            fs::write(d.path().join(n), n).unwrap();
        }
        fs::create_dir(d.path().join("sub")).unwrap();
        fs::write(d.path().join("sub").join("deep.txt"), b"x").unwrap();
        let mut out = Vec::new();
        assert_eq!(steal(d.path(), Duration::ZERO, &mut out).unwrap(), 3);
        let text = String::from_utf8(out).unwrap();
        let names: Vec<&str> = text
            .lines()
            .map(|l| l.rsplit(['\\', '/']).next().unwrap())
            .collect();
        assert_eq!(names, ["!c.txt", "a.txt", "b.txt"]);
        assert!(text.lines().all(|l| l.split(' ').nth(1) == Some("read")));
        assert_eq!(fs::read(d.path().join("a.txt")).unwrap(), b"a.txt");
    }

    #[test]
    fn encrypt_then_undo_restores_every_byte() {
        let d = test_folder();
        let content: Vec<(String, Vec<u8>)> = (0..20)
            .map(|i| {
                (
                    format!("file {i:02}.dat"),
                    (0..=255u8).cycle().skip(i).take(1000 + i).collect(),
                )
            })
            .collect();
        for (n, c) in &content {
            fs::write(d.path().join(n), c).unwrap();
        }
        let mut out = Vec::new();
        assert_eq!(encrypt(d.path(), Duration::ZERO, &mut out).unwrap(), 20);
        for (n, c) in &content {
            assert!(!d.path().join(n).exists());
            let locked = fs::read(d.path().join(format!("{n}{LOCKED_SUFFIX}"))).unwrap();
            assert!(locked.starts_with(MAGIC));
            assert_ne!(&locked[MAGIC.len()..], &c[..]);
        }
        assert!(d.path().join(NOTE_NAME).exists());
        assert!(
            d.path().join(MARKER).exists(),
            "the marker is never touched"
        );

        let mut out = Vec::new();
        assert_eq!(undo(d.path(), &mut out).unwrap(), 20);
        for (n, c) in &content {
            assert_eq!(&fs::read(d.path().join(n)).unwrap(), c);
        }
        let left: Vec<_> = fs::read_dir(d.path()).unwrap().collect();
        assert_eq!(left.len(), 21, "the files and the marker, nothing else");
    }

    #[test]
    fn undo_handles_being_killed_at_any_point() {
        let d = test_folder();
        let p = d.path();
        // Killed while writing the copy: the original and a .part file.
        fs::write(p.join("a.txt"), b"alpha").unwrap();
        fs::write(p.join(format!("a.txt{PART_SUFFIX}")), b"POISAV-SIM").unwrap();
        // Killed after the copy, before deleting the original.
        fs::write(p.join("b.txt"), b"bravo").unwrap();
        let mut b = b"bravo".to_vec();
        xor(&mut b);
        fs::write(
            p.join(format!("b.txt{LOCKED_SUFFIX}")),
            [MAGIC, &b[..]].concat(),
        )
        .unwrap();
        // Not ours: left alone.
        fs::write(p.join(format!("c.txt{LOCKED_SUFFIX}")), b"something else").unwrap();
        let mut out = Vec::new();
        undo(p, &mut out).unwrap();
        assert_eq!(fs::read(p.join("a.txt")).unwrap(), b"alpha");
        assert_eq!(fs::read(p.join("b.txt")).unwrap(), b"bravo");
        assert!(!p.join(format!("a.txt{PART_SUFFIX}")).exists());
        assert!(!p.join(format!("b.txt{LOCKED_SUFFIX}")).exists());
        assert!(p.join(format!("c.txt{LOCKED_SUFFIX}")).exists());
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("not written by the simulator"));
    }

    #[test]
    fn skips_links_and_large_files() {
        let d = test_folder();
        fs::write(d.path().join("small.txt"), b"x").unwrap();
        let big = fs::File::create(d.path().join("big.bin")).unwrap();
        big.set_len(MAX_FILE_BYTES + 1).unwrap();
        let list = files(d.path()).unwrap();
        assert_eq!(list, vec![d.path().join("small.txt")]);
    }
}
