//! What PoisAV records about a process before acting on it.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use poisav_trust::{Access, SignatureVerifier, TrustEngine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::os::{filetime_to_unix_ms, ProcessEntry, ProcessOps, TcpConnection};

/// How far up the parent chain to record.
pub const PARENT_DEPTH: usize = 5;

/// One ancestor of the process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ancestor {
    /// Its pid.
    pub pid: u32,
    /// Its executable name.
    pub name: String,
    /// Full path, if readable.
    pub image: Option<PathBuf>,
    /// Start time, milliseconds since 1970.
    pub started_unix_ms: Option<u64>,
}

/// The evidence record, saved as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// When this was captured, milliseconds since 1970.
    pub captured_unix_ms: u64,
    /// The process.
    pub pid: u32,
    /// Its executable name.
    pub name: String,
    /// Full path of its executable.
    pub image: Option<PathBuf>,
    /// SHA-256 of the executable, in hex.
    pub sha256: Option<String>,
    /// Who signed it, from the trust engine.
    pub signature: Option<String>,
    /// Protected or user-writable, from the trust engine.
    pub location: Option<String>,
    /// True if the executable is in a protected system folder.
    pub location_protected: Option<bool>,
    /// The command line it was started with.
    pub command_line: Option<String>,
    /// Start time, milliseconds since 1970.
    pub started_unix_ms: Option<u64>,
    /// The account it runs as.
    pub user: Option<String>,
    /// The Windows session it runs in.
    pub session_id: Option<u32>,
    /// Parent, grandparent and so on, up to [`PARENT_DEPTH`] levels.
    pub parents: Vec<Ancestor>,
    /// The process and its descendants that the response covers.
    pub tree: Vec<u32>,
    /// TCP connections owned by the process.
    pub tcp_connections: Vec<TcpConnection>,
    /// The decision that led here.
    pub decision: String,
    /// Why, from the trust engine.
    pub reasons: Vec<String>,
    /// Anything that couldn't be collected, and why.
    pub notes: Vec<String>,
}

/// What the trust engine says about an executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageFacts {
    /// Signature, in words.
    pub signature: String,
    /// Location class, in words.
    pub location: String,
    /// True if it lives in a protected system folder.
    pub protected: bool,
}

/// Signer and location for an executable. Implemented by the trust engine; tests
/// can use a closure.
pub trait ImageTrust {
    /// Describes `image`.
    fn describe(&self, image: &Path) -> ImageFacts;
}

impl<V: SignatureVerifier> ImageTrust for TrustEngine<V> {
    fn describe(&self, image: &Path) -> ImageFacts {
        let facts = self.evaluate(None, Some(image), None, Access::Read).facts;
        ImageFacts {
            signature: facts.signature.map(|s| s.to_string()).unwrap_or_default(),
            protected: facts.location.as_ref().is_some_and(|l| l.is_protected()),
            location: facts.location.map(|l| l.to_string()).unwrap_or_default(),
        }
    }
}

impl<T: ImageTrust + ?Sized> ImageTrust for std::sync::Arc<T> {
    fn describe(&self, image: &Path) -> ImageFacts {
        (**self).describe(image)
    }
}

/// Wraps a closure as an [`ImageTrust`].
pub struct FnTrust<F>(pub F);

impl<F: Fn(&Path) -> ImageFacts> ImageTrust for FnTrust<F> {
    fn describe(&self, image: &Path) -> ImageFacts {
        (self.0)(image)
    }
}

/// SHA-256 of a file, in lower-case hex.
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Collects evidence about `pid`. It only reads; call it while the process is
/// suspended so nothing changes underneath.
pub fn capture<O: ProcessOps + ?Sized, T: ImageTrust + ?Sized>(
    os: &O,
    trust: &T,
    pid: u32,
    snapshot: &[ProcessEntry],
    tree: &[u32],
    decision: &str,
    reasons: &[String],
) -> Evidence {
    let mut notes = Vec::new();
    let entry = snapshot.iter().find(|p| p.pid == pid);
    let image = os.image_path(pid);
    let (mut sha256, mut signature, mut location, mut location_protected) =
        (None, None, None, None);
    match &image {
        Some(path) => {
            match sha256_file(path) {
                Ok(h) => sha256 = Some(h),
                Err(e) => notes.push(format!("could not hash {}: {e}", path.display())),
            }
            let facts = trust.describe(path);
            signature = Some(facts.signature);
            location = Some(facts.location);
            location_protected = Some(facts.protected);
        }
        None => notes.push("could not read the executable path".into()),
    }
    let command_line = os.command_line(pid);
    if command_line.is_none() {
        notes.push("could not read the command line".into());
    }
    let started = os.creation_time(pid);

    Evidence {
        captured_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or_default(),
        pid,
        name: entry.map(|e| e.name.clone()).unwrap_or_default(),
        image,
        sha256,
        signature,
        location,
        location_protected,
        command_line,
        started_unix_ms: started.and_then(filetime_to_unix_ms),
        user: os.user(pid),
        session_id: os.session_id(pid),
        parents: parent_chain(os, pid, snapshot, &mut notes),
        tree: tree.to_vec(),
        tcp_connections: os.tcp_connections(pid),
        decision: decision.to_string(),
        reasons: reasons.to_vec(),
        notes,
    }
}

fn parent_chain<O: ProcessOps + ?Sized>(
    os: &O,
    pid: u32,
    snapshot: &[ProcessEntry],
    notes: &mut Vec<String>,
) -> Vec<Ancestor> {
    let mut chain = Vec::new();
    let mut child = pid;
    let mut child_start = os.creation_time(pid);
    for _ in 0..PARENT_DEPTH {
        let Some(parent_pid) = snapshot
            .iter()
            .find(|p| p.pid == child)
            .map(|p| p.parent_pid)
        else {
            break;
        };
        if parent_pid == child || parent_pid == 0 {
            break;
        }
        let Some(parent) = snapshot.iter().find(|p| p.pid == parent_pid) else {
            notes.push(format!("parent {parent_pid} of {child} has exited"));
            break;
        };
        let parent_start = os.creation_time(parent_pid);
        // A "parent" that started after its child is an unrelated process that
        // reused the pid of the real, exited parent.
        if let (Some(p), Some(c)) = (parent_start, child_start) {
            if p > c {
                notes.push(format!(
                    "parent {parent_pid} of {child} has exited (its pid now belongs to another process)"
                ));
                break;
            }
        }
        chain.push(Ancestor {
            pid: parent_pid,
            name: parent.name.clone(),
            image: os.image_path(parent_pid),
            started_unix_ms: parent_start.and_then(filetime_to_unix_ms),
        });
        child = parent_pid;
        child_start = parent_start;
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::fake::FakeOs;

    #[test]
    fn records_parent_chain_and_stops_at_reused_pid() {
        let os = FakeOs::default();
        // 2 started after 3 claims it as a parent: pid reuse.
        os.add(2, 1, "late.exe", 900)
            .add(3, 2, "explorer.exe", 100)
            .add(4, 3, "cmd.exe", 200)
            .add(5, 4, "evil.exe", 300);
        let snap = os.processes();
        let trust = FnTrust(|_: &Path| ImageFacts {
            signature: "unsigned".into(),
            location: "user-writable".into(),
            protected: false,
        });
        let e = capture(&os, &trust, 5, &snap, &[5], "kill", &["r".into()]);
        let pids: Vec<u32> = e.parents.iter().map(|a| a.pid).collect();
        assert_eq!(pids, vec![4, 3]);
        assert!(e.notes.iter().any(|n| n.contains("another process")));
        assert_eq!(e.signature.as_deref(), Some("unsigned"));
        assert_eq!(e.name, "evil.exe");
        // The fake image path doesn't exist, so hashing fails and is noted.
        assert!(e.sha256.is_none());
        assert!(e.notes.iter().any(|n| n.contains("could not hash")));
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains("\"decision\":\"kill\""));
    }

    #[test]
    fn parent_chain_is_capped() {
        let os = FakeOs::default();
        for pid in 1..=10u32 {
            os.add(pid, pid - 1, "p.exe", u64::from(pid));
        }
        let snap = os.processes();
        let trust = FnTrust(|_: &Path| ImageFacts {
            signature: String::new(),
            location: String::new(),
            protected: true,
        });
        let e = capture(&os, &trust, 10, &snap, &[10], "warn", &[]);
        assert_eq!(e.parents.len(), PARENT_DEPTH);
    }

    #[test]
    fn hashes_a_real_file() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.bin");
        std::fs::write(&f, b"abc").unwrap();
        assert_eq!(
            sha256_file(&f).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
