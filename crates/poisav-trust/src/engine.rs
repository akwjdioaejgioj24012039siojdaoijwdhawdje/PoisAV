//! The trust engine: gathers facts about a process and applies the policy.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use crate::allowlist::Allowlist;
use crate::location::{normalize, Locations};
use crate::policy::{decide, Access, Facts, Verdict};
use crate::signature::{SignatureStatus, SignatureVerifier};

/// Signature checks are slow (hashing, catalog lookups), so results are cached per
/// file version: same path, same size and same last-write time.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    path: String,
    size: u64,
    modified: Option<SystemTime>,
}

/// A full evaluation: the facts that were gathered, and the verdict.
#[derive(Debug, Clone)]
pub struct Evaluation {
    /// The facts the policy saw.
    pub facts: Facts,
    /// The decision and reasons.
    pub verdict: Verdict,
}

/// Evaluates decoy accesses.
pub struct TrustEngine<V: SignatureVerifier> {
    verifier: V,
    allowlist: Allowlist,
    locations: Locations,
    explorer: String,
    own_programs: Vec<String>,
    cache: Mutex<HashMap<CacheKey, SignatureStatus>>,
}

impl<V: SignatureVerifier> TrustEngine<V> {
    /// An engine with explicit parts. `explorer` is the path of the genuine Windows
    /// Explorer (normally `%SystemRoot%\explorer.exe`).
    pub fn new(verifier: V, allowlist: Allowlist, locations: Locations, explorer: &Path) -> Self {
        TrustEngine {
            verifier,
            allowlist,
            locations,
            explorer: normalize(&explorer.to_string_lossy()),
            own_programs: Vec::new(),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// PoisAV's own programs. `poisav scan` reads every file in a folder, decoys
    /// included, and has no signature for the allowlist to go by. They count as
    /// allowlisted, but only in a folder that ordinary users can't write to.
    pub fn with_own_programs(mut self, programs: &[PathBuf]) -> Self {
        self.own_programs = programs
            .iter()
            .map(|p| normalize(&p.to_string_lossy()))
            .collect();
        self
    }

    /// The signature of `path`, from the cache when the file hasn't changed.
    pub fn signature(&self, path: &Path) -> SignatureStatus {
        let key = std::fs::metadata(path).ok().map(|m| CacheKey {
            path: normalize(&path.to_string_lossy()),
            size: m.len(),
            modified: m.modified().ok(),
        });
        if let Some(key) = &key {
            if let Some(hit) = self.cache.lock().ok().and_then(|c| c.get(key).cloned()) {
                return hit;
            }
        }
        let status = self.verifier.verify(path);
        if let (Some(key), Ok(mut cache)) = (key, self.cache.lock()) {
            cache.insert(key, status.clone());
        }
        status
    }

    /// How many signature results are cached.
    pub fn cached(&self) -> usize {
        self.cache.lock().map_or(0, |c| c.len())
    }

    /// Gathers facts and decides.
    pub fn evaluate(
        &self,
        pid: Option<u32>,
        image: Option<&Path>,
        parent: Option<&Path>,
        access: Access,
    ) -> Evaluation {
        let (signature, location, allow_rule) = match image {
            Some(path) => {
                let signature = self.signature(path);
                let location = self.locations.classify(path);
                let allow_rule = self
                    .allowlist
                    .find(&path.to_string_lossy(), &signature)
                    .map(|r| r.name.clone())
                    .or_else(|| {
                        let own = self
                            .own_programs
                            .contains(&normalize(&path.to_string_lossy()));
                        (own && location.is_protected()).then(|| "PoisAV itself".into())
                    });
                (Some(signature), Some(location), allow_rule)
            }
            None => (None, None, None),
        };
        let parent_is_explorer = parent.is_some_and(|p| {
            normalize(&p.to_string_lossy()) == self.explorer
                && matches!(self.signature(p), SignatureStatus::Signed { .. })
        });
        let facts = Facts {
            pid,
            image: image.map(PathBuf::from),
            signature,
            location,
            allow_rule,
            parent_is_explorer,
            access,
        };
        let verdict = decide(&facts);
        Evaluation { facts, verdict }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Decision;
    use crate::signature::SignatureSource;
    use std::cell::Cell;

    /// Signs whatever its closure says and counts calls.
    struct Fake<F: Fn(&Path) -> SignatureStatus> {
        f: F,
        calls: Cell<usize>,
    }
    impl<F: Fn(&Path) -> SignatureStatus> SignatureVerifier for Fake<F> {
        fn verify(&self, path: &Path) -> SignatureStatus {
            self.calls.set(self.calls.get() + 1);
            (self.f)(path)
        }
    }

    fn ms() -> SignatureStatus {
        SignatureStatus::Signed {
            signer: "Microsoft Windows".into(),
            source: SignatureSource::Catalog,
            revocation_unchecked: false,
        }
    }

    fn engine<F: Fn(&Path) -> SignatureStatus>(f: F, root: &Path) -> TrustEngine<Fake<F>> {
        let windows = root.join("Windows");
        let env = |name: &str| match name {
            "SystemRoot" => Some(windows.to_string_lossy().into_owned()),
            "ProgramFiles" => Some(root.join("Program Files").to_string_lossy().into_owned()),
            "ProgramData" => Some(root.join("ProgramData").to_string_lossy().into_owned()),
            _ => None,
        };
        let allowlist = Allowlist::parse(crate::allowlist::DEFAULT_ALLOWLIST, env).unwrap();
        let downloads = root.join("Downloads");
        let locations = Locations::new(
            &windows.to_string_lossy(),
            &[&root.join("Program Files").to_string_lossy()],
            &[(&downloads.to_string_lossy(), "the Downloads folder")],
            &[],
        );
        TrustEngine::new(
            Fake {
                f,
                calls: Cell::new(0),
            },
            allowlist,
            locations,
            &windows.join("explorer.exe"),
        )
    }

    fn touch(p: &Path) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"MZ").unwrap();
    }

    #[test]
    fn poisav_may_read_decoys_only_where_it_is_installed() {
        let root = tempfile::tempdir().unwrap();
        let installed = root.path().join("Program Files/PoisAV/poisav.exe");
        let other = root.path().join("Program Files/Other/poisav.exe");
        let writable = root.path().join("Downloads/poisav.exe");
        for p in [&installed, &other, &writable] {
            touch(p);
        }
        let e = engine(|_| SignatureStatus::Unsigned, root.path())
            .with_own_programs(&[installed.clone(), writable.clone()]);
        let decision = |p: &Path, a| e.evaluate(Some(9), Some(p), None, a).verdict.decision;
        assert_eq!(decision(&installed, Access::Read), Decision::Ignore);
        assert_eq!(decision(&installed, Access::Write), Decision::Warn);
        assert_eq!(decision(&other, Access::Read), Decision::Kill);
        assert_eq!(decision(&writable, Access::Read), Decision::Kill);
    }

    #[test]
    fn explorer_is_ignored_and_its_copy_is_killed() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("Windows").join("explorer.exe");
        let copy = root.path().join("Downloads").join("explorer.exe");
        touch(&real);
        touch(&copy);
        let e = engine(|_| ms(), root.path());
        let v = e
            .evaluate(Some(10), Some(&real), None, Access::Read)
            .verdict;
        assert_eq!(v.decision, Decision::Ignore);
        let v = e
            .evaluate(Some(11), Some(&copy), None, Access::Read)
            .verdict;
        assert_eq!(v.decision, Decision::Kill);
    }

    #[test]
    fn explorer_parent_is_recognised() {
        let root = tempfile::tempdir().unwrap();
        let explorer = root.path().join("Windows").join("explorer.exe");
        let app = root
            .path()
            .join("Program Files")
            .join("Viewer")
            .join("viewer.exe");
        let fake_explorer = root.path().join("Downloads").join("explorer.exe");
        for p in [&explorer, &app, &fake_explorer] {
            touch(p);
        }
        let e = engine(|_| ms(), root.path());
        let v = e
            .evaluate(Some(5), Some(&app), Some(&explorer), Access::Read)
            .verdict;
        assert_eq!(v.decision, Decision::Warn);
        let v = e
            .evaluate(Some(5), Some(&app), Some(&fake_explorer), Access::Read)
            .verdict;
        assert_eq!(v.decision, Decision::SuspendAndAsk);
    }

    #[test]
    fn cache_hits_until_the_file_changes() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("Program Files").join("a.exe");
        touch(&app);
        let e = engine(|_| SignatureStatus::Unsigned, root.path());
        e.signature(&app);
        e.signature(&app);
        assert_eq!(e.verifier.calls.get(), 1);
        assert_eq!(e.cached(), 1);
        // A different size is a different file version.
        std::fs::write(&app, b"MZ-changed").unwrap();
        e.signature(&app);
        assert_eq!(e.verifier.calls.get(), 2);
    }
}
