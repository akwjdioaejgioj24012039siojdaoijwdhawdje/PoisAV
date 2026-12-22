//! Checks files against known malware.
//!
//! Three kinds of knowledge, each an [`Engine`]:
//!
//! - **Hash lists** ([`Rules`]): the SHA-256 of files known to be malware.
//! - **YARA rules** ([`Rules`]): patterns found inside files, run by YARA-X.
//! - **ClamAV** ([`Clamd`]), if its daemon is installed on this computer.
//!
//! Nothing leaves the computer. Results are remembered by the SHA-256 of a file's
//! contents, never by its name, size or dates, because malware can fake those.
//!
//! See `docs/scanning.md`.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::{Mutex, RwLock};

use sha2::{Digest, Sha256};

mod clamd;
mod rules;

pub use clamd::{database_age_days, Check as ClamdCheck, Clamd};
pub use rules::{append_allowed, parse_sha256, Rules, ALLOWED_FILE};

/// The SHA-256 of a file.
pub type Hash = [u8; 32];

/// A hash in lower-case hex.
pub fn to_hex(hash: &Hash) -> String {
    hex::encode(hash)
}

/// How sure a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    /// Looks like something malware does. Worth telling an administrator about.
    Suspicious,
    /// Matches a signature written for malware. Rarely wrong, but it can be.
    Known,
    /// The very file somebody identified as malware, byte for byte.
    Exact,
}

/// What an engine found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Which engine.
    pub engine: String,
    /// The malware's or the rule's name.
    pub name: String,
    /// How sure it is.
    pub confidence: Confidence,
    /// What the rule looks for, if it says.
    pub description: Option<String>,
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.name, self.engine)?;
        match &self.description {
            Some(d) => write!(f, ": {d}"),
            None => Ok(()),
        }
    }
}

/// A file as the engines see it.
#[derive(Debug, Clone, Copy)]
pub struct Sample<'a> {
    /// Its contents, or the start of them.
    pub data: &'a [u8],
    /// The SHA-256 of all of it.
    pub sha256: Hash,
    /// Whether `data` is only the start.
    pub truncated: bool,
}

/// Something that can recognise malware.
pub trait Engine: Send + Sync {
    /// Its name, for messages.
    fn name(&self) -> &str;
    /// What it recognises in the file, if anything. An error means it could not
    /// say, which is not the same as clean.
    fn scan(&self, sample: &Sample<'_>) -> Result<Option<Finding>, String>;
}

/// The result of a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing was recognised. Not a promise that the file is harmless.
    Clean,
    /// An administrator said this file is fine.
    Allowed,
    /// Recognised.
    Found(Finding),
}

/// A finished scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    /// The SHA-256 of the file.
    pub sha256: Hash,
    /// What came out.
    pub verdict: Verdict,
    /// Engines that could not say, and why.
    pub errors: Vec<String>,
}

/// Bytes of a file the engines look at by default. The rest is only hashed.
pub const DEFAULT_MAX_BYTES: u64 = 100 * 1024 * 1024;
/// Results remembered. When full, all are forgotten.
const MAX_REMEMBERED: usize = 50_000;

/// Runs the engines over files.
pub struct Scanner {
    engines: Vec<Box<dyn Engine>>,
    allowed: RwLock<HashSet<Hash>>,
    remembered: Mutex<HashMap<Hash, Verdict>>,
    max_bytes: u64,
}

impl Scanner {
    /// A scanner with these engines, asked in this order, and files it accepts.
    pub fn new(engines: Vec<Box<dyn Engine>>, allowed: HashSet<Hash>) -> Self {
        Scanner {
            engines,
            allowed: RwLock::new(allowed),
            remembered: Mutex::default(),
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }

    /// Adds an engine, asked last.
    pub fn add_engine(&mut self, engine: Box<dyn Engine>) {
        self.engines.push(engine);
    }

    /// Changes how much of a large file the engines look at.
    pub fn set_max_bytes(&mut self, max: u64) {
        self.max_bytes = max;
    }

    /// Accepts the file with this hash from now on. `false` if it already was.
    pub fn allow(&self, hash: Hash) -> bool {
        self.allowed
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(hash)
    }

    /// Undoes [`allow`](Self::allow).
    pub fn disallow(&self, hash: &Hash) {
        self.allowed
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(hash);
    }

    /// Scans a file. An error means it could not be read.
    pub fn scan(&self, path: &Path) -> std::io::Result<Scan> {
        let mut file = open(path)?;
        let mut data = Vec::new();
        (&mut file).take(self.max_bytes).read_to_end(&mut data)?;
        let mut hasher = Sha256::new();
        hasher.update(&data);
        let rest = std::io::copy(&mut file, &mut hasher)?;
        Ok(self.scan_sample(&Sample {
            data: &data,
            sha256: hasher.finalize().into(),
            truncated: rest > 0,
        }))
    }

    /// Scans contents already in memory.
    pub fn scan_sample(&self, sample: &Sample<'_>) -> Scan {
        let sha256 = sample.sha256;
        let done = |verdict, errors| Scan {
            sha256,
            verdict,
            errors,
        };
        if self
            .allowed
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&sha256)
        {
            return done(Verdict::Allowed, vec![]);
        }
        let remembered = || self.remembered.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = remembered().get(&sha256) {
            return done(v.clone(), vec![]);
        }
        let mut best: Option<Finding> = None;
        let mut errors = Vec::new();
        for engine in &self.engines {
            match engine.scan(sample) {
                Ok(Some(f)) => {
                    if best.as_ref().is_none_or(|b| f.confidence > b.confidence) {
                        best = Some(f);
                    }
                    if best
                        .as_ref()
                        .is_some_and(|b| b.confidence == Confidence::Exact)
                    {
                        break;
                    }
                }
                Ok(None) => {}
                Err(e) => errors.push(format!("{}: {e}", engine.name())),
            }
        }
        let verdict = best.map_or(Verdict::Clean, Verdict::Found);
        if errors.is_empty() {
            let mut known = remembered();
            if known.len() >= MAX_REMEMBERED {
                known.clear();
            }
            known.insert(sha256, verdict.clone());
        }
        done(verdict, errors)
    }
}

/// The SHA-256 of a file, without scanning it.
pub fn hash_file(path: &Path) -> std::io::Result<Hash> {
    let mut hasher = Sha256::new();
    std::io::copy(&mut open(path)?, &mut hasher)?;
    Ok(hasher.finalize().into())
}

fn open(path: &Path) -> std::io::Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Don't download files that only exist in the cloud (OneDrive).
        const FILE_FLAG_OPEN_NO_RECALL: u32 = 0x0010_0000;
        options.custom_flags(FILE_FLAG_OPEN_NO_RECALL);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a file"));
    }
    Ok(file)
}
