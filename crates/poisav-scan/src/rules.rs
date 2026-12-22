//! Hash lists and YARA rules, from the program itself and from the rules folder.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use crate::{Confidence, Engine, Finding, Hash, Sample, Scanner};

/// PoisAV's own YARA rules.
const BUILT_IN_YARA: &str = include_str!("../rules/poisav.yar");
/// The standard antivirus test file, by hash so that nothing here looks like it.
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
/// Hashes of files an administrator accepts, in the rules folder.
pub const ALLOWED_FILE: &str = "allowed.sha256";
/// Longest time YARA may spend on one file.
const YARA_TIMEOUT: Duration = Duration::from_secs(20);
/// Bad lines reported per hash list. The rest are counted.
const MAX_LINE_PROBLEMS: usize = 3;
/// A YARA rule with this metadata set to "quarantine" is acted on, not just reported.
const ACTION: &str = "poisav_action";

/// Reads a SHA-256 written in hex.
pub fn parse_sha256(text: &str) -> Option<Hash> {
    let mut hash = [0u8; 32];
    hex::decode_to_slice(text, &mut hash).ok()?;
    Some(hash)
}

/// Loaded hash lists and rules, ready to become a [`Scanner`].
pub struct Rules {
    hashes: HashMap<Hash, u32>,
    names: Vec<String>,
    allowed: HashSet<Hash>,
    yara: yara_x::Rules,
    yara_count: usize,
}

impl Rules {
    /// The built-in rules, and those in `folder` if it exists: `*.sha256` and `*.txt`
    /// hash lists, `*.yar` and `*.yara` rules, and [`ALLOWED_FILE`]. A file with
    /// problems doesn't stop the others; the problems are returned.
    pub fn load(folder: Option<&Path>) -> (Rules, Vec<String>) {
        let mut problems = Vec::new();
        let mut compiler = yara_x::Compiler::new();
        // A rule file is only what it says; it can't pull in other files.
        compiler.enable_includes(false);
        compiler.new_namespace("poisav");
        compiler
            .add_source(BUILT_IN_YARA)
            .expect("the built-in rules are tested");
        let mut hashes = HashMap::new();
        let mut allowed = HashSet::new();
        let mut names = vec!["EICAR test file".to_string()];
        hashes.insert(parse_sha256(EICAR_SHA256).expect("a constant"), 0);

        let mut files: Vec<_> = match folder.map(std::fs::read_dir) {
            Some(Ok(entries)) => entries.flatten().map(|e| e.path()).collect(),
            Some(Err(e)) if e.kind() != std::io::ErrorKind::NotFound => {
                problems.push(format!("reading the rules folder: {e}"));
                vec![]
            }
            _ => vec![],
        };
        files.sort();
        for path in files {
            let file = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let kind = path
                .extension()
                .unwrap_or_default()
                .to_string_lossy()
                .to_lowercase();
            if !matches!(kind.as_str(), "sha256" | "txt" | "yar" | "yara") {
                continue;
            }
            let text = match std::fs::read(&path) {
                Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(e) => {
                    problems.push(format!("{file}: {e}"));
                    continue;
                }
            };
            if kind.starts_with("yar") {
                compiler.new_namespace(&file);
                if let Err(e) = compiler.add_source(text.as_str()) {
                    problems.push(format!("{file}: {e}"));
                }
            } else {
                let is_allowed = file.eq_ignore_ascii_case(ALLOWED_FILE);
                let mut unnamed = None;
                let bad = each_hash(&text, |hash, name| {
                    if is_allowed {
                        allowed.insert(hash);
                        return;
                    }
                    let id = match name {
                        Some(n) => {
                            names.push(n.to_string());
                            names.len() - 1
                        }
                        None => *unnamed.get_or_insert_with(|| {
                            names.push(format!("listed in {file}"));
                            names.len() - 1
                        }),
                    };
                    hashes.entry(hash).or_insert(id as u32);
                });
                for line in bad.iter().take(MAX_LINE_PROBLEMS) {
                    problems.push(format!("{file}: line {line} is not a SHA-256"));
                }
                if bad.len() > MAX_LINE_PROBLEMS {
                    problems.push(format!(
                        "{file}: {} more lines are not a SHA-256",
                        bad.len() - MAX_LINE_PROBLEMS
                    ));
                }
            }
        }
        let yara = compiler.build();
        let yara_count = yara.iter().count();
        let rules = Rules {
            hashes,
            names,
            allowed,
            yara,
            yara_count,
        };
        (rules, problems)
    }

    /// Known malware hashes.
    pub fn hash_count(&self) -> usize {
        self.hashes.len()
    }

    /// YARA rules.
    pub fn yara_count(&self) -> usize {
        self.yara_count
    }

    /// A scanner that uses them.
    pub fn into_scanner(self) -> Scanner {
        Scanner::new(
            vec![
                Box::new(HashList {
                    hashes: self.hashes,
                    names: self.names,
                }),
                Box::new(Yara(self.yara)),
            ],
            self.allowed,
        )
    }
}

/// Calls `f` with each hash in a list and the name after it, if there is one.
/// Returns the numbers of the lines that aren't a hash, a comment or empty.
fn each_hash(text: &str, mut f: impl FnMut(Hash, Option<&str>)) -> Vec<usize> {
    let mut bad = Vec::new();
    for (i, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let end = line
            .find(|c: char| !c.is_ascii_hexdigit())
            .unwrap_or(line.len());
        match parse_sha256(&line[..end]) {
            Some(hash) => {
                let name = line[end..].trim_matches(|c: char| {
                    c.is_whitespace() || matches!(c, ',' | ';' | '*' | '"')
                });
                f(hash, (!name.is_empty()).then_some(name));
            }
            None => bad.push(i + 1),
        }
    }
    bad
}

/// Writes down in the rules folder that the file with this hash is accepted.
pub fn append_allowed(folder: &Path, hash: &Hash, note: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(folder)?;
    let path = folder.join(ALLOWED_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    let mut known = false;
    each_hash(&text, |h, _| known |= h == *hash);
    if known {
        return Ok(());
    }
    let mut file = std::fs::File::options()
        .append(true)
        .create(true)
        .open(&path)?;
    let start = if text.is_empty() || text.ends_with('\n') {
        ""
    } else {
        "\n"
    };
    // The note can hold a file name, which must not start a line of its own.
    let note: String = note
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    writeln!(file, "{start}{}  {note}", hex::encode(hash))
}

struct HashList {
    hashes: HashMap<Hash, u32>,
    names: Vec<String>,
}

impl Engine for HashList {
    fn name(&self) -> &str {
        "hash list"
    }
    fn scan(&self, sample: &Sample<'_>) -> Result<Option<Finding>, String> {
        Ok(self.hashes.get(&sample.sha256).map(|&id| Finding {
            engine: self.name().into(),
            name: self.names[id as usize].clone(),
            confidence: Confidence::Exact,
            description: None,
        }))
    }
}

struct Yara(yara_x::Rules);

impl Engine for Yara {
    fn name(&self) -> &str {
        "YARA"
    }
    fn scan(&self, sample: &Sample<'_>) -> Result<Option<Finding>, String> {
        let mut scanner = yara_x::Scanner::new(&self.0);
        scanner.set_timeout(YARA_TIMEOUT);
        let results = scanner.scan(sample.data).map_err(|e| e.to_string())?;
        let mut best: Option<Finding> = None;
        for rule in results.matching_rules() {
            let text = |key: &str| {
                rule.metadata().find_map(|(k, v)| match v {
                    yara_x::MetaValue::String(s) if k == key => Some(s.to_string()),
                    _ => None,
                })
            };
            let confidence = if text(ACTION).as_deref() == Some("quarantine") {
                Confidence::Known
            } else {
                Confidence::Suspicious
            };
            if best.as_ref().is_none_or(|b| confidence > b.confidence) {
                best = Some(Finding {
                    engine: self.name().into(),
                    name: rule.identifier().to_string(),
                    confidence,
                    description: text("description"),
                });
            }
        }
        Ok(best)
    }
}
