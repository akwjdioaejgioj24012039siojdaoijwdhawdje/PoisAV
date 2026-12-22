//! `poisav scan`: checks files against known malware, without the service.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use poisav_scan::{Clamd, Confidence, Rules, Scanner, Verdict};
use poisav_service::config::Config;

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Files and folders. Folders are searched completely.
    #[arg(required = true)]
    pub paths: Vec<PathBuf>,
    /// Folder with hash lists and YARA rules [default: %ProgramData%\PoisAV\Rules].
    #[arg(long)]
    pub rules: Option<PathBuf>,
    /// Also ask the ClamAV daemon on this port of this computer, usually 3310.
    #[arg(long)]
    pub clamd_port: Option<u16>,
}

/// Exits with 1 if something was found.
pub fn run(args: ScanArgs) -> Result<ExitCode, String> {
    let folder = args
        .rules
        .unwrap_or_else(|| Config::default_data_dir().join("Rules"));
    let (rules, problems) = Rules::load(Some(&folder));
    for p in problems {
        eprintln!("warning: {p}");
    }
    println!(
        "Scanning with {} hashes and {} YARA rules{}.",
        rules.hash_count(),
        rules.yara_count(),
        if args.clamd_port.is_some() {
            ", and ClamAV"
        } else {
            ""
        }
    );
    let mut scanner = rules.into_scanner();
    if let Some(port) = args.clamd_port {
        let clamd = Clamd::new(port);
        println!("ClamAV: {}", clamd.version()?);
        scanner.add_engine(Box::new(clamd));
    }
    let mut totals = Totals::default();
    for path in &args.paths {
        // Named by hand, so a missing one is an error.
        let kind = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if kind.is_dir() {
            walk(path, &mut |p| totals.scan(&scanner, p));
        } else {
            totals.scan(&scanner, path);
        }
    }
    println!(
        "{} files scanned, {} known malware, {} suspicious, {} not scanned completely",
        totals.scanned, totals.malware, totals.suspicious, totals.problems
    );
    if totals.malware > 0 {
        println!("Move a file to quarantine with `poisav quarantine add <FILE>` (elevated).");
    }
    Ok(if totals.malware + totals.suspicious > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Totals {
    scanned: usize,
    malware: usize,
    suspicious: usize,
    problems: usize,
}

impl Totals {
    fn scan(&mut self, scanner: &Scanner, path: &Path) {
        let scan = match scanner.scan(path) {
            Ok(s) => s,
            Err(e) => {
                self.problems += 1;
                println!("not scanned  {}: {e}", path.display());
                return;
            }
        };
        self.scanned += 1;
        if !scan.errors.is_empty() {
            self.problems += 1;
            println!(
                "incomplete   {}: {}",
                path.display(),
                scan.errors.join("; ")
            );
        }
        let Verdict::Found(finding) = scan.verdict else {
            return;
        };
        let label = if finding.confidence == Confidence::Suspicious {
            self.suspicious += 1;
            "SUSPICIOUS  "
        } else {
            self.malware += 1;
            "MALWARE     "
        };
        println!("{label} {}: {finding}", path.display());
        println!(
            "             look it up: {}",
            virustotal(&poisav_scan::to_hex(&scan.sha256))
        );
    }
}

/// The page about a file on VirusTotal. PoisAV never opens it or sends anything
/// itself; the person decides.
pub fn virustotal(sha256: &str) -> String {
    format!("https://www.virustotal.com/gui/file/{sha256}")
}

/// Calls `f` with every file under `folder`, without following links and junctions.
fn walk(folder: &Path, f: &mut dyn FnMut(&Path)) {
    let mut folders = vec![folder.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let entries = match std::fs::read_dir(&folder) {
            Ok(e) => e,
            Err(e) => {
                println!("not scanned  {}: {e}", folder.display());
                continue;
            }
        };
        for entry in entries.flatten() {
            match entry.file_type() {
                Ok(t) if t.is_dir() => folders.push(entry.path()),
                Ok(t) if t.is_file() => f(&entry.path()),
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_is_searched_completely() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("a").join("b");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(dir.path().join("ok.txt"), "fine").unwrap();
        std::fs::write(deep.join("bad.ps1"), "needle").unwrap();
        std::fs::write(deep.join("odd.ps1"), "strange").unwrap();
        let rules = tempfile::tempdir().unwrap();
        std::fs::write(
            rules.path().join("r.yar"),
            r#"rule Bad { meta: poisav_action = "quarantine" strings: $a = "needle" condition: $a }
               rule Odd { strings: $a = "strange" condition: $a }"#,
        )
        .unwrap();
        let scanner = Rules::load(Some(rules.path())).0.into_scanner();
        let mut totals = Totals::default();
        walk(dir.path(), &mut |p| totals.scan(&scanner, p));
        assert_eq!(
            totals,
            Totals {
                scanned: 3,
                malware: 1,
                suspicious: 1,
                problems: 0
            }
        );
    }
}
