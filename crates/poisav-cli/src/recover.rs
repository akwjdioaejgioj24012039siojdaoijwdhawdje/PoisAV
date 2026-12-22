//! `poisav recover`: puts damaged documents back from Windows' snapshots, without the
//! service.

use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use poisav_recovery::find::{find, put_back, Found, Recoverable, Why};
use poisav_recovery::Snapshot;

use crate::admin::when;

#[derive(Debug, Args)]
pub struct RecoverArgs {
    /// Folders to search, or single files [default: C:\Users]. A file named here is
    /// put back even if it doesn't look damaged.
    pub paths: Vec<PathBuf>,
    /// Put the documents back. Without this they are only listed.
    #[arg(long)]
    pub restore: bool,
    /// Also documents that are simply gone, which someone may have deleted on purpose.
    #[arg(long)]
    pub deleted: bool,
    /// Ignore this many of the newest snapshots, to get an older version.
    #[arg(long, default_value_t = 0, value_name = "N")]
    pub skip_newest: usize,
}

/// Exits with 1 if something could not be put back.
#[cfg(windows)]
pub fn run(args: RecoverArgs) -> Result<ExitCode, String> {
    use poisav_recovery::{Snapshots, WindowsSnapshots};
    crate::admin::require_elevation()?;
    let snapshots = WindowsSnapshots
        .list()
        .map_err(|e| format!("listing snapshots: {e}"))?;
    let paths = if args.paths.is_empty() {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        vec![PathBuf::from(format!(r"{drive}\Users"))]
    } else {
        args.paths
            .iter()
            .map(|p| absolute(p))
            .collect::<Result<_, _>>()?
    };
    let mut failed = 0;
    for path in paths {
        failed += recover(&path, &snapshots, &args)?;
    }
    Ok(if failed > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

#[cfg(not(windows))]
pub fn run(_: RecoverArgs) -> Result<ExitCode, String> {
    Err("snapshots only exist on Windows".into())
}

/// The full path, as it is on disk.
fn absolute(path: &Path) -> Result<PathBuf, String> {
    let full = std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if full.components().any(|c| c == Component::ParentDir) {
        return Err(format!("{}: give the path without ..", path.display()));
    }
    Ok(full)
}

/// Deals with one folder or file. Returns how many documents could not be put back.
fn recover(path: &Path, snapshots: &[Snapshot], args: &RecoverArgs) -> Result<usize, String> {
    let usable = usable(path, snapshots, args.skip_newest);
    let (Some(newest), Some(oldest)) = (usable.first(), usable.last()) else {
        return Err(format!(
            "there are no {}snapshots of the drive of {}",
            if args.skip_newest > 0 { "older " } else { "" },
            path.display()
        ));
    };
    println!(
        "Comparing {} with {} snapshots, from {} to {}.",
        path.display(),
        usable.len(),
        when(oldest.taken_unix_ms),
        when(newest.taken_unix_ms)
    );
    let Found {
        documents,
        problems,
    } = find(path, &usable);
    for p in &problems {
        println!("not searched  {p}");
    }
    let (gone, wanted): (Vec<_>, Vec<_>) = documents
        .into_iter()
        .partition(|d| d.why == Why::Missing && !args.deleted);
    let mut failed = 0;
    for d in &wanted {
        if args.restore {
            failed += usize::from(!restore(d));
        } else {
            println!("{}", describe(d));
        }
    }
    let bytes: u64 = wanted.iter().map(|d| d.size).sum();
    if args.restore {
        println!(
            "{} documents put back, {failed} failed.",
            wanted.len() - failed
        );
    } else {
        println!(
            "{} documents can be put back ({} MB).{}",
            wanted.len(),
            bytes.div_ceil(1024 * 1024),
            if wanted.is_empty() {
                ""
            } else {
                " Nothing was changed yet: add --restore to do it."
            }
        );
    }
    if !gone.is_empty() {
        println!(
            "{} more are in a snapshot but no longer here. They may have been deleted or moved on purpose; add --deleted to include them.",
            gone.len()
        );
    }
    Ok(failed)
}

/// Snapshots of the drive of `path`, newest first.
fn usable(path: &Path, snapshots: &[Snapshot], skip: usize) -> Vec<Snapshot> {
    let mut usable: Vec<Snapshot> = snapshots
        .iter()
        .filter(|s| s.locate(path).is_some())
        .cloned()
        .collect();
    usable.sort_by_key(|s| std::cmp::Reverse(s.taken_unix_ms));
    usable.drain(..skip.min(usable.len()));
    usable
}

fn restore(d: &Recoverable) -> bool {
    match put_back(d) {
        Ok(aside) => {
            println!("put back      {}", d.path.display());
            if let Some(aside) = aside {
                println!(
                    "              the file that was there is now {}",
                    aside.display()
                );
            }
            true
        }
        Err(e) => {
            println!("FAILED        {}: {e}", d.path.display());
            false
        }
    }
}

fn describe(d: &Recoverable) -> String {
    let why = match d.why {
        Why::Damaged => "damaged",
        Why::Replaced => "scrambled copy",
        Why::Missing => "missing",
        Why::Asked => "other version",
    };
    format!(
        "{why:<14}{} (version of {})",
        d.path.display(),
        when(d.from_unix_ms)
    )
}

/// Said in the help, so it can't drift from the code.
pub const AFTER_HELP: &str = "A damaged file is never overwritten: it stays next to the good one with .damaged added to its name.";

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(n: u64, drive: &str) -> Snapshot {
        Snapshot {
            id: n.to_string(),
            drive: drive.into(),
            root: "/snapshot".into(),
            taken_unix_ms: n,
        }
    }

    #[test]
    fn uses_the_newest_snapshots_of_the_right_drive() {
        let dir = tempfile::tempdir().unwrap();
        let here = dir.path().to_string_lossy();
        let all = [
            snapshot(1, &here),
            snapshot(3, &here),
            snapshot(2, &here),
            snapshot(4, "/elsewhere"),
        ];
        let ids = |skip| -> Vec<u64> {
            usable(&dir.path().join("a"), &all, skip)
                .iter()
                .map(|s| s.taken_unix_ms)
                .collect()
        };
        assert_eq!(ids(0), [3, 2, 1]);
        assert_eq!(ids(2), [1]);
        assert_eq!(ids(9), [0u64; 0]);
    }

    #[test]
    fn the_help_names_the_right_suffix() {
        assert!(AFTER_HELP.contains(&format!(" {} added", poisav_recovery::find::ASIDE)));
    }
}
