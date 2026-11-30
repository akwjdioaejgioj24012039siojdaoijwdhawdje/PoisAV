//! `poisav`: the administrator command-line tool for PoisAV.
//!
//! For now it only has developer commands for the decoy manager.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use poisav_decoys::{DecoyManager, DecoyStatus, PlantOutcome};

/// PoisAV administrator tool (pre-alpha).
#[derive(Debug, Parser)]
#[command(name = "poisav", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Developer commands for decoy files.
    Decoys {
        /// The decoy registry file.
        #[arg(long, global = true, default_value = "poisav-decoys.json")]
        registry: PathBuf,
        #[command(subcommand)]
        command: DecoysCommand,
    },
}

#[derive(Debug, Subcommand)]
enum DecoysCommand {
    /// Plant decoys into an existing folder.
    Plant {
        /// The folder to plant into.
        #[arg(long)]
        dir: PathBuf,
        /// How many decoys to plant.
        #[arg(long, default_value_t = 5)]
        count: usize,
    },
    /// List every decoy in the registry.
    List,
    /// Check every decoy is still there and unchanged. Exits with 1 if not.
    Verify,
    /// Delete every unchanged decoy and drop it from the registry.
    Remove,
    /// Replace every decoy with fresh ones in the same folders.
    Rotate,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, poisav_decoys::DecoyError> {
    let Command::Decoys { registry, command } = cli.command;
    let mut manager = DecoyManager::open(&registry)?;
    match command {
        DecoysCommand::Plant { dir, count } => match manager.plant(&dir, count)? {
            PlantOutcome::Planted(records) => {
                println!("Planted {} decoys:", records.len());
                for r in records {
                    println!("  {}", r.path.display());
                }
            }
            PlantOutcome::Skipped(reason) => {
                println!("Skipped: {reason}");
                return Ok(ExitCode::from(1));
            }
        },
        DecoysCommand::List => {
            let decoys = manager.list();
            println!("{} decoys in {}", decoys.len(), registry.display());
            for r in decoys {
                println!(
                    "  {:<20} {}  {}",
                    format!("{:?}", r.kind),
                    r.token,
                    r.path.display()
                );
            }
        }
        DecoysCommand::Verify => {
            let entries = manager.verify();
            let mut problems = 0;
            for e in &entries {
                let label = match &e.status {
                    DecoyStatus::Intact => "ok",
                    DecoyStatus::Missing => "MISSING",
                    DecoyStatus::Modified => "MODIFIED",
                    DecoyStatus::Unreadable(_) => "UNREADABLE",
                };
                if e.status != DecoyStatus::Intact {
                    problems += 1;
                }
                println!("  {label:<10} {}", e.record.path.display());
            }
            println!("{} decoys checked, {problems} problems", entries.len());
            if problems > 0 {
                return Ok(ExitCode::from(1));
            }
        }
        DecoysCommand::Remove => {
            let report = manager.remove_all()?;
            println!(
                "Removed {}, already missing {}, kept {} changed files",
                report.removed.len(),
                report.already_missing.len(),
                report.kept_modified.len()
            );
            for p in &report.kept_modified {
                println!("  kept (contents changed): {}", p.display());
            }
        }
        DecoysCommand::Rotate => {
            let report = manager.rotate()?;
            println!(
                "Removed {}, planted {}, skipped {} folders",
                report.removed.removed.len(),
                report.planted.len(),
                report.skipped.len()
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_plant() {
        let cli = Cli::try_parse_from(["poisav", "decoys", "plant", "--dir", "x", "--count", "3"])
            .unwrap();
        let Command::Decoys { registry, command } = cli.command;
        assert_eq!(registry, PathBuf::from("poisav-decoys.json"));
        assert!(matches!(command, DecoysCommand::Plant { count: 3, .. }));
    }
}
