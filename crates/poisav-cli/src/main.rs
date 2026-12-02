//! `poisav`: the administrator command-line tool for PoisAV.
//!
//! For now it has developer commands for the decoy manager, the file sensor,
//! the trust engine, the response engine and the quarantine vault.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use poisav_decoys::{DecoyManager, DecoyStatus, PlantOutcome};

mod quarantine;
mod respond;
mod trust;
mod watch;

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
    /// Check whether a program would be trusted to touch decoys.
    Trust {
        #[command(subcommand)]
        command: trust::TrustCommand,
    },
    /// Suspend, warn about or kill a process by hand (for testing the response
    /// engine). Refuses critical Windows processes.
    Respond(respond::RespondArgs),
    /// Watch decoys live and print every access. Needs administrator rights.
    Watch {
        /// The decoy registry file.
        #[arg(long, default_value = "poisav-decoys.json")]
        registry: PathBuf,
        /// Also print plain opens (no read or write). Noisy: Explorer, search and
        /// antivirus open files without reading them.
        #[arg(long)]
        opens: bool,
    },
    /// List, restore or delete quarantined files.
    Quarantine {
        #[command(flatten)]
        vault: quarantine::VaultArgs,
        #[command(subcommand)]
        command: quarantine::QuarantineCommand,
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
    let result = match cli.command {
        Command::Decoys { registry, command } => {
            run_decoys(&registry, command).map_err(|e| e.to_string())
        }
        Command::Trust { command } => trust::run(command),
        Command::Respond(args) => respond::run(args),
        Command::Watch { registry, opens } => {
            watch::run(&registry, opens).map_err(|e| e.to_string())
        }
        Command::Quarantine { vault, command } => quarantine::run(&vault, command),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_decoys(
    registry: &std::path::Path,
    command: DecoysCommand,
) -> Result<ExitCode, poisav_decoys::DecoyError> {
    let mut manager = DecoyManager::open(registry)?;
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
        let Command::Decoys { registry, command } = cli.command else {
            panic!("expected decoys");
        };
        assert_eq!(registry, PathBuf::from("poisav-decoys.json"));
        assert!(matches!(command, DecoysCommand::Plant { count: 3, .. }));
    }

    #[test]
    fn parses_trust_check() {
        let cli = Cli::try_parse_from([
            "poisav",
            "trust",
            "check",
            "app.exe",
            "--parent",
            "explorer.exe",
            "--access",
            "write",
        ])
        .unwrap();
        let Command::Trust {
            command:
                trust::TrustCommand::Check {
                    exe,
                    parent,
                    access,
                    ..
                },
        } = cli.command
        else {
            panic!("expected trust check");
        };
        assert_eq!(exe, PathBuf::from("app.exe"));
        assert_eq!(parent, Some(PathBuf::from("explorer.exe")));
        assert_eq!(access, trust::AccessArg::Write);
    }

    #[test]
    fn parses_respond() {
        let cli = Cli::try_parse_from([
            "poisav",
            "respond",
            "--pid",
            "42",
            "--decision",
            "kill",
            "--watch-only",
        ])
        .unwrap();
        let Command::Respond(args) = cli.command else {
            panic!("expected respond");
        };
        assert_eq!(args.pid, 42);
        assert_eq!(args.decision, respond::DecisionArg::Kill);
        assert!(args.watch_only);
    }

    #[test]
    fn parses_quarantine_restore() {
        let cli = Cli::try_parse_from([
            "poisav",
            "quarantine",
            "restore",
            "123-abcd",
            "--to",
            "x.exe",
            "--vault",
            "v",
        ])
        .unwrap();
        let Command::Quarantine { vault, command } = cli.command else {
            panic!("expected quarantine");
        };
        assert_eq!(vault.vault, Some(PathBuf::from("v")));
        assert!(matches!(
            command,
            quarantine::QuarantineCommand::Restore { ref id, force: false, .. } if id == "123-abcd"
        ));
    }

    #[test]
    fn parses_watch() {
        let cli =
            Cli::try_parse_from(["poisav", "watch", "--registry", "r.json", "--opens"]).unwrap();
        let Command::Watch { registry, opens } = cli.command else {
            panic!("expected watch command");
        };
        assert_eq!(registry, PathBuf::from("r.json"));
        assert!(opens);
    }
}
