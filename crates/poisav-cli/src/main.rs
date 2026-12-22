//! `poisav`: the administrator command-line tool for PoisAV.
//!
//! It controls the PoisAV service (`status`, `incidents`, `decide`, `service
//! install`, ...) through its admin pipe, and has developer commands that use
//! the decoy manager, the sensor, the trust engine, the response engine and the
//! quarantine vault directly.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use poisav_decoys::{DecoyManager, DecoyStatus, PlantOutcome};

mod admin;
mod quarantine;
mod recover;
mod respond;
mod scan;
mod setup;
mod trust;
mod watch;

/// PoisAV administrator tool (pre-alpha).
#[derive(Debug, Parser)]
#[command(name = "poisav", version)]
struct Cli {
    /// The service's pipe (for testing).
    #[arg(long, global = true, hide = true, default_value = poisav_service::config::DEFAULT_PIPE)]
    pipe: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Is the service running, and is anything waiting for a decision? Needs an
    /// elevated prompt.
    Status {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// List incidents: one per process that touched decoys. Needs elevation.
    Incidents {
        /// Include incidents that were only logged (allowlisted programs, watch-only).
        #[arg(long)]
        all: bool,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Print one incident in full, with its evidence, as JSON. Needs elevation.
    Evidence {
        /// Incident id, from `poisav incidents`.
        id: u64,
    },
    /// Answer an incident waiting for a decision: kill or resume the frozen
    /// program. Needs elevation.
    Decide {
        /// Incident id, from `poisav incidents`.
        id: u64,
        /// What to do.
        #[arg(value_enum)]
        choice: admin::ChoiceArg,
    },
    /// Switch the service's watch-only mode on or off until it restarts. Needs
    /// elevation.
    WatchOnly {
        #[arg(value_enum)]
        switch: admin::Switch,
    },
    /// Install, remove, start or stop the PoisAV Windows service.
    Service {
        #[command(subcommand)]
        command: admin::ServiceCommand,
    },
    /// Developer commands for decoy files.
    Decoys {
        /// The decoy registry file.
        #[arg(long, global = true, default_value = "poisav-decoys.json")]
        registry: PathBuf,
        /// Ask the running service instead (plant and verify only; uses the
        /// service's registry).
        #[arg(long, global = true)]
        service: bool,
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
    /// Check files and folders against known malware. Only reports; nothing is
    /// changed and nothing leaves this computer. Exits with 1 if something is found.
    Scan(scan::ScanArgs),
    /// Find damaged documents and put good versions back from Windows' snapshots.
    /// Works without the service. Needs elevation.
    #[command(after_help = recover::AFTER_HELP)]
    Recover(recover::RecoverArgs),
    /// List, restore or delete quarantined files.
    Quarantine {
        #[command(flatten)]
        vault: quarantine::VaultArgs,
        /// Ask the running service instead (list and restore only; uses the
        /// service's vault).
        #[arg(long, global = true)]
        service: bool,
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
    let pipe = cli.pipe.as_str();
    let result = match cli.command {
        Command::Status { json } => admin::status(pipe, json),
        Command::Incidents { all, json } => admin::incidents(pipe, all, json),
        Command::Evidence { id } => admin::evidence(pipe, id),
        Command::Decide { id, choice } => admin::decide(pipe, id, choice),
        Command::WatchOnly { switch } => admin::watch_only(pipe, switch),
        Command::Service { command } => admin::service(command),
        Command::Decoys {
            service: true,
            command,
            ..
        } => match command {
            DecoysCommand::Plant { dir, count } => admin::decoys_plant(pipe, dir, count),
            DecoysCommand::Verify => admin::decoys_verify(pipe),
            _ => Err("with --service, only `plant` and `verify` are available".into()),
        },
        Command::Decoys {
            registry, command, ..
        } => run_decoys(&registry, command).map_err(|e| e.to_string()),
        Command::Trust { command } => trust::run(command),
        Command::Respond(args) => respond::run(args),
        Command::Scan(args) => scan::run(args),
        Command::Recover(args) => recover::run(args),
        Command::Watch { registry, opens } => {
            watch::run(&registry, opens).map_err(|e| e.to_string())
        }
        Command::Quarantine {
            service: true,
            command,
            ..
        } => match command {
            quarantine::QuarantineCommand::List => admin::quarantine_list(pipe),
            quarantine::QuarantineCommand::Restore { id, to, force } => {
                admin::quarantine_restore(pipe, id, to, force)
            }
            _ => Err("with --service, only `list` and `restore` are available".into()),
        },
        Command::Quarantine { vault, command, .. } => quarantine::run(&vault, command),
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
        let Command::Decoys {
            registry,
            command,
            service: false,
        } = cli.command
        else {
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
        let Command::Quarantine { vault, command, .. } = cli.command else {
            panic!("expected quarantine");
        };
        assert_eq!(vault.vault, Some(PathBuf::from("v")));
        assert!(matches!(
            command,
            quarantine::QuarantineCommand::Restore { ref id, force: false, .. } if id == "123-abcd"
        ));
    }

    #[test]
    fn parses_service_commands() {
        let cli = Cli::try_parse_from(["poisav", "decide", "7", "kill"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Decide {
                id: 7,
                choice: admin::ChoiceArg::Kill
            }
        ));
        assert_eq!(cli.pipe, poisav_service::config::DEFAULT_PIPE);
        let cli = Cli::try_parse_from(["poisav", "incidents", "--all"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Incidents {
                all: true,
                json: false
            }
        ));
        let cli = Cli::try_parse_from(["poisav", "status", "--pipe", "p"]).unwrap();
        assert_eq!(cli.pipe, "p");
        let cli = Cli::try_parse_from(["poisav", "watch-only", "on"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::WatchOnly {
                switch: admin::Switch::On
            }
        ));
        let cli = Cli::try_parse_from(["poisav", "service", "install"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Service {
                command: admin::ServiceCommand::Install {
                    exe: None,
                    start: false,
                    ..
                }
            }
        ));
        let cli = Cli::try_parse_from(["poisav", "quarantine", "list", "--service"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Quarantine { service: true, .. }
        ));
        let cli = Cli::try_parse_from(["poisav", "decoys", "--service", "verify"]).unwrap();
        assert!(matches!(cli.command, Command::Decoys { service: true, .. }));
        assert!(Cli::try_parse_from(["poisav", "decide", "7", "maybe"]).is_err());
    }

    #[test]
    fn parses_scan() {
        let cli =
            Cli::try_parse_from(["poisav", "scan", "a", "b", "--clamd-port", "3310"]).unwrap();
        let Command::Scan(args) = cli.command else {
            panic!("expected scan");
        };
        assert_eq!((args.paths.len(), args.clamd_port), (2, Some(3310)));
        assert!(Cli::try_parse_from(["poisav", "scan"]).is_err());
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

    /// The command lines the MSI runs (`packaging/wix/PoisAV.wxs`), with the
    /// properties filled in, must parse.
    #[test]
    fn msi_command_lines_parse() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/wix/PoisAV.wxs"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let doc = roxmltree::Document::parse(&text).unwrap();
        let values: Vec<&str> = doc
            .descendants()
            .filter(|n| n.has_tag_name("SetProperty"))
            .filter_map(|n| n.attribute("Value"))
            .collect();
        assert_eq!(values.len(), 3, "install, uninstall, uninstall with vault");
        for (days, folders) in [("", ""), ("0", r"D:\Shares\Finance;D:\Shares\HR")] {
            for v in &values {
                let line = v
                    .replace("[#poisav.exe]", r"C:\Program Files\PoisAV\poisav.exe")
                    .replace("[WATCHONLYDAYS]", days)
                    .replace("[DECOYFOLDERS]", folders);
                assert!(!line.contains('['), "unfilled property in {line}");
                // Split like the Windows command line: quotes group, aren't kept.
                let mut args = Vec::new();
                let (mut cur, mut quoted, mut any) = (String::new(), false, false);
                for c in line.chars() {
                    match c {
                        '"' => {
                            quoted = !quoted;
                            any = true;
                        }
                        ' ' if !quoted => {
                            if any {
                                args.push(std::mem::take(&mut cur));
                            }
                            any = false;
                        }
                        c => {
                            cur.push(c);
                            any = true;
                        }
                    }
                }
                if any {
                    args.push(cur);
                }
                let cli = Cli::try_parse_from(&args).unwrap_or_else(|e| panic!("{line}: {e}"));
                let Command::Service { command } = cli.command else {
                    panic!("{line}: not a service command");
                };
                if let admin::ServiceCommand::Install {
                    watch_only_days,
                    decoy_folders,
                    start,
                    ..
                } = command
                {
                    assert!(start);
                    let s = setup::InstallSettings::parse(
                        watch_only_days.as_deref(),
                        decoy_folders.as_deref(),
                    )
                    .unwrap();
                    assert_eq!(s.is_empty(), days.is_empty(), "{line}");
                }
            }
        }
    }
}
