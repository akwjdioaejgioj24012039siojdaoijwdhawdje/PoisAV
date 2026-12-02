//! `poisav respond`: apply a decision to a process by hand, for testing.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, ValueEnum};
use poisav_response::{
    Outcome, Quarantine, Responder, ResponseOptions, ResponseReport, StubQuarantine,
    WindowsAutostarts, WindowsOps,
};
use poisav_trust::Decision;

use crate::quarantine::VaultArgs;

#[derive(Debug, Args)]
pub struct RespondArgs {
    /// The process to act on.
    #[arg(long)]
    pub pid: u32,
    /// What to do.
    #[arg(long, value_enum)]
    pub decision: DecisionArg,
    /// Only log what would happen; never suspend, resume, kill or remove anything.
    #[arg(long)]
    pub watch_only: bool,
    /// Print the full report as JSON (evidence and undo records included).
    #[arg(long)]
    pub json: bool,
    /// Where to move removed Startup-folder files.
    #[arg(long)]
    pub undo_dir: Option<PathBuf>,
    #[command(flatten)]
    pub vault: VaultArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DecisionArg {
    /// Suspend, collect evidence, resume.
    Warn,
    /// Suspend, collect evidence, leave suspended.
    Suspend,
    /// Suspend, collect evidence, kill the tree, remove its autostarts.
    Kill,
    /// Resume a tree left suspended earlier.
    Resume,
}

pub fn run(args: RespondArgs) -> Result<ExitCode, String> {
    let undo_dir = args.undo_dir.unwrap_or_else(|| {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(r"PoisAV\undo")
    });
    // Watch-only never quarantines, so it doesn't need the vault.
    let quarantine: Box<dyn Quarantine> = if args.watch_only {
        Box::new(StubQuarantine::default())
    } else {
        match args.vault.open() {
            Ok(v) => Box::new(v),
            Err(e) => {
                eprintln!("warning: {e}; killed programs will not be quarantined");
                Box::new(StubQuarantine::default())
            }
        }
    };
    let responder = Responder::new(
        WindowsOps,
        WindowsAutostarts::new(undo_dir),
        quarantine,
        poisav_trust::system_engine(None),
        ResponseOptions {
            watch_only: args.watch_only,
            ..Default::default()
        },
    );
    let reasons = vec!["chosen by hand with `poisav respond`".to_string()];
    let report = match args.decision {
        DecisionArg::Warn => responder.respond(args.pid, Decision::Warn, &reasons),
        DecisionArg::Suspend => responder.respond(args.pid, Decision::SuspendAndAsk, &reasons),
        DecisionArg::Kill => responder.respond(args.pid, Decision::Kill, &reasons),
        DecisionArg::Resume => responder.resume_tree(args.pid),
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        print!("{}", summary(&report));
    }
    Ok(match report.outcome {
        Outcome::Refused { .. } | Outcome::Failed { .. } | Outcome::ProcessGone => {
            ExitCode::from(1)
        }
        _ => ExitCode::SUCCESS,
    })
}

fn summary(r: &ResponseReport) -> String {
    let mut out = String::new();
    for line in &r.log {
        out.push_str(&format!("  {line}\n"));
    }
    out.push_str(&format!("Outcome:   {:?}\n", r.outcome));
    if let Some(e) = &r.evidence {
        let opt = |v: &Option<String>| v.clone().unwrap_or_else(|| "(unknown)".into());
        out.push_str("Evidence:\n");
        out.push_str(&format!(
            "  image      {}\n",
            e.image
                .as_ref()
                .map_or("(unknown)".into(), |p| p.display().to_string())
        ));
        out.push_str(&format!("  sha256     {}\n", opt(&e.sha256)));
        out.push_str(&format!("  signer     {}\n", opt(&e.signature)));
        out.push_str(&format!("  location   {}\n", opt(&e.location)));
        out.push_str(&format!("  command    {}\n", opt(&e.command_line)));
        out.push_str(&format!(
            "  user       {} (session {})\n",
            opt(&e.user),
            e.session_id.map_or("?".into(), |s| s.to_string())
        ));
        let parents: Vec<String> = e
            .parents
            .iter()
            .map(|p| format!("{} ({})", p.name, p.pid))
            .collect();
        out.push_str(&format!("  parents    {}\n", parents.join(" <- ")));
        out.push_str(&format!("  tree       {:?}\n", e.tree));
        out.push_str(&format!(
            "  tcp        {} connection(s)\n",
            e.tcp_connections.len()
        ));
        for c in &e.tcp_connections {
            out.push_str(&format!("    {} -> {} {}\n", c.local, c.remote, c.state));
        }
        for n in &e.notes {
            out.push_str(&format!("  note       {n}\n"));
        }
    }
    if r.outcome == Outcome::AwaitingUser {
        out.push_str(&format!(
            "The process tree is still suspended. Resume it with:\n  poisav respond --pid {} --decision resume\n",
            r.pid
        ));
    }
    out
}
