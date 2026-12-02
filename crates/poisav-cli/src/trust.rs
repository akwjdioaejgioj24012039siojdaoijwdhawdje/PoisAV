//! `poisav trust check`: run the trust engine on one program and explain the result.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Subcommand, ValueEnum};
use poisav_trust::{Access, Allowlist, Evaluation};

#[derive(Debug, Subcommand)]
pub enum TrustCommand {
    /// Show what PoisAV would decide if this program touched a decoy.
    Check {
        /// The program (executable) to check.
        exe: PathBuf,
        /// The program that started it, if known.
        #[arg(long)]
        parent: Option<PathBuf>,
        /// What the program did to the decoy.
        #[arg(long, value_enum, default_value_t = AccessArg::Read)]
        access: AccessArg,
        /// Process id to assume. 0 and 4 are the Windows kernel.
        #[arg(long, default_value_t = 1000)]
        pid: u32,
        /// Use this allowlist file instead of the built-in one.
        #[arg(long)]
        allowlist: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AccessArg {
    Open,
    Read,
    Write,
    Rename,
    Delete,
}

impl From<AccessArg> for Access {
    fn from(a: AccessArg) -> Self {
        match a {
            AccessArg::Open => Access::Open,
            AccessArg::Read => Access::Read,
            AccessArg::Write => Access::Write,
            AccessArg::Rename => Access::Rename,
            AccessArg::Delete => Access::Delete,
        }
    }
}

pub fn run(command: TrustCommand) -> Result<ExitCode, String> {
    let TrustCommand::Check {
        exe,
        parent,
        access,
        pid,
        allowlist,
    } = command;
    if !exe.is_file() {
        return Err(format!("{} is not a file", exe.display()));
    }
    let allowlist = match allowlist {
        Some(file) => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| format!("reading {}: {e}", file.display()))?;
            Some(
                Allowlist::parse(&text, |name| std::env::var(name).ok())
                    .map_err(|e| format!("{}: {e}", file.display()))?,
            )
        }
        None => None,
    };
    let exe = absolute(&exe);
    let parent = parent.map(|p| absolute(&p));
    let engine = poisav_trust::system_engine(allowlist);
    let evaluation = engine.evaluate(Some(pid), Some(&exe), parent.as_deref(), access.into());
    print!("{}", report(&evaluation, parent.as_deref()));
    Ok(ExitCode::SUCCESS)
}

/// Full path, so location checks see the real folder.
fn absolute(p: &Path) -> PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
}

fn report(e: &Evaluation, parent: Option<&Path>) -> String {
    let f = &e.facts;
    let mut out = String::new();
    let mut line = |label: &str, value: String| {
        out.push_str(&format!("{label:<10} {value}\n"));
    };
    if let Some(image) = &f.image {
        line("Program:", image.display().to_string());
    }
    if let Some(sig) = &f.signature {
        line("Signer:", sig.to_string());
    }
    if let Some(loc) = &f.location {
        line("Location:", loc.to_string());
    }
    line(
        "Allowlist:",
        f.allow_rule
            .as_ref()
            .map_or("no matching rule".into(), |r| format!("rule \"{r}\"")),
    );
    if let Some(p) = parent {
        let genuine = if f.parent_is_explorer {
            "genuine Windows Explorer"
        } else {
            "not the genuine Windows Explorer"
        };
        line("Parent:", format!("{} ({genuine})", p.display()));
    }
    line("Access:", f.access.to_string());
    line("Decision:", e.verdict.decision.to_string());
    out.push_str("Reasons:\n");
    for r in &e.verdict.reasons {
        out.push_str(&format!("  - {r}\n"));
    }
    out
}
