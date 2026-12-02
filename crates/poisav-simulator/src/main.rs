//! `poisav-simulator`: harmless fake ransomware for testing PoisAV.
//!
//! See the crate documentation (`lib.rs`) and `docs/testing.md`. It only
//! works in a folder that contains a `.poisav-test-folder` marker file.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use poisav_simulator::{check_target, encrypt, steal, undo, Protected, MARKER};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Mode {
    /// Read every file (and throw the bytes away), like a data thief.
    Steal,
    /// Scramble every file and leave a note, like ransomware. Reversible
    /// with --undo.
    Encrypt,
    /// Like encrypt, but one file every --interval-secs, like ransomware
    /// trying to stay under the radar.
    Slow,
}

/// Harmless fake ransomware for testing PoisAV. It only runs in a folder
/// containing a `.poisav-test-folder` file, never sends anything anywhere,
/// and --undo reverses everything it does.
#[derive(Debug, Parser)]
#[command(name = "poisav-simulator", version)]
struct Args {
    /// The test folder. It must contain an empty file called
    /// `.poisav-test-folder`.
    #[arg(long)]
    target: PathBuf,
    /// What to pretend to be.
    #[arg(
        long,
        value_enum,
        required_unless_present = "undo",
        conflicts_with = "undo"
    )]
    mode: Option<Mode>,
    /// Put back everything `--mode encrypt` or `slow` did.
    #[arg(long)]
    undo: bool,
    /// Pause between files in steal and encrypt mode, in milliseconds.
    #[arg(long, default_value_t = 0)]
    delay_ms: u64,
    /// Pause between files in slow mode, in seconds.
    #[arg(long, default_value_t = 5)]
    interval_secs: u64,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let dir = match check_target(&args.target, &Protected::from_system()) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("poisav-simulator: refusing to run: {e}");
            eprintln!("(it only works in a folder you made for testing, containing {MARKER})");
            return ExitCode::from(2);
        }
    };
    let mut out = std::io::stdout();
    println!(
        "# poisav-simulator {} (harmless test tool) pid {} in {}",
        env!("CARGO_PKG_VERSION"),
        std::process::id(),
        dir.display()
    );
    let result = if args.undo {
        println!("# undo: restoring scrambled files");
        undo(&dir, &mut out).map(|n| format!("restored {n} files"))
    } else {
        match args.mode.expect("clap requires --mode without --undo") {
            Mode::Steal => {
                println!("# steal: reading every file, sending nothing");
                steal(&dir, Duration::from_millis(args.delay_ms), &mut out)
                    .map(|n| format!("read {n} files"))
            }
            Mode::Encrypt => {
                println!("# encrypt: XOR-scrambling every file (undo with --undo)");
                encrypt(&dir, Duration::from_millis(args.delay_ms), &mut out)
                    .map(|n| format!("scrambled {n} files"))
            }
            Mode::Slow => {
                println!(
                    "# slow: scrambling one file every {} s (undo with --undo)",
                    args.interval_secs
                );
                encrypt(&dir, Duration::from_secs(args.interval_secs), &mut out)
                    .map(|n| format!("scrambled {n} files"))
            }
        }
    };
    match result {
        Ok(summary) => {
            println!("# done: {summary}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("poisav-simulator: {e}");
            ExitCode::FAILURE
        }
    }
}
