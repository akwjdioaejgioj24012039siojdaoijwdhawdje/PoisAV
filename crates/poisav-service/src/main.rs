//! `poisav-service`: the PoisAV Windows service.
//!
//! Started by Windows with no arguments, it runs as the `PoisAV` service.
//! `poisav-service --console [--config PATH]` runs the same pipeline in the
//! foreground (still needs an elevated prompt, because ETW does).

use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Service,
    Console { config: PathBuf },
    Help,
}

fn parse(args: &[String], default_config: PathBuf) -> Result<Mode, String> {
    let mut console = false;
    let mut config = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--console" => console = true,
            "--config" => config = Some(PathBuf::from(it.next().ok_or("--config needs a path")?)),
            "-h" | "--help" => return Ok(Mode::Help),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    match (console, config) {
        (true, config) => Ok(Mode::Console {
            config: config.unwrap_or(default_config),
        }),
        (false, None) => Ok(Mode::Service),
        (false, Some(_)) => Err(r"--config only works with --console; the service always reads %ProgramData%\PoisAV\config.toml".into()),
    }
}

const HELP: &str = "poisav-service: the PoisAV Windows service

USAGE:
    poisav-service                      (started by Windows as the PoisAV service)
    poisav-service --console [--config PATH]
                                        run in the foreground until Ctrl+C
                                        (needs an elevated prompt)

Install it with `poisav service install` from an elevated prompt.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = match parse(&args, poisav_service::config::Config::default_path()) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("error: {e}\n\n{HELP}");
            return ExitCode::from(2);
        }
    };
    run(mode)
}

#[cfg(windows)]
fn run(mode: Mode) -> ExitCode {
    match mode {
        Mode::Help => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Mode::Console { config } => match poisav_service::host::run_console(&config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        Mode::Service => match poisav_service::host::run_as_service() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!(
                    "error: {e}\n\nThis program runs as a Windows service. To try it in a terminal, use --console.\n\n{HELP}"
                );
                ExitCode::from(1)
            }
        },
    }
}

#[cfg(not(windows))]
fn run(_mode: Mode) -> ExitCode {
    eprintln!("poisav-service only runs on Windows");
    ExitCode::from(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Mode, String> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        parse(&args, PathBuf::from("default.toml"))
    }

    #[test]
    fn parses_modes() {
        assert_eq!(p(&[]), Ok(Mode::Service));
        assert_eq!(
            p(&["--console"]),
            Ok(Mode::Console {
                config: "default.toml".into()
            })
        );
        assert_eq!(
            p(&["--console", "--config", "x.toml"]),
            Ok(Mode::Console {
                config: "x.toml".into()
            })
        );
        assert_eq!(p(&["--help"]), Ok(Mode::Help));
        assert!(p(&["--config", "x.toml"]).is_err());
        assert!(p(&["--console", "--config"]).is_err());
        assert!(p(&["--bogus"]).is_err());
    }
}
