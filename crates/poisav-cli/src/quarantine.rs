//! `poisav quarantine`: look at and manage the quarantine vault.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand};
use poisav_vault::{Dpapi, Scope, Vault};

/// Where the vault is and how its key is protected. Shared with `respond`.
#[derive(Debug, Clone, Args)]
pub struct VaultArgs {
    /// The vault folder [default: %ProgramData%\PoisAV\Quarantine].
    #[arg(long, global = true)]
    pub vault: Option<PathBuf>,
    /// Protect the vault key for the current user only, instead of for this
    /// machine (the service's setting).
    #[arg(long, global = true)]
    pub user_key: bool,
}

impl VaultArgs {
    pub fn open(&self) -> Result<Vault, String> {
        let dir = self.vault.clone().unwrap_or_else(Vault::default_dir);
        let scope = if self.user_key {
            Scope::User
        } else {
            Scope::Machine
        };
        Vault::open(&dir, &Dpapi { scope })
            .map_err(|e| format!("opening vault {}: {e}", dir.display()))
    }
}

#[derive(Debug, Subcommand)]
pub enum QuarantineCommand {
    /// List quarantined files.
    List,
    /// Decrypt a file back to where it was (or to --to). The item then leaves the
    /// vault.
    Restore {
        /// Item id, from `list`.
        id: String,
        /// Restore here instead of the original path.
        #[arg(long)]
        to: Option<PathBuf>,
        /// Replace an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Delete a quarantined file for good.
    Delete {
        /// Item id, from `list`.
        id: String,
    },
    /// Quarantine a file by hand (for testing).
    Add {
        /// The file.
        file: PathBuf,
        /// Why, for the record.
        #[arg(long, default_value = "added by hand with `poisav quarantine add`")]
        reason: String,
    },
}

pub fn run(vault: &VaultArgs, command: QuarantineCommand) -> Result<ExitCode, String> {
    let v = vault.open()?;
    match command {
        QuarantineCommand::List => {
            let items = v.list().map_err(|e| e.to_string())?;
            println!("{} item(s) in {}", items.len(), v.dir().display());
            for i in items {
                println!("{}", i.id);
                println!("  from      {}", i.original_path.display());
                println!("  sha256    {}", i.sha256);
                println!("  look up   {}", crate::scan::virustotal(&i.sha256));
                println!("  size      {} bytes", i.size);
                println!("  when      {} (unix ms)", i.quarantined_at_unix_ms);
                println!("  reason    {}", i.reason);
                println!("  original  {}", i.original);
            }
        }
        QuarantineCommand::Restore { id, to, force } => {
            let path = v
                .restore(&id, to.as_deref(), force)
                .map_err(|e| e.to_string())?;
            println!("Restored {id} to {} (SHA-256 verified)", path.display());
            println!("If PoisAV's scanner had put it there, it may take it again. `poisav quarantine --service restore <ID>` tells the scanner to accept the file.");
        }
        QuarantineCommand::Delete { id } => {
            v.delete(&id).map_err(|e| e.to_string())?;
            println!("Deleted {id} permanently");
        }
        QuarantineCommand::Add { file, reason } => {
            let item = v.quarantine(&file, &reason).map_err(|e| e.to_string())?;
            println!(
                "Quarantined {} as {} ({})",
                item.original_path.display(),
                item.id,
                item.original
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}
