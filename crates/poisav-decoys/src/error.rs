//! Error type for the decoy manager.

use std::path::PathBuf;

/// Everything that can go wrong while planting or tracking decoys.
#[derive(Debug, thiserror::Error)]
pub enum DecoyError {
    /// A file system operation failed.
    #[error("{action} {path}: {source}")]
    Io {
        /// What we were doing, for example "writing decoy".
        action: &'static str,
        /// The path involved.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },

    /// The registry file exists but can't be parsed.
    #[error("registry {path} is not valid: {source}")]
    BadRegistry {
        /// The registry file.
        path: PathBuf,
        /// The underlying parse error.
        #[source]
        source: serde_json::Error,
    },

    /// The registry couldn't be serialized.
    #[error("could not serialize the registry: {0}")]
    Serialize(#[from] serde_json::Error),

    /// The target is not an existing directory.
    #[error("{0} is not an existing directory")]
    NotADirectory(PathBuf),

    /// No free file name could be found for a new decoy.
    #[error("could not find a free file name in {0}")]
    NoFreeName(PathBuf),

    /// A Windows API call failed.
    #[error("Windows call {call} failed: {message}")]
    Platform {
        /// The API that failed.
        call: &'static str,
        /// The error Windows reported.
        message: String,
    },
}

impl DecoyError {
    pub(crate) fn io(
        action: &'static str,
        path: impl Into<PathBuf>,
        source: std::io::Error,
    ) -> Self {
        DecoyError::Io {
            action,
            path: path.into(),
            source,
        }
    }
}

/// Convenience alias for results in this crate.
pub type Result<T> = std::result::Result<T, DecoyError>;
