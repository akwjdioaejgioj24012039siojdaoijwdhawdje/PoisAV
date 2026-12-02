//! Error type for the sensor.

/// Everything that can go wrong starting or running the sensor.
#[derive(Debug, thiserror::Error)]
pub enum SensorError {
    /// ETW sessions that watch the kernel need administrator rights.
    #[error(
        "the file sensor needs administrator rights: run this from an elevated (\"Run as administrator\") terminal"
    )]
    NotElevated,

    /// Starting or running the ETW session failed.
    #[error("ETW session failed: {0}")]
    Etw(String),

    /// The sensor only works on Windows.
    #[error("the ETW file sensor only works on Windows")]
    Unsupported,

    /// A Windows API call failed.
    #[error("Windows call {call} failed: {message}")]
    Platform {
        /// The API that failed.
        call: &'static str,
        /// The error Windows reported.
        message: String,
    },
}

/// Convenience alias for results in this crate.
pub type Result<T> = std::result::Result<T, SensorError>;
