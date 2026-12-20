use thiserror::Error;

/// Point at which a test can simulate an interrupted profile write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyFault {
    /// Fail before the temporary profile file is created.
    BeforeWrite,
    /// Fail after the temporary profile file is flushed but before the rename.
    AfterTempWriteBeforeRename,
    /// Fail after the atomic rename has completed.
    AfterRename,
}

impl std::fmt::Display for ApplyFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApplyFault::BeforeWrite => write!(f, "before write"),
            ApplyFault::AfterTempWriteBeforeRename => write!(f, "after temp write before rename"),
            ApplyFault::AfterRename => write!(f, "after rename"),
        }
    }
}

#[derive(Debug, Error)]
pub enum MigrationError {
    #[error("invalid migration snapshot JSON: {0}")]
    InvalidJson(String),
    #[error("not an En Croissant migration snapshot: expected format `encroissant-migration`, got `{found}`")]
    InvalidFormat { found: String },
    #[error("unsupported migration snapshot version {found}: this importer supports version {supported}")]
    UnsupportedVersion { found: u64, supported: u32 },
    #[error("malformed migration snapshot: {0}")]
    MalformedSnapshot(String),
    #[error("profile error: {0}")]
    Profile(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("simulated profile write interruption ({0})")]
    SimulatedFailure(ApplyFault),
}
