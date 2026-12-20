//! Report of imported, skipped and unsupported data for the GPUI wizard.
//!
//! Reports never contain raw exported values (especially credentials): they
//! carry only key paths and human-readable reasons.

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ImportReport {
    pub imported: Vec<ReportItem>,
    pub skipped: Vec<SkippedItem>,
    pub unsupported: Vec<UnsupportedItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportItem {
    pub key: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedItem {
    pub key: String,
    pub reason: SkipReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SkipReason {
    InvalidValue(String),
    UnknownKey,
    CredentialRejected,
    UnsupportedTreeVersion(u32),
    InvalidTree(String),
    MissingTree(String),
    MissingPath(PathBuf),
    MissingDirectory(PathBuf),
    UnavailableOffline(String),
    Conflict { binding: String, with: String },
    UnknownAction(String),
    UnknownTab(String),
    ActiveTabNotFound(String),
    NoSessionTabs,
    Duplicate,
    EmptyValue,
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SkipReason::InvalidValue(reason) => write!(f, "invalid value: {reason}"),
            SkipReason::UnknownKey => write!(f, "unknown key outside the allowlist"),
            SkipReason::CredentialRejected => {
                write!(f, "credential or secret key rejected and dropped")
            }
            SkipReason::UnsupportedTreeVersion(version) => {
                write!(f, "unsupported tree session version {version}")
            }
            SkipReason::InvalidTree(reason) => write!(f, "invalid tree session: {reason}"),
            SkipReason::MissingTree(id) => write!(f, "tree for open tab `{id}` was discarded"),
            SkipReason::MissingPath(path) => write!(f, "path does not exist: {}", path.display()),
            SkipReason::MissingDirectory(path) => {
                write!(f, "directory does not exist: {}", path.display())
            }
            SkipReason::UnavailableOffline(reason) => write!(f, "{reason}"),
            SkipReason::Conflict { binding, with } => {
                write!(f, "shortcut `{binding}` conflicts with {with}")
            }
            SkipReason::UnknownAction(action) => write!(f, "unknown Tauri action `{action}`"),
            SkipReason::UnknownTab(tab) => write!(f, "no open tab `{tab}` in the snapshot"),
            SkipReason::ActiveTabNotFound(tab) => {
                write!(f, "selected tab `{tab}` is not among the open tabs")
            }
            SkipReason::NoSessionTabs => write!(
                f,
                "session layout skipped: no open tabs in the migration snapshot"
            ),
            SkipReason::Duplicate => write!(f, "duplicate entry"),
            SkipReason::EmptyValue => write!(f, "empty or unset value"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedItem {
    pub key: String,
    pub kind: UnsupportedKind,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnsupportedKind {
    NotYetSupported,
    Obsolete,
}

impl fmt::Display for UnsupportedKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnsupportedKind::NotYetSupported => write!(f, "not yet supported in GPUI"),
            UnsupportedKind::Obsolete => write!(f, "obsolete"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ImportReportSummary {
    pub imported: usize,
    pub skipped: usize,
    pub unsupported: usize,
}

impl ImportReport {
    pub fn push_imported(&mut self, key: impl Into<String>, detail: impl Into<String>) {
        self.imported.push(ReportItem {
            key: key.into(),
            detail: detail.into(),
        });
    }

    pub fn push_skipped(&mut self, key: impl Into<String>, reason: SkipReason) {
        self.skipped.push(SkippedItem {
            key: key.into(),
            reason,
        });
    }

    pub fn push_unsupported(
        &mut self,
        key: impl Into<String>,
        kind: UnsupportedKind,
        reason: impl Into<String>,
    ) {
        self.unsupported.push(UnsupportedItem {
            key: key.into(),
            kind,
            reason: reason.into(),
        });
    }

    pub fn summary(&self) -> ImportReportSummary {
        ImportReportSummary {
            imported: self.imported.len(),
            skipped: self.skipped.len(),
            unsupported: self.unsupported.len(),
        }
    }

    pub fn is_clean(&self) -> bool {
        self.skipped.is_empty() && self.unsupported.is_empty()
    }

    /// JSON for the GPUI wizard ("Show skipped data and allow retry").
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}
