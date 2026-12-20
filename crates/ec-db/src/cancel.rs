//! Cooperative cancellation for long database jobs.
//!
//! A token is cheap to clone and can be signalled from another thread (for
//! example a GPUI cancel button). Long-running imports, legacy conversion and
//! position searches check it at safe boundaries and return
//! [`DbError::Cancelled`](crate::DbError::Cancelled).

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use crate::DbError;

#[derive(Clone, Debug, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests cancellation. Idempotent and callable from any thread.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Returns `Err(DbError::Cancelled)` once cancellation was requested.
    pub fn check(&self) -> Result<(), DbError> {
        if self.is_cancelled() {
            Err(DbError::Cancelled)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_starts_active_and_reports_cancellation() {
        let token = CancelToken::new();
        assert!(!token.is_cancelled());
        token.check().unwrap();

        let clone = token.clone();
        clone.cancel();
        assert!(token.is_cancelled());
        assert!(clone.is_cancelled());
        assert!(matches!(token.check(), Err(DbError::Cancelled)));
    }
}
