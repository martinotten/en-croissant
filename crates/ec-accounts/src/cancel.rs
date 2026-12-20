//! Cooperative cancellation for network imports and downloads.
//!
//! The API mirrors `ec_db::CancelToken`: cheap to clone, signalable from any
//! thread, and checked before requests, between retries and while streaming.
//! A `tokio::sync::watch` channel additionally lets async sleeps and streams
//! wake up immediately when cancellation is requested.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::watch;

use crate::AccountsError;

struct CancelInner {
    cancelled: AtomicBool,
    tx: watch::Sender<bool>,
}

/// Cloneable cancellation flag shared by a job and its cancel button.
#[derive(Clone)]
pub struct CancelToken {
    inner: Arc<CancelInner>,
}

impl Default for CancelToken {
    fn default() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self {
            inner: Arc::new(CancelInner {
                cancelled: AtomicBool::new(false),
                tx,
            }),
        }
    }
}

impl fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests cancellation. Idempotent and callable from any thread.
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::SeqCst);
        let _ = self.inner.tx.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Returns [`AccountsError::Cancelled`] once cancellation was requested.
    pub fn check(&self) -> Result<(), AccountsError> {
        if self.is_cancelled() {
            Err(AccountsError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Resolves as soon as cancellation is requested (including if it was
    /// already cancelled before this future was created).
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut rx = self.inner.tx.subscribe();
        if *rx.borrow() {
            return;
        }
        let _ = rx.wait_for(|value| *value).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn token_starts_active_and_reports_cancellation() {
        let token = CancelToken::new();
        assert!(!token.is_cancelled());
        assert!(token.check().is_ok());

        let clone = token.clone();
        clone.cancel();
        assert!(token.is_cancelled());
        assert!(clone.is_cancelled());
        assert!(matches!(token.check(), Err(AccountsError::Cancelled)));
        assert!(format!("{token:?}").contains("cancelled: true"));
    }

    #[tokio::test]
    async fn cancelled_wakes_async_waiters() {
        let token = CancelToken::new();
        let waiter = token.clone();
        let handle = tokio::spawn(async move { waiter.cancelled().await });
        tokio::time::sleep(Duration::from_millis(1)).await;
        token.cancel();
        tokio::time::timeout(Duration::from_millis(100), handle)
            .await
            .expect("cancelled waiter should wake")
            .unwrap();
    }

    #[tokio::test]
    async fn already_cancelled_waiter_returns_immediately() {
        let token = CancelToken::new();
        token.cancel();
        tokio::time::timeout(Duration::from_millis(100), token.cancelled())
            .await
            .expect("already cancelled token should return immediately");
    }
}
