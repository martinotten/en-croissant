//! Injectable time source for the game clocks.
//!
//! Production uses [`SystemClock`]. Tests and deterministic replays can use
//! [`ManualClock`] and advance time explicitly, without sleeping.

use std::{
    any::Any,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

pub trait GameClock: Send + Sync + Any {
    fn now(&self) -> Instant;

    /// Enables test helpers to recover a concrete [`ManualClock`] without
    /// adding test-only methods to the service API.
    fn as_any(&self) -> &dyn Any;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl GameClock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// A shared clock that only moves when told to.
#[derive(Clone, Debug)]
pub struct ManualClock {
    now: Arc<Mutex<Instant>>,
}

impl ManualClock {
    pub fn new() -> Self {
        Self::at(Instant::now())
    }

    pub fn at(instant: Instant) -> Self {
        Self {
            now: Arc::new(Mutex::new(instant)),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Instant> {
        self.now
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn advance(&self, by: Duration) {
        let mut now = self.lock();
        *now = now.checked_add(by).expect("manual clock overflow");
    }

    pub fn set(&self, instant: Instant) {
        *self.lock() = instant;
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl GameClock for ManualClock {
    fn now(&self) -> Instant {
        *self.lock()
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_advances_shared_clones() {
        let clock = ManualClock::new();
        let clone = clock.clone();
        let start = clock.now();
        clone.advance(Duration::from_millis(250));
        assert_eq!(
            clock.now().duration_since(start),
            Duration::from_millis(250)
        );
    }
}
