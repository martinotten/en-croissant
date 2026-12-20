//! Injectable time source for the 75 ms playback throttle.

use std::{
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

/// Time source used by [`crate::SoundPlayer`].
pub trait SoundClock: Send + Sync {
    fn now(&self) -> Instant;
}

/// Wall clock used in production.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl SoundClock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Deterministic clock advanced explicitly by tests.
#[derive(Debug)]
pub struct ManualClock(Mutex<Instant>);

impl ManualClock {
    pub fn new() -> Self {
        Self(Mutex::new(Instant::now()))
    }

    pub fn advance(&self, duration: Duration) {
        *self.lock() += duration;
    }

    pub fn set(&self, instant: Instant) {
        *self.lock() = instant;
    }

    fn lock(&self) -> MutexGuard<'_, Instant> {
        self.0.lock().unwrap_or_else(|err| err.into_inner())
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SoundClock for ManualClock {
    fn now(&self) -> Instant {
        *self.lock()
    }
}
