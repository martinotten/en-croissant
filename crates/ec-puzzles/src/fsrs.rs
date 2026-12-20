//! Direct port of the FSRS scheduling algorithm from `ts-fsrs` 3.5.1.
//!
//! The shipping practice UI creates its scheduler with
//! `generatorParameters({ enable_fuzz: true })`; [`FsrsParameters::app_defaults`]
//! mirrors that configuration, including the deterministic `seedrandom`-based
//! interval fuzzing. Timestamps are Unix milliseconds (`i64`), matching
//! JavaScript `Date.getTime()`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::seedrandom::SeedRandom;

pub const DEFAULT_REQUEST_RETENTION: f64 = 0.9;
pub const DEFAULT_MAXIMUM_INTERVAL: i64 = 36_500;
pub const DEFAULT_ENABLE_FUZZ: bool = false;
pub const DEFAULT_W: [f64; 17] = [
    0.5701, 1.4436, 4.1386, 10.9355, 5.1443, 1.2006, 0.8627, 0.0362, 1.629, 0.1342, 1.0166, 2.1174,
    0.0839, 0.3204, 1.4676, 0.219, 2.8237,
];

const DECAY: f64 = -0.5;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// FSRS card state, with the same numeric discriminants as `ts-fsrs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum State {
    New = 0,
    Learning = 1,
    Review = 2,
    Relearning = 3,
}

impl State {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::New),
            1 => Some(Self::Learning),
            2 => Some(Self::Review),
            3 => Some(Self::Relearning),
            _ => None,
        }
    }
}

impl Serialize for State {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(*self as u8)
    }
}

impl<'de> Deserialize<'de> for State {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u8::deserialize(deserializer)?;
        Self::from_u8(value)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid state: {value}")))
    }
}

/// Rating including `Manual`, matching `ts-fsrs`'s `Rating`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Rating {
    Manual = 0,
    Again = 1,
    Hard = 2,
    Good = 3,
    Easy = 4,
}

impl Rating {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Manual),
            1 => Some(Self::Again),
            2 => Some(Self::Hard),
            3 => Some(Self::Good),
            4 => Some(Self::Easy),
            _ => None,
        }
    }
}

impl Serialize for Rating {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(*self as u8)
    }
}

impl<'de> Deserialize<'de> for Rating {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u8::deserialize(deserializer)?;
        Self::from_u8(value)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid rating: {value}")))
    }
}

/// Review grade (Again/Hard/Good/Easy), the non-manual ratings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Grade {
    Again = 1,
    Hard = 2,
    Good = 3,
    Easy = 4,
}

impl Grade {
    pub const ALL: [Grade; 4] = [Grade::Again, Grade::Hard, Grade::Good, Grade::Easy];

    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Again),
            2 => Some(Self::Hard),
            3 => Some(Self::Good),
            4 => Some(Self::Easy),
            _ => None,
        }
    }

    pub fn rating(self) -> Rating {
        match self {
            Self::Again => Rating::Again,
            Self::Hard => Rating::Hard,
            Self::Good => Rating::Good,
            Self::Easy => Rating::Easy,
        }
    }

    fn number(self) -> f64 {
        self as u8 as f64
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "Again" | "again" | "1" => Some(Self::Again),
            "Hard" | "hard" | "2" => Some(Self::Hard),
            "Good" | "good" | "3" => Some(Self::Good),
            "Easy" | "easy" | "4" => Some(Self::Easy),
            _ => None,
        }
    }
}

impl Serialize for Grade {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(*self as u8)
    }
}

impl<'de> Deserialize<'de> for Grade {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u8::deserialize(deserializer)?;
        Self::from_u8(value)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid grade: {value}")))
    }
}

/// FSRS scheduler parameters.
#[derive(Debug, Clone, PartialEq)]
pub struct FsrsParameters {
    pub request_retention: f64,
    pub maximum_interval: i64,
    pub w: [f64; 17],
    pub enable_fuzz: bool,
}

impl Default for FsrsParameters {
    fn default() -> Self {
        Self {
            request_retention: DEFAULT_REQUEST_RETENTION,
            maximum_interval: DEFAULT_MAXIMUM_INTERVAL,
            w: DEFAULT_W,
            enable_fuzz: DEFAULT_ENABLE_FUZZ,
        }
    }
}

impl FsrsParameters {
    /// Parameters used by `src/components/files/opening.ts`:
    /// `generatorParameters({ enable_fuzz: true })`.
    pub fn app_defaults() -> Self {
        Self {
            enable_fuzz: true,
            ..Self::default()
        }
    }
}

/// A flashcard / repertoire position review card.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Card {
    pub due: i64,
    pub stability: f64,
    pub difficulty: f64,
    pub elapsed_days: i64,
    pub scheduled_days: i64,
    pub reps: u32,
    pub lapses: u32,
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_review: Option<i64>,
}

/// Log entry describing a review.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReviewLog {
    pub rating: Rating,
    pub state: State,
    pub due: i64,
    pub stability: f64,
    pub difficulty: f64,
    pub elapsed_days: i64,
    pub last_elapsed_days: i64,
    pub scheduled_days: i64,
    pub review: i64,
}

/// One scheduled outcome (a card plus its review log).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordLogItem {
    pub card: Card,
    pub log: ReviewLog,
}

/// The four possible outcomes of reviewing a card.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordLog {
    pub again: RecordLogItem,
    pub hard: RecordLogItem,
    pub good: RecordLogItem,
    pub easy: RecordLogItem,
}

impl RecordLog {
    pub fn get(&self, grade: Grade) -> &RecordLogItem {
        match grade {
            Grade::Again => &self.again,
            Grade::Hard => &self.hard,
            Grade::Good => &self.good,
            Grade::Easy => &self.easy,
        }
    }

    pub fn into_array(self) -> [RecordLogItem; 4] {
        [self.again, self.hard, self.good, self.easy]
    }
}

/// Result of forgetting a card.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForgetResult {
    pub card: Card,
    pub log: ReviewLog,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsrsError {
    ManualRollback,
}

impl fmt::Display for FsrsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ManualRollback => f.write_str("Cannot rollback a manual rating"),
        }
    }
}

impl std::error::Error for FsrsError {}

/// Create an empty card due at `now_ms` (Unix milliseconds).
pub fn create_empty_card(now_ms: i64) -> Card {
    Card {
        due: now_ms,
        stability: 0.0,
        difficulty: 0.0,
        elapsed_days: 0,
        scheduled_days: 0,
        reps: 0,
        lapses: 0,
        state: State::New,
        last_review: None,
    }
}

/// JavaScript `Math.round`: nearest integer, ties toward positive infinity.
fn js_round(value: f64) -> f64 {
    (value + 0.5).floor()
}

/// JavaScript `Number(value.toFixed(2))` for the positive finite values used
/// by the scheduler. Ties go to the larger hundredth, like `toFixed`.
fn js_to_fixed_2(value: f64) -> f64 {
    if value.is_finite() {
        (value * 100.0 + 0.5).floor() / 100.0
    } else {
        value
    }
}

/// Add days (or minutes) to a timestamp, matching `date_scheduler`.
pub fn date_scheduler(now_ms: i64, amount: i64, is_days: bool) -> i64 {
    if is_days {
        now_ms + amount * DAY_MS
    } else {
        now_ms + amount * 60_000
    }
}

/// Whole elapsed days between `now_ms` and an earlier timestamp.
pub fn date_diff_days(now_ms: i64, previous_ms: i64) -> i64 {
    ((now_ms - previous_ms) as f64 / DAY_MS as f64).floor() as i64
}

/// Fuzz range used for intervals of at least 2.5 days.
pub fn get_fuzz_range(interval: f64, elapsed_days: f64, maximum_interval: i64) -> (i64, i64) {
    let mut delta = 1.0;
    let ranges = [
        (2.5, 7.0, 0.15),
        (7.0, 20.0, 0.10),
        (20.0, f64::INFINITY, 0.05),
    ];
    for (start, end, factor) in ranges {
        delta += factor * (interval.min(end) - start).max(0.0);
    }
    let interval = interval.min(maximum_interval as f64);
    let mut min_interval = js_round(interval - delta).max(2.0);
    let max_interval_rounded = js_round(interval + delta).min(maximum_interval as f64);
    if interval > elapsed_days {
        min_interval = min_interval.max(elapsed_days + 1.0);
    }
    min_interval = min_interval.min(max_interval_rounded);
    (min_interval as i64, max_interval_rounded as i64)
}

#[derive(Debug, Clone)]
struct SchedulingCard {
    again: Card,
    hard: Card,
    good: Card,
    easy: Card,
    last_review: i64,
    last_elapsed_days: i64,
}

impl SchedulingCard {
    fn new(card: &Card, now_ms: i64) -> Self {
        let last_review = card.last_review.unwrap_or(card.due);
        let last_elapsed_days = card.elapsed_days;
        let mut base = card.clone();
        base.elapsed_days = if base.state == State::New {
            0
        } else {
            date_diff_days(now_ms, last_review)
        };
        base.last_review = Some(now_ms);
        base.reps += 1;
        Self {
            again: base.clone(),
            hard: base.clone(),
            good: base.clone(),
            easy: base,
            last_review,
            last_elapsed_days,
        }
    }

    fn update_state(&mut self, state: State) {
        match state {
            State::New => {
                self.again.state = State::Learning;
                self.hard.state = State::Learning;
                self.good.state = State::Learning;
                self.easy.state = State::Review;
            }
            State::Learning | State::Relearning => {
                self.again.state = state;
                self.hard.state = state;
                self.good.state = State::Review;
                self.easy.state = State::Review;
            }
            State::Review => {
                self.again.state = State::Relearning;
                self.hard.state = State::Review;
                self.good.state = State::Review;
                self.easy.state = State::Review;
                self.again.lapses += 1;
            }
        }
    }

    fn schedule(
        &mut self,
        now_ms: i64,
        hard_interval: i64,
        good_interval: i64,
        easy_interval: i64,
    ) {
        self.again.scheduled_days = 0;
        self.hard.scheduled_days = hard_interval;
        self.good.scheduled_days = good_interval;
        self.easy.scheduled_days = easy_interval;
        self.again.due = date_scheduler(now_ms, 5, false);
        self.hard.due = if hard_interval > 0 {
            date_scheduler(now_ms, hard_interval, true)
        } else {
            date_scheduler(now_ms, 10, false)
        };
        self.good.due = date_scheduler(now_ms, good_interval, true);
        self.easy.due = date_scheduler(now_ms, easy_interval, true);
    }

    fn record_log(
        &self,
        state: State,
        stability: f64,
        difficulty: f64,
        elapsed_days: i64,
        scheduled_days: i64,
        now_ms: i64,
    ) -> RecordLog {
        let log = |rating: Rating| ReviewLog {
            rating,
            state,
            due: self.last_review,
            stability,
            difficulty,
            elapsed_days,
            last_elapsed_days: self.last_elapsed_days,
            scheduled_days,
            review: now_ms,
        };
        RecordLog {
            again: RecordLogItem {
                card: self.again.clone(),
                log: log(Rating::Again),
            },
            hard: RecordLogItem {
                card: self.hard.clone(),
                log: log(Rating::Hard),
            },
            good: RecordLogItem {
                card: self.good.clone(),
                log: log(Rating::Good),
            },
            easy: RecordLogItem {
                card: self.easy.clone(),
                log: log(Rating::Easy),
            },
        }
    }
}

/// FSRS scheduler. Immutable; every call computes with the provided timestamp.
#[derive(Debug, Clone)]
pub struct Fsrs {
    params: FsrsParameters,
    interval_modifier: f64,
    factor: f64,
}

impl Fsrs {
    pub fn new(params: FsrsParameters) -> Self {
        let factor = 0.9_f64.powf(1.0 / DECAY) - 1.0;
        let interval_modifier = (params.request_retention.powf(1.0 / DECAY) - 1.0) / factor;
        Self {
            params,
            interval_modifier,
            factor,
        }
    }

    /// Scheduler configured like the shipping app (`enable_fuzz: true`).
    pub fn app_defaults() -> Self {
        Self::new(FsrsParameters::app_defaults())
    }

    pub fn params(&self) -> &FsrsParameters {
        &self.params
    }

    fn init_ds(&self, card: &mut SchedulingCard) {
        card.again.difficulty = self.init_difficulty(Grade::Again);
        card.again.stability = self.init_stability(Grade::Again);
        card.hard.difficulty = self.init_difficulty(Grade::Hard);
        card.hard.stability = self.init_stability(Grade::Hard);
        card.good.difficulty = self.init_difficulty(Grade::Good);
        card.good.stability = self.init_stability(Grade::Good);
        card.easy.difficulty = self.init_difficulty(Grade::Easy);
        card.easy.stability = self.init_stability(Grade::Easy);
    }

    fn next_ds(
        &self,
        card: &mut SchedulingCard,
        last_difficulty: f64,
        last_stability: f64,
        retrievability: f64,
    ) {
        card.again.difficulty = self.next_difficulty(last_difficulty, Grade::Again);
        card.again.stability =
            self.next_forget_stability(last_difficulty, last_stability, retrievability);
        card.hard.difficulty = self.next_difficulty(last_difficulty, Grade::Hard);
        card.hard.stability = self.next_recall_stability(
            last_difficulty,
            last_stability,
            retrievability,
            Grade::Hard,
        );
        card.good.difficulty = self.next_difficulty(last_difficulty, Grade::Good);
        card.good.stability = self.next_recall_stability(
            last_difficulty,
            last_stability,
            retrievability,
            Grade::Good,
        );
        card.easy.difficulty = self.next_difficulty(last_difficulty, Grade::Easy);
        card.easy.stability = self.next_recall_stability(
            last_difficulty,
            last_stability,
            retrievability,
            Grade::Easy,
        );
    }

    fn init_stability(&self, grade: Grade) -> f64 {
        self.params.w[(grade as u8 - 1) as usize].max(0.1)
    }

    fn init_difficulty(&self, grade: Grade) -> f64 {
        (self.params.w[4] - (grade.number() - 3.0) * self.params.w[5]).clamp(1.0, 10.0)
    }

    fn apply_fuzz(&self, interval: f64, elapsed_days: f64, enable_fuzz: bool, seed: &str) -> i64 {
        if !enable_fuzz || interval < 2.5 {
            return js_round(interval) as i64;
        }
        let random = SeedRandom::new(seed).next_f64();
        let (min_ivl, max_ivl) =
            get_fuzz_range(interval, elapsed_days, self.params.maximum_interval);
        (random * (max_ivl - min_ivl + 1) as f64 + min_ivl as f64).floor() as i64
    }

    fn next_interval(&self, stability: f64, elapsed_days: i64, seed: &str) -> i64 {
        let interval = js_round(stability * self.interval_modifier)
            .max(1.0)
            .min(self.params.maximum_interval as f64);
        self.apply_fuzz(interval, elapsed_days as f64, self.params.enable_fuzz, seed)
    }

    fn next_difficulty(&self, difficulty: f64, grade: Grade) -> f64 {
        let next_difficulty = difficulty - self.params.w[6] * (grade.number() - 3.0);
        self.constrain_difficulty(self.mean_reversion(self.params.w[4], next_difficulty))
    }

    fn constrain_difficulty(&self, difficulty: f64) -> f64 {
        js_to_fixed_2(difficulty).clamp(1.0, 10.0)
    }

    fn mean_reversion(&self, init: f64, current: f64) -> f64 {
        self.params.w[7] * init + (1.0 - self.params.w[7]) * current
    }

    fn next_recall_stability(
        &self,
        difficulty: f64,
        stability: f64,
        retrievability: f64,
        grade: Grade,
    ) -> f64 {
        let hard_penalty = if grade == Grade::Hard {
            self.params.w[15]
        } else {
            1.0
        };
        let easy_bonus = if grade == Grade::Easy {
            self.params.w[16]
        } else {
            1.0
        };
        stability
            * (1.0
                + self.params.w[8].exp()
                    * (11.0 - difficulty)
                    * stability.powf(-self.params.w[9])
                    * (((1.0 - retrievability) * self.params.w[10]).exp() - 1.0)
                    * hard_penalty
                    * easy_bonus)
    }

    fn next_forget_stability(&self, difficulty: f64, stability: f64, retrievability: f64) -> f64 {
        js_to_fixed_2(
            self.params.w[11]
                * difficulty.powf(-self.params.w[12])
                * ((stability + 1.0).powf(self.params.w[13]) - 1.0)
                * ((1.0 - retrievability) * self.params.w[14]).exp(),
        )
    }

    fn forgetting_curve(&self, elapsed_days: f64, stability: f64) -> f64 {
        (1.0 + self.factor * elapsed_days / stability).powf(DECAY)
    }

    /// Schedule all four possible grades for `card` at `now_ms`.
    ///
    /// The returned cards are the next states; `card` itself is not mutated.
    pub fn repeat(&self, card: &Card, now_ms: i64) -> RecordLog {
        let last_review = card.last_review.unwrap_or(card.due);
        let elapsed_days_after = if card.state == State::New {
            0
        } else {
            date_diff_days(now_ms, last_review)
        };
        let seed = format!("{now_ms}{}", card.reps + 1);

        let mut scheduling = SchedulingCard::new(card, now_ms);
        scheduling.update_state(card.state);

        match card.state {
            State::New => {
                self.init_ds(&mut scheduling);
                scheduling.again.due = date_scheduler(now_ms, 1, false);
                scheduling.hard.due = date_scheduler(now_ms, 5, false);
                scheduling.good.due = date_scheduler(now_ms, 10, false);
                let easy_interval =
                    self.next_interval(scheduling.easy.stability, elapsed_days_after, &seed);
                scheduling.easy.scheduled_days = easy_interval;
                scheduling.easy.due = date_scheduler(now_ms, easy_interval, true);
            }
            State::Learning | State::Relearning => {
                let hard_interval = 0;
                let good_interval =
                    self.next_interval(scheduling.good.stability, elapsed_days_after, &seed);
                let easy_interval = self
                    .next_interval(scheduling.easy.stability, elapsed_days_after, &seed)
                    .max(good_interval + 1);
                scheduling.schedule(now_ms, hard_interval, good_interval, easy_interval);
            }
            State::Review => {
                let last_difficulty = card.difficulty;
                let last_stability = card.stability;
                let retrievability =
                    self.forgetting_curve(elapsed_days_after as f64, last_stability);
                self.next_ds(
                    &mut scheduling,
                    last_difficulty,
                    last_stability,
                    retrievability,
                );
                let mut hard_interval =
                    self.next_interval(scheduling.hard.stability, elapsed_days_after, &seed);
                let mut good_interval =
                    self.next_interval(scheduling.good.stability, elapsed_days_after, &seed);
                hard_interval = hard_interval.min(good_interval);
                good_interval = good_interval.max(hard_interval + 1);
                let easy_interval = self
                    .next_interval(scheduling.easy.stability, elapsed_days_after, &seed)
                    .max(good_interval + 1);
                scheduling.schedule(now_ms, hard_interval, good_interval, easy_interval);
            }
        }

        scheduling.record_log(
            card.state,
            card.stability,
            card.difficulty,
            elapsed_days_after,
            card.scheduled_days,
            now_ms,
        )
    }

    /// Convenience helper returning only the result for one grade.
    pub fn repeat_grade(&self, card: &Card, now_ms: i64, grade: Grade) -> RecordLogItem {
        self.repeat(card, now_ms).get(grade).clone()
    }

    /// Undo a review using its log.
    pub fn rollback(&self, card: &Card, log: &ReviewLog) -> Result<Card, FsrsError> {
        if log.rating == Rating::Manual {
            return Err(FsrsError::ManualRollback);
        }
        let (due, last_review, lapses) = match log.state {
            State::New => (log.due, None, 0),
            State::Learning | State::Relearning | State::Review => {
                let lapses = if log.rating == Rating::Again && log.state == State::Review {
                    card.lapses.saturating_sub(1)
                } else {
                    card.lapses
                };
                (log.review, Some(log.due), lapses)
            }
        };
        Ok(Card {
            due,
            stability: log.stability,
            difficulty: log.difficulty,
            elapsed_days: log.last_elapsed_days,
            scheduled_days: log.scheduled_days,
            reps: card.reps.saturating_sub(1),
            lapses,
            state: log.state,
            last_review,
        })
    }

    /// Reset a card to the New state, optionally resetting reps and lapses.
    pub fn forget(&self, card: &Card, now_ms: i64, reset_count: bool) -> ForgetResult {
        let elapsed_days = if card.state == State::New {
            0
        } else {
            date_diff_days(now_ms, card.last_review.unwrap_or(card.due))
        };
        let log = ReviewLog {
            rating: Rating::Manual,
            state: card.state,
            due: card.due,
            stability: card.stability,
            difficulty: card.difficulty,
            elapsed_days: 0,
            last_elapsed_days: card.elapsed_days,
            scheduled_days: elapsed_days,
            review: now_ms,
        };
        let new_card = Card {
            due: now_ms,
            stability: 0.0,
            difficulty: 0.0,
            elapsed_days: 0,
            scheduled_days: 0,
            reps: if reset_count { 0 } else { card.reps },
            lapses: if reset_count { 0 } else { card.lapses },
            state: State::New,
            last_review: card.last_review,
        };
        ForgetResult {
            card: new_card,
            log,
        }
    }

    /// Retrievability percentage for a Review card, or `None` for other
    /// states. Mirrors `ts-fsrs` `get_retrievability` (without the "%" suffix).
    pub fn get_retrievability(&self, card: &Card, now_ms: i64) -> Option<f64> {
        if card.state != State::Review {
            return None;
        }
        let elapsed = date_diff_days(now_ms, card.last_review.unwrap_or(card.due)).max(0);
        Some(self.forgetting_curve(elapsed as f64, card.stability) * 100.0)
    }
}

impl Default for Fsrs {
    fn default() -> Self {
        Self::new(FsrsParameters::default())
    }
}
