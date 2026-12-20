//! Repertoire deck construction, FSRS review updates and deck statistics.
//!
//! This is a direct port of `src/components/files/opening.ts`, including the
//! `ts-fsrs` format used by the shipping app's persisted practice data.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, SecondsFormat, Utc};
use ec_domain::Tree;
use ec_puzzles::{create_empty_card, Card, Fsrs, Grade, Rating, ReviewLog, State};
use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::tree_utils::{half_moves_at, is_prefix, root_half_moves, tree_iterator};

/// Side the user plays in a repertoire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Color {
    #[default]
    White,
    Black,
}

impl Color {
    /// `halfMoves % 2` value for the player to move on this side.
    pub fn parity(self) -> i64 {
        match self {
            Color::White => 0,
            Color::Black => 1,
        }
    }

    pub fn from_storage_value(value: &str) -> Option<Self> {
        match value {
            "white" => Some(Color::White),
            "black" => Some(Color::Black),
            _ => None,
        }
    }

    pub fn as_storage_value(self) -> &'static str {
        match self {
            Color::White => "white",
            Color::Black => "black",
        }
    }
}

/// Errors returned by practice deck operations and storage parsing.
#[derive(Debug, Error)]
pub enum PracticeError {
    #[error("invalid practice JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("position index {index} is out of range ({len} positions)")]
    InvalidPositionIndex { index: usize, len: usize },
}

/// A persisted review log: the ts-fsrs `ReviewLog` plus the reviewed `fen`.
#[derive(Debug, Clone, PartialEq)]
pub struct PracticeLog {
    pub rating: Rating,
    pub state: State,
    pub due: i64,
    pub stability: f64,
    pub difficulty: f64,
    pub elapsed_days: i64,
    pub last_elapsed_days: i64,
    pub scheduled_days: i64,
    pub review: i64,
    pub fen: String,
}

impl PracticeLog {
    pub fn from_review_log(log: &ReviewLog, fen: String) -> Self {
        PracticeLog {
            rating: log.rating,
            state: log.state,
            due: log.due,
            stability: log.stability,
            difficulty: log.difficulty,
            elapsed_days: log.elapsed_days,
            last_elapsed_days: log.last_elapsed_days,
            scheduled_days: log.scheduled_days,
            review: log.review,
            fen,
        }
    }

    pub fn to_review_log(&self) -> ReviewLog {
        ReviewLog {
            rating: self.rating,
            state: self.state,
            due: self.due,
            stability: self.stability,
            difficulty: self.difficulty,
            elapsed_days: self.elapsed_days,
            last_elapsed_days: self.last_elapsed_days,
            scheduled_days: self.scheduled_days,
            review: self.review,
        }
    }
}

/// One repertoire position: the position before the player's move, the
/// expected move SAN and its FSRS card.
#[derive(Debug, Clone, PartialEq)]
pub struct Position {
    pub fen: String,
    pub answer: String,
    pub card: Card,
}

/// Persisted deck for one tab (`PracticeData` in `src/state/atoms/practice.ts`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct PracticeData {
    pub positions: Vec<Position>,
    pub logs: Vec<PracticeLog>,
}

/// Result of syncing an existing deck with an edited repertoire tree.
#[derive(Debug, Clone, PartialEq)]
pub struct SyncResult {
    pub positions: Vec<Position>,
    pub added: usize,
    pub removed: usize,
}

/// Deck progress counts (`getStats` in `opening.ts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeckStats {
    pub unseen: usize,
    pub due: usize,
    pub practiced: usize,
    #[serde(default)]
    pub next_due: Option<i64>,
    pub total: usize,
}

impl DeckStats {
    /// Rounded practiced share used by the progress label (`Math.round`).
    pub fn progress_percent(&self) -> i64 {
        if self.total == 0 {
            0
        } else {
            js_round_i64(self.practiced as f64 / self.total as f64 * 100.0)
        }
    }

    /// Share of the deck in each progress bar bucket.
    pub fn fraction_of_total(&self, count: usize) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            count as f64 / self.total as f64
        }
    }
}

/// Due timestamps produced by scheduling each grade from a card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextReviewTimes {
    pub again: i64,
    pub hard: i64,
    pub good: i64,
    pub easy: i64,
}

impl NextReviewTimes {
    pub fn get(&self, grade: Grade) -> i64 {
        match grade {
            Grade::Again => self.again,
            Grade::Hard => self.hard,
            Grade::Good => self.good,
            Grade::Easy => self.easy,
        }
    }
}

pub(crate) fn format_iso_ms(ms: i64) -> Result<String, String> {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Millis, true))
        .ok_or_else(|| format!("timestamp out of range: {ms}"))
}

pub(crate) fn parse_iso_ms(value: &str) -> Result<i64, String> {
    DateTime::parse_from_rfc3339(value)
        .map(|parsed| parsed.timestamp_millis())
        .map_err(|error| format!("invalid ISO-8601 timestamp {value:?}: {error}"))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum DateInput {
    String(String),
    Integer(i64),
    Float(f64),
}

fn date_input_to_ms(value: DateInput) -> Result<i64, String> {
    match value {
        DateInput::String(text) => parse_iso_ms(&text),
        DateInput::Integer(ms) => Ok(ms),
        DateInput::Float(ms) => Ok(ms as i64),
    }
}

impl Serialize for Position {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct CardOut {
            due: String,
            stability: f64,
            difficulty: f64,
            elapsed_days: i64,
            scheduled_days: i64,
            reps: u32,
            lapses: u32,
            state: u8,
            #[serde(skip_serializing_if = "Option::is_none")]
            last_review: Option<String>,
        }
        #[derive(Serialize)]
        struct PositionOut<'a> {
            fen: &'a str,
            answer: &'a str,
            card: CardOut,
        }

        let due = format_iso_ms(self.card.due).map_err(serde::ser::Error::custom)?;
        let last_review = self
            .card
            .last_review
            .map(format_iso_ms)
            .transpose()
            .map_err(serde::ser::Error::custom)?;
        PositionOut {
            fen: &self.fen,
            answer: &self.answer,
            card: CardOut {
                due,
                stability: self.card.stability,
                difficulty: self.card.difficulty,
                elapsed_days: self.card.elapsed_days,
                scheduled_days: self.card.scheduled_days,
                reps: self.card.reps,
                lapses: self.card.lapses,
                state: self.card.state as u8,
                last_review,
            },
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Position {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct CardIn {
            due: DateInput,
            stability: f64,
            difficulty: f64,
            elapsed_days: i64,
            scheduled_days: i64,
            reps: u32,
            lapses: u32,
            state: u8,
            #[serde(default)]
            last_review: Option<DateInput>,
        }
        #[derive(Deserialize)]
        struct PositionIn {
            fen: String,
            answer: String,
            card: CardIn,
        }

        let input = PositionIn::deserialize(deserializer)?;
        let state = State::from_u8(input.card.state)
            .ok_or_else(|| de::Error::custom(format!("invalid state: {}", input.card.state)))?;
        let due = date_input_to_ms(input.card.due).map_err(de::Error::custom)?;
        let last_review = input
            .card
            .last_review
            .map(date_input_to_ms)
            .transpose()
            .map_err(de::Error::custom)?;
        Ok(Position {
            fen: input.fen,
            answer: input.answer,
            card: Card {
                due,
                stability: input.card.stability,
                difficulty: input.card.difficulty,
                elapsed_days: input.card.elapsed_days,
                scheduled_days: input.card.scheduled_days,
                reps: input.card.reps,
                lapses: input.card.lapses,
                state,
                last_review,
            },
        })
    }
}

impl Serialize for PracticeLog {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct LogOut {
            rating: u8,
            state: u8,
            due: String,
            stability: f64,
            difficulty: f64,
            elapsed_days: i64,
            last_elapsed_days: i64,
            scheduled_days: i64,
            review: String,
            fen: String,
        }

        LogOut {
            rating: self.rating as u8,
            state: self.state as u8,
            due: format_iso_ms(self.due).map_err(serde::ser::Error::custom)?,
            stability: self.stability,
            difficulty: self.difficulty,
            elapsed_days: self.elapsed_days,
            last_elapsed_days: self.last_elapsed_days,
            scheduled_days: self.scheduled_days,
            review: format_iso_ms(self.review).map_err(serde::ser::Error::custom)?,
            fen: self.fen.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PracticeLog {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct LogIn {
            rating: u8,
            state: u8,
            due: DateInput,
            stability: f64,
            difficulty: f64,
            elapsed_days: i64,
            last_elapsed_days: i64,
            scheduled_days: i64,
            review: DateInput,
            fen: String,
        }

        let input = LogIn::deserialize(deserializer)?;
        let rating = Rating::from_u8(input.rating)
            .ok_or_else(|| de::Error::custom(format!("invalid rating: {}", input.rating)))?;
        let state = State::from_u8(input.state)
            .ok_or_else(|| de::Error::custom(format!("invalid state: {}", input.state)))?;
        Ok(PracticeLog {
            rating,
            state,
            due: date_input_to_ms(input.due).map_err(de::Error::custom)?,
            stability: input.stability,
            difficulty: input.difficulty,
            elapsed_days: input.elapsed_days,
            last_elapsed_days: input.last_elapsed_days,
            scheduled_days: input.scheduled_days,
            review: date_input_to_ms(input.review).map_err(de::Error::custom)?,
            fen: input.fen,
        })
    }
}

/// Builds the practice cards for a repertoire tree.
///
/// Preorder traversal over non-leaf nodes where the player is to move
/// (`halfMoves % 2` matches `color`), excluding every node at or above the
/// studied line `start` (`isPrefix(position, start)`), skipping nodes whose
/// first child has no SAN and keeping the first card for each distinct FEN.
pub fn build_from_tree(tree: &Tree, color: Color, start: &[usize], now_ms: i64) -> Vec<Position> {
    let mut cards = Vec::new();
    let mut seen_fens = HashSet::new();
    let root_half = root_half_moves(tree);
    let nodes = tree.nodes();

    for entry in tree_iterator(tree) {
        let node = entry.node;
        if node.children.is_empty() || is_prefix(&entry.position, start) {
            continue;
        }
        let Some(&first_child_id) = node.children.first() else {
            continue;
        };
        let first_child = &nodes[first_child_id];
        if first_child.san.is_empty() || seen_fens.contains(&node.fen) {
            continue;
        }
        let half_moves = half_moves_at(root_half, &entry.position);
        if half_moves.rem_euclid(2) != color.parity() {
            continue;
        }
        seen_fens.insert(node.fen.clone());
        cards.push(Position {
            fen: node.fen.clone(),
            answer: first_child.san.clone(),
            card: create_empty_card(now_ms),
        });
    }
    cards
}

/// Builds a fresh persisted deck (cards plus empty logs) from a tree.
pub fn build_deck(tree: &Tree, color: Color, start: &[usize], now_ms: i64) -> PracticeData {
    PracticeData {
        positions: build_from_tree(tree, color, start, now_ms),
        logs: Vec::new(),
    }
}

/// Deck progress counts at `now_ms`.
pub fn get_stats(positions: &[Position], now_ms: i64) -> DeckStats {
    let mut stats = DeckStats {
        unseen: 0,
        due: 0,
        practiced: 0,
        next_due: None,
        total: positions.len(),
    };
    for position in positions {
        let due = position.card.due;
        if position.card.reps == 0 {
            stats.unseen += 1;
        } else if due <= now_ms {
            stats.due += 1;
        } else {
            stats.practiced += 1;
            if stats.next_due.is_none_or(|current| due < current) {
                stats.next_due = Some(due);
            }
        }
    }
    stats
}

/// First due card in deck order at `now_ms`, or `None` when nothing is due.
pub fn get_card_for_review(positions: &[Position], now_ms: i64) -> Option<&Position> {
    positions
        .iter()
        .find(|position| position.card.due <= now_ms)
}

/// Random card selection matching `getCardForReview(positions, { random: true })`
/// with `Math.random()` replaced by the supplied fraction in `[0, 1)`.
pub fn get_card_for_review_random(positions: &[Position], random: f64) -> Option<&Position> {
    if positions.is_empty() {
        return None;
    }
    let index = (random * positions.len() as f64).floor() as usize;
    positions.get(index)
}

/// Schedules the card at `index` with `grade` at `now_ms`, replacing its card
/// and appending a review log carrying the position FEN.
pub fn update_card_performance(
    data: &mut PracticeData,
    index: usize,
    grade: Grade,
    now_ms: i64,
) -> Result<PracticeLog, PracticeError> {
    let len = data.positions.len();
    if index >= len {
        return Err(PracticeError::InvalidPositionIndex { index, len });
    }
    let card = data.positions[index].card.clone();
    let scheduler = Fsrs::app_defaults();
    let record = scheduler.repeat_grade(&card, now_ms, grade);
    data.positions[index].card = record.card;
    let log = PracticeLog::from_review_log(&record.log, data.positions[index].fen.clone());
    data.logs.push(log.clone());
    Ok(log)
}

/// Rebuilds the deck from `tree`, preserving scheduling data of positions
/// whose FEN is still present and updating their expected answer.
pub fn sync_deck(
    existing: &[Position],
    tree: &Tree,
    color: Color,
    start: &[usize],
    now_ms: i64,
) -> SyncResult {
    let fresh = build_from_tree(tree, color, start, now_ms);
    let fresh_fens: HashSet<String> = fresh.iter().map(|position| position.fen.clone()).collect();

    let mut existing_by_fen: HashMap<String, &Position> = HashMap::new();
    for position in existing {
        existing_by_fen.insert(position.fen.clone(), position);
    }

    let mut added = 0usize;
    let mut merged = Vec::with_capacity(fresh.len());
    for position in fresh {
        if let Some(previous) = existing_by_fen.get(&position.fen) {
            let mut kept = (*previous).clone();
            kept.answer = position.answer;
            merged.push(kept);
        } else {
            merged.push(position);
            added += 1;
        }
    }

    let removed = existing
        .iter()
        .filter(|position| !fresh_fens.contains(&position.fen))
        .count();
    SyncResult {
        positions: merged,
        added,
        removed,
    }
}

/// Due date for each possible grade from `card` at `now_ms`.
pub fn get_next_review_times(card: &Card, now_ms: i64) -> NextReviewTimes {
    let scheduler = Fsrs::app_defaults();
    let options = scheduler.repeat(card, now_ms);
    NextReviewTimes {
        again: options.get(Grade::Again).card.due,
        hard: options.get(Grade::Hard).card.due,
        good: options.get(Grade::Good).card.due,
        easy: options.get(Grade::Easy).card.due,
    }
}

fn js_round_i64(value: f64) -> i64 {
    (value + 0.5).floor() as i64
}

/// Human-readable interval from `now_ms` to `due_ms`, matching
/// `formatReviewInterval` in `opening.ts`.
pub fn format_review_interval(due_ms: i64, now_ms: i64) -> String {
    let diff_ms = (due_ms - now_ms) as f64;
    let diff_min = js_round_i64(diff_ms / 60_000.0);
    let diff_hrs = js_round_i64(diff_ms / 3_600_000.0);
    let diff_days = js_round_i64(diff_ms / 86_400_000.0);

    if diff_min < 1 {
        "< 1m".to_string()
    } else if diff_min < 60 {
        format!("{diff_min}m")
    } else if diff_hrs < 24 {
        format!("{diff_hrs}h")
    } else if diff_days < 30 {
        format!("{diff_days}d")
    } else {
        let months = js_round_i64(diff_days as f64 / 30.0);
        format!("{months}mo")
    }
}
