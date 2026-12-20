// @ts-nocheck
// Regenerate deterministic practice parity fixtures from the real TypeScript
// implementation.
//
// Run from the repository root:
//   /tmp/opencode/tsx/node_modules/.bin/tsx crates/ec-practice/fixtures/gen.mts
// or with any working tsx (repo node_modules/.bin/tsx on a matching platform).
//
// The script imports the real `src/components/files/opening.ts`,
// `src/application/tree/nextPosition.ts`, `src/domain/pgn/parser.ts` and
// `src/utils/treeReducer.ts` / `src/domain/tree/path.ts` modules, installs a
// fake `Date` with fixed timestamps, and writes `practice.json`.

import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  buildFromTree,
  formatReviewInterval,
  getCardForReview,
  getNextReviewTimes,
  getStats,
  syncDeck,
  updateCardPerformance,
} from "../../../src/components/files/opening.ts";
import { nextPosition } from "../../../src/application/tree/nextPosition.ts";
import { innerParsePgn, parsePgnTokens } from "../../../src/domain/pgn/parser.ts";
import { findFen } from "../../../src/utils/treeReducer.ts";
import { createEmptyCard } from "ts-fsrs";

const RealDate = Date;
const BASE = RealDate.UTC(2026, 0, 15, 12, 0, 0, 0);
const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
let currentNow = BASE;

class FakeDate extends RealDate {
  constructor(...args) {
    if (args.length === 0) super(currentNow);
    else super(...args);
  }
  static now() {
    return currentNow;
  }
  static parse(value) {
    return RealDate.parse.call(RealDate, value);
  }
  static UTC(...args) {
    return RealDate.UTC.apply(RealDate, args);
  }
}
globalThis.Date = FakeDate;

function setNow(ms) {
  currentNow = ms;
}

const PGN = `[Event "Practice Parity"]
[Site "?"]
[White "Repertoire"]
[Black "Training"]
[Result "*"]

1. e4 e5 (1... c5 2. Nf3 d6 (2... Nc6 3. d4) 3. d4 cxd4) 2. Nf3 Nc6 3. Bb5 a6 (3... Nf6 4. O-O) *`;

function tokenizePgn(pgn) {
  const tokens = [];
  let i = 0;
  while (i < pgn.length) {
    while (i < pgn.length && /\s/.test(pgn[i])) i++;
    if (i >= pgn.length) break;
    const ch = pgn[i];
    if (ch === "[") {
      const end = pgn.indexOf("]", i);
      const line = pgn.slice(i + 1, end).trim();
      const match = /^([A-Za-z0-9_]+)\s+"((?:[^"\\]|\\.)*)"$/.exec(line);
      if (!match) throw new Error(`bad header: ${line}`);
      tokens.push({
        type: "Header",
        value: {
          tag: match[1],
          value: match[2].replace(/\\"/g, '"').replace(/\\\\/g, "\\"),
        },
      });
      i = end + 1;
    } else if (ch === "(") {
      tokens.push({ type: "ParenOpen" });
      i++;
    } else if (ch === ")") {
      tokens.push({ type: "ParenClose" });
      i++;
    } else if (ch === "{") {
      const end = pgn.indexOf("}", i);
      tokens.push({ type: "Comment", value: pgn.slice(i + 1, end) });
      i = end + 1;
    } else if (ch === "$") {
      let j = i + 1;
      while (j < pgn.length && /[0-9]/.test(pgn[j])) j++;
      tokens.push({ type: "Nag", value: pgn.slice(i, j) });
      i = j;
    } else {
      let j = i;
      while (j < pgn.length && !/[\s(){}[\]]/.test(pgn[j])) j++;
      const word = pgn.slice(i, j);
      i = j;
      if (/^\d+\.(\.\.)?$/.test(word)) continue;
      if (/^(1-0|0-1|1\/2-1\/2|\*)$/.test(word)) {
        tokens.push({ type: "Outcome", value: word });
        continue;
      }
      tokens.push({ type: "San", value: word });
    }
  }
  return tokens;
}

const parsed = parsePgnTokens(tokenizePgn(PGN));
const tsTree = parsed.root;

function cardToStorage(card) {
  const out = {
    due: card.due.toISOString(),
    stability: card.stability,
    difficulty: card.difficulty,
    elapsed_days: card.elapsed_days,
    scheduled_days: card.scheduled_days,
    reps: card.reps,
    lapses: card.lapses,
    state: card.state,
  };
  if (card.last_review !== undefined && card.last_review !== null) {
    out.last_review = card.last_review.toISOString();
  }
  return out;
}

function positionsToStorage(positions) {
  return positions.map((position) => ({
    fen: position.fen,
    answer: position.answer,
    card: cardToStorage(position.card),
  }));
}

function logToStorage(log) {
  return {
    rating: log.rating,
    state: log.state,
    due: log.due.toISOString(),
    stability: log.stability,
    difficulty: log.difficulty,
    elapsed_days: log.elapsed_days,
    last_elapsed_days: log.last_elapsed_days,
    scheduled_days: log.scheduled_days,
    review: log.review.toISOString(),
    fen: log.fen,
  };
}

function deckToStorage(deck) {
  return {
    positions: positionsToStorage(deck.positions),
    logs: deck.logs.map(logToStorage),
  };
}

function cloneCard(card) {
  return {
    ...card,
    due: new Date(card.due.getTime()),
    last_review:
      card.last_review instanceof RealDate ? new Date(card.last_review.getTime()) : undefined,
  };
}

function cloneDeck(deck) {
  return {
    positions: deck.positions.map((position) => ({
      fen: position.fen,
      answer: position.answer,
      card: cloneCard(position.card),
    })),
    logs: deck.logs.map((log) => ({
      ...log,
      due: new Date(log.due.getTime()),
      review: new Date(log.review.getTime()),
    })),
  };
}

// ---------------------------------------------------------------------------
// Build cases: real buildFromTree on the parsed PGN tree.
// ---------------------------------------------------------------------------
setNow(BASE);
const buildCases = [
  { name: "white-mainline", color: "white", start: [] },
  { name: "black-mainline", color: "black", start: [] },
  { name: "white-start-after-e4", color: "white", start: [0] },
  { name: "black-start-after-e4-e5", color: "black", start: [0, 0] },
  { name: "white-start-after-e4-e5-nf3", color: "white", start: [0, 0, 0] },
].map((testCase) => ({
  ...testCase,
  positions: positionsToStorage(
    buildFromTree(tsTree, testCase.color, testCase.start),
  ),
}));

// ---------------------------------------------------------------------------
// Sync case: existing deck has two old cards plus a dropped position; the tree
// is built again at BASE + 5 days so new cards carry that fixed due time.
// ---------------------------------------------------------------------------
setNow(BASE);
const baseWhite = buildFromTree(tsTree, "white", []);
const syncExisting = cloneDeck({
  positions: baseWhite.slice(0, 2),
  logs: [],
});
syncExisting.positions[0].answer = "OLD-ANSWER";
syncExisting.positions[0].card = {
  ...syncExisting.positions[0].card,
  reps: 3,
  due: new Date(RealDate.UTC(2030, 0, 1)),
  state: 2,
  stability: 10,
  difficulty: 5,
  scheduled_days: 10,
  last_review: new Date(RealDate.UTC(2029, 11, 22)),
};
syncExisting.positions.push({
  fen: "gone-position",
  answer: "d4",
  card: createEmptyCard(new Date(RealDate.UTC(2024, 0, 1))),
});
setNow(BASE + 5 * DAY);
const syncResult = syncDeck(syncExisting.positions, tsTree, "white", []);
const syncCase = {
  color: "white",
  start: [],
  at: BASE + 5 * DAY,
  existing: deckToStorage(syncExisting),
  added: syncResult.added,
  removed: syncResult.removed,
  positions: positionsToStorage(syncResult.positions),
};

// ---------------------------------------------------------------------------
// Stats / review times / interval formatting.
// ---------------------------------------------------------------------------
function makeCard(at, overrides = {}) {
  return createEmptyCard(new Date(at), (card) => ({ ...card, ...overrides }));
}

const statsPositions = [
  { fen: "a", answer: "e4", card: makeCard(RealDate.UTC(2024, 0, 1)) },
  {
    fen: "b",
    answer: "e4",
    card: makeCard(RealDate.UTC(2024, 0, 1), {
      reps: 1,
      due: new Date(BASE - 60_000),
    }),
  },
  {
    fen: "c",
    answer: "e4",
    card: makeCard(RealDate.UTC(2024, 0, 1), {
      reps: 2,
      due: new Date(BASE + 120_000),
    }),
  },
  {
    fen: "d",
    answer: "e4",
    card: makeCard(RealDate.UTC(2024, 0, 1), {
      reps: 2,
      due: new Date(BASE + 60_000),
    }),
  },
];
setNow(BASE);
const statsResult = getStats(statsPositions);
const statsCase = {
  at: BASE,
  positions: positionsToStorage(statsPositions),
  expected: {
    unseen: statsResult.unseen,
    due: statsResult.due,
    practiced: statsResult.practiced,
    total: statsResult.total,
    nextDue: statsResult.nextDue ? statsResult.nextDue.getTime() : null,
  },
};

const emptyCard = createEmptyCard(new Date(BASE));
const reviewTimes = getNextReviewTimes(emptyCard);
const reviewTimesCase = {
  at: BASE,
  card: cardToStorage(emptyCard),
  expected: {
    again: reviewTimes[1].getTime(),
    hard: reviewTimes[2].getTime(),
    good: reviewTimes[3].getTime(),
    easy: reviewTimes[4].getTime(),
  },
};

const intervalCases = [
  [10_000, "< 1m"],
  [5 * MIN, "5m"],
  [3 * HOUR, "3h"],
  [5 * DAY, "5d"],
  [60 * DAY, "2mo"],
].map(([offset, expected]) => {
  setNow(BASE);
  const actual = formatReviewInterval(new Date(BASE + offset));
  if (actual !== expected) {
    throw new Error(`formatReviewInterval mismatch for ${offset}: ${actual} !== ${expected}`);
  }
  return { at: BASE, due: BASE + offset, expected };
});

// ---------------------------------------------------------------------------
// Session simulations: drive the real opening.ts deck functions in the exact
// order PracticePanel.tsx / Board.tsx call them. The phase/state/stats wiring
// lives inside React hooks in TS, so this script mirrors those small
// transitions and records expected `PracticeState`/stats/deck snapshots.
// ---------------------------------------------------------------------------
function emptyStats(mode) {
  return {
    mode,
    remainingPositions: [],
    correct: 0,
    incorrect: 0,
    streak: 0,
    bestStreak: 0,
  };
}

function stateObject(phase, fields = {}) {
  const state = { phase };
  for (const [key, value] of Object.entries(fields)) {
    if (value !== undefined) state[key] = value;
  }
  return state;
}

function simulateSession(mode, events) {
  setNow(BASE);
  let deck = {
    positions: buildFromTree(tsTree, "white", []),
    logs: [],
  };
  const initialDeck = deckToStorage(deck);
  let stats = emptyStats(mode);
  let state = stateObject("idle");
  let practicePath = null;
  let cardStartTime = 0;
  let selectedIndex = null;
  const steps = [];

  const setDeck = (updater) => {
    deck = typeof updater === "function" ? updater(deck) : updater;
  };

  function selectCard(at) {
    setNow(at);
    if (deck.positions.length === 0) return null;
    if (stats.mode === "full") {
      if (stats.remainingPositions.length === 0) return null;
      const index = stats.remainingPositions[0];
      if (deck.positions[index] === undefined) return null;
      return index;
    }
    const card = getCardForReview(deck.positions);
    if (!card) return null;
    return deck.positions.findIndex((position) => position === card);
  }

  function newPractice(at, overrides = {}) {
    const modeToUse = overrides.mode ?? stats.mode;
    const remaining = overrides.remainingPositions ?? stats.remainingPositions;
    if (deck.positions.length === 0) return;
    let cardIndex = null;
    if (modeToUse === "full") {
      if (remaining.length > 0) {
        const index = remaining[0];
        if (deck.positions[index] !== undefined) cardIndex = index;
      }
    } else {
      setNow(at);
      const card = getCardForReview(deck.positions);
      if (card) cardIndex = deck.positions.findIndex((position) => position === card);
    }
    if (cardIndex === null) {
      state = stateObject("idle");
      practicePath = null;
      selectedIndex = null;
      return;
    }
    const card = deck.positions[cardIndex];
    practicePath = findFen(card.fen, tsTree);
    cardStartTime = at;
    selectedIndex = cardIndex;
    state = stateObject("waiting", { currentFen: card.fen });
  }

  function recordAnswer() {
    const prevStreak = stats.streak;
    stats = {
      ...stats,
      correct: stats.correct + 1,
      streak: prevStreak + 1,
      bestStreak: Math.max(stats.bestStreak, prevStreak + 1),
    };
  }

  for (const event of events) {
    const at = event.at;
    setNow(at);
    const action = event.action;
    if (action === "start") {
      stats = emptyStats(event.mode ?? mode);
      stats.remainingPositions =
        stats.mode === "full" ? deck.positions.map((_, index) => index) : [];
      newPractice(at, {
        mode: stats.mode,
        remainingPositions: stats.remainingPositions,
      });
    } else if (action === "answer_correct") {
      if (selectedIndex === null) throw new Error("answer_correct without a selected card");
      const card = deck.positions[selectedIndex];
      state = stateObject("correct", {
        currentFen: card.fen,
        answer: card.answer,
        positionIndex: selectedIndex,
        timeTaken: at - cardStartTime,
      });
    } else if (action === "rate") {
      if (selectedIndex === null || state.phase !== "correct") {
        throw new Error("rate without a correct card");
      }
      const card = deck.positions[selectedIndex];
      updateCardPerformance(setDeck, selectedIndex, card.card, event.grade);
      recordAnswer();
      newPractice(at, {
        mode: stats.mode,
        remainingPositions: stats.remainingPositions,
      });
    } else if (action === "auto_advance") {
      if (state.phase !== "correct") throw new Error("auto_advance without correct phase");
      if (stats.mode === "full") {
        const remainingPositions = stats.remainingPositions.slice(1);
        stats = {
          ...stats,
          remainingPositions,
          correct: stats.correct + 1,
          streak: stats.streak + 1,
          bestStreak: Math.max(stats.bestStreak, stats.streak + 1),
        };
        newPractice(at, { remainingPositions, mode: "full" });
      } else {
        const autoDifficulty = event.autoDifficulty ?? "none";
        if (autoDifficulty !== "none") {
          const card = deck.positions[selectedIndex];
          updateCardPerformance(
            setDeck,
            selectedIndex,
            card.card,
            Number(autoDifficulty),
          );
          recordAnswer();
          newPractice(at, {
            mode: stats.mode,
            remainingPositions: stats.remainingPositions,
          });
        }
      }
    } else if (action === "answer_incorrect") {
      if (selectedIndex === null) throw new Error("answer_incorrect without a selected card");
      const card = deck.positions[selectedIndex];
      const timeTaken = at - cardStartTime;
      if (stats.mode !== "full") {
        updateCardPerformance(setDeck, selectedIndex, card.card, 1);
      }
      state = stateObject("incorrect", {
        currentFen: card.fen,
        answer: card.answer,
        playedMove: event.playedMove ?? "wrong",
        positionIndex: selectedIndex,
        timeTaken,
      });
      stats = {
        ...stats,
        incorrect: stats.incorrect + 1,
        streak: 0,
      };
    } else if (action === "skip") {
      if (stats.mode === "full" && stats.remainingPositions.length > 0) {
        const remainingPositions = stats.remainingPositions.slice(1);
        stats = { ...stats, remainingPositions };
        newPractice(at, { remainingPositions });
      } else {
        newPractice(at);
      }
    } else if (action === "reset_to_idle") {
      state = stateObject("idle");
      practicePath = null;
      stats = emptyStats("anki");
      selectedIndex = null;
    } else {
      throw new Error(`unknown action ${action}`);
    }

    const selected =
      selectedIndex !== null && deck.positions[selectedIndex]
        ? {
            fen: deck.positions[selectedIndex].fen,
            answer: deck.positions[selectedIndex].answer,
          }
        : null;
    steps.push({
      at,
      action,
      ...(event.grade !== undefined ? { grade: event.grade } : {}),
      ...(event.autoDifficulty !== undefined
        ? { autoDifficulty: event.autoDifficulty }
        : {}),
      ...(event.playedMove !== undefined ? { playedMove: event.playedMove } : {}),
      expected: {
        selected,
        state,
        stats,
        practicePath,
        deck: deckToStorage(deck),
      },
    });
  }

  return {
    initialDeck,
    steps,
  };
}

const ankiEvents = [
  { at: BASE, action: "start", mode: "anki" },
  { at: BASE + 1000, action: "answer_correct" },
  { at: BASE + 1000, action: "rate", grade: 3 },
  { at: BASE + 10 * MIN, action: "answer_correct" },
  { at: BASE + 10 * MIN, action: "rate", grade: 2 },
  { at: BASE + DAY + 10 * MIN, action: "answer_correct" },
  { at: BASE + DAY + 10 * MIN, action: "rate", grade: 4 },
  { at: BASE + 2 * DAY, action: "answer_incorrect" },
  { at: BASE + 2 * DAY + 500, action: "skip" },
  { at: BASE + 3 * DAY, action: "answer_correct" },
  { at: BASE + 3 * DAY, action: "auto_advance", autoDifficulty: "2" },
  { at: BASE + 4 * DAY, action: "reset_to_idle" },
];
const fullEvents = [
  { at: BASE, action: "start", mode: "full" },
  { at: BASE + 1000, action: "answer_correct" },
  { at: BASE + 1300, action: "auto_advance" },
  { at: BASE + 5000, action: "answer_incorrect" },
  { at: BASE + 6000, action: "skip" },
  { at: BASE + 7000, action: "answer_correct" },
  { at: BASE + 7300, action: "auto_advance" },
  { at: BASE + 8000, action: "skip" },
];
const ankiSession = simulateSession("anki", ankiEvents);
const fullSession = simulateSession("full", fullEvents);

// ---------------------------------------------------------------------------
// nextPosition cases on the same parsed tree.
// ---------------------------------------------------------------------------
const nextPositionCases = [
  { name: "mainline", position: [], practicePath: null },
  { name: "drill-branch", position: [], practicePath: [1] },
  { name: "practice-boundary", position: [1], practicePath: [1] },
  { name: "stale-position", position: [4], practicePath: null },
].map((testCase) => {
  const result = nextPosition({
    root: tsTree,
    position: testCase.position,
    practicePath: testCase.practicePath,
  });
  return {
    ...testCase,
    expected: {
      position: result.position,
      ...(result.sound !== undefined ? { sound: result.sound } : {}),
    },
  };
});

const fixture = {
  source: "ts-fsrs@3.5.1 + src/components/files/opening.ts",
  pgn: PGN,
  base: BASE,
  buildCases,
  syncCase,
  statsCase,
  reviewTimesCase,
  intervalCases,
  ankiSession,
  fullSession,
  nextPositionCases,
};

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, "practice.json");
writeFileSync(out, `${JSON.stringify(fixture, null, 2)}\n`);
console.log(`Wrote ${out}`);
