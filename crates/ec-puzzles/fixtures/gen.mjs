#!/usr/bin/env node
// Generate deterministic ts-fsrs 3.5.1 scheduling fixtures for ec-puzzles.
//
// Run from the repository root (or anywhere):
//   node crates/ec-puzzles/fixtures/gen.mjs
//
// Resolution uses ts-fsrs from the repo's node_modules, then falls back to
// /tmp/opencode/js/node_modules (or NODE_PATH) if needed.

import { writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);

function loadTsFsrs() {
  try {
    return require("ts-fsrs");
  } catch {
    const candidates = [
      process.env.NODE_PATH?.split(":")
        .filter(Boolean)
        .map((p) => join(p, "ts-fsrs")) ?? [],
      ["/tmp/opencode/js/node_modules/ts-fsrs"],
    ].flat();
    for (const candidate of candidates) {
      try {
        return require(candidate);
      } catch {
        // Try the next candidate.
      }
    }
    throw new Error("ts-fsrs not found; install dependencies or set NODE_PATH");
  }
}

const { createEmptyCard, fsrs, generatorParameters, default_w } = loadTsFsrs();
const params = generatorParameters({ enable_fuzz: true });
const scheduler = fsrs(params);

const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const BASE = Date.UTC(2026, 0, 15, 12, 0, 0, 0);

function cardJson(card) {
  return {
    due: card.due.getTime(),
    stability: card.stability,
    difficulty: card.difficulty,
    elapsed_days: card.elapsed_days,
    scheduled_days: card.scheduled_days,
    reps: card.reps,
    lapses: card.lapses,
    state: card.state,
    last_review: card.last_review ? card.last_review.getTime() : null,
  };
}

function logJson(log) {
  return {
    rating: log.rating,
    state: log.state,
    due: log.due.getTime(),
    stability: log.stability,
    difficulty: log.difficulty,
    elapsed_days: log.elapsed_days,
    last_elapsed_days: log.last_elapsed_days,
    scheduled_days: log.scheduled_days,
    review: log.review.getTime(),
  };
}

const CASES = [
  {
    name: "mixed-grades-through-learning-and-review",
    created: BASE,
    steps: [
      [BASE, "Good"],
      [BASE + 15 * MIN, "Good"],
      [BASE + 2 * DAY + 3 * HOUR, "Hard"],
      [BASE + 12 * DAY, "Again"],
      [BASE + 12 * DAY + 2 * HOUR, "Good"],
      [BASE + 40 * DAY + 5 * MIN, "Easy"],
      [BASE + 400 * DAY, "Hard"],
      [BASE + 800 * DAY + 13 * HOUR, "Again"],
      [BASE + 800 * DAY + 14 * HOUR, "Hard"],
    ],
  },
  {
    name: "easy-first-with-relearning",
    created: BASE + 5 * HOUR,
    steps: [
      [BASE + 5 * HOUR, "Easy"],
      [BASE + 8 * DAY + 6 * HOUR, "Good"],
      [BASE + 8 * DAY + 7 * HOUR, "Again"],
      [BASE + 9 * DAY, "Again"],
      [BASE + 10 * DAY, "Hard"],
      [BASE + 15 * DAY, "Good"],
      [BASE + 35 * DAY, "Easy"],
      [BASE + 120 * DAY + 30 * MIN, "Good"],
    ],
  },
  {
    name: "hard-first-fuzz-and-relearning",
    created: BASE + 10 * DAY + 123456,
    steps: [
      [BASE + 10 * DAY + 123456, "Hard"],
      [BASE + 10 * DAY + 123456 + 5 * MIN, "Again"],
      [BASE + 10 * DAY + 123456 + 10 * MIN, "Good"],
      [BASE + 21 * DAY + 123456, "Again"],
      [BASE + 21 * DAY + 123456 + 5 * MIN, "Good"],
      [BASE + 70 * DAY + 654321, "Good"],
      [BASE + 250 * DAY + 654321, "Hard"],
      [BASE + 600 * DAY + 654321, "Again"],
    ],
  },
];

function generateCase(testCase) {
  const created = testCase.created;
  let card = createEmptyCard(new Date(created));
  const steps = [];

  const gradeNumbers = { Again: 1, Hard: 2, Good: 3, Easy: 4 };
  for (const [at, gradeName] of testCase.steps) {
    const now = new Date(at);
    const recordLog = scheduler.repeat(card, now);
    const chosen = recordLog[gradeNumbers[gradeName]];
    const options = {};
    for (const grade of ["Again", "Hard", "Good", "Easy"]) {
      options[grade.toLowerCase()] = cardJson(recordLog[gradeNumbers[grade]].card);
    }
    steps.push({
      at,
      grade: gradeName,
      result: cardJson(chosen.card),
      log: logJson(chosen.log),
      options,
    });
    card = chosen.card;
  }

  return {
    name: testCase.name,
    created,
    initial: cardJson(createEmptyCard(new Date(created))),
    steps,
  };
}

const fixture = {
  source: "ts-fsrs@3.5.1",
  params: {
    request_retention: params.request_retention,
    maximum_interval: params.maximum_interval,
    w: params.w ?? default_w,
    enable_fuzz: params.enable_fuzz,
  },
  cases: CASES.map(generateCase),
};

const here = dirname(fileURLToPath(import.meta.url));
const out = join(here, "fsrs.json");
writeFileSync(out, `${JSON.stringify(fixture, null, 2)}\n`);
console.log(`Wrote ${out}`);
