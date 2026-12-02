import { atom } from "jotai";
import { atomFamily, atomWithStorage } from "jotai/utils";
import type { SyncStorage } from "jotai/vanilla/utils/atomWithStorage";
import type { ReviewLog } from "ts-fsrs";
import { z } from "zod";
import { type Position, positionSchema } from "@/components/files/opening";
import { createZodStorage } from "../utils";
import { tabValue } from "./tabScoped";

export const coverageMinGamesAtom = atomWithStorage<number>("coverage-min-games", 50);

const reviewLogSchema = z
    .object({
        fen: z.string(),
    })
    .passthrough();

const practiceDataSchema = z.object({
    positions: positionSchema.array(),
    logs: reviewLogSchema.array(),
});

export type PracticeData = {
    positions: Position[];
    logs: (ReviewLog & { fen: string })[];
};

export const deckAtomFamily = atomFamily(
    ({ file, game }: { file: string; game: number }) =>
        atomWithStorage<PracticeData>(
            `deck-${file}-${game}`,
            {
                positions: [],
                logs: [],
            },
            // SAFETY: schema validates outer shape only; Card/ReviewLog internals are not zod-modeled
            createZodStorage(
                practiceDataSchema,
                localStorage,
            ) as unknown as SyncStorage<PracticeData>, // TODO: fix types
        ),

    (a, b) => a.file === b.file && a.game === b.game,
);

export type PracticePhase =
    | "idle" // Not practicing
    | "waiting" // Waiting for user to make a move
    | "correct" // Move was correct, waiting for quality rating
    | "incorrect"; // Move was incorrect, showing feedback

export type PracticeState = {
    phase: PracticePhase;
    currentFen?: string;
    answer?: string;
    playedMove?: string;
    timeTaken?: number;
    positionIndex?: number;
};

export const practiceStateFamily = atomFamily((_tab: string) =>
    atom<PracticeState>({ phase: "idle" }),
);
export const practiceStateAtom = tabValue(practiceStateFamily);

export type PracticeSessionStats = {
    mode: "anki" | "full";
    remainingPositions: number[];
    correct: number;
    incorrect: number;
    streak: number;
    bestStreak: number;
};

const practiceSessionStatsFamily = atomFamily((_tab: string) =>
    atom<PracticeSessionStats>({
        mode: "anki",
        remainingPositions: [],
        correct: 0,
        incorrect: 0,
        streak: 0,
        bestStreak: 0,
    }),
);
export const practiceSessionStatsAtom = tabValue(practiceSessionStatsFamily);

export const practiceAutoDifficultyAtom = atomWithStorage<"none" | "1" | "2" | "3" | "4">(
    "practice-auto-difficulty",
    "none",
);

const practiceCardStartTimeFamily = atomFamily((_tab: string) => atom<number>(0));
export const practiceCardStartTimeAtom = tabValue(practiceCardStartTimeFamily);

const practiceTabFamily = atomFamily((_tab: string) => atom("train"));
export const currentPracticeTabAtom = tabValue(practiceTabFamily);
