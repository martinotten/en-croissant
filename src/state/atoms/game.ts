import { atom } from "jotai";
import { atomFamily, atomWithStorage } from "jotai/utils";
import { INITIAL_GAME_PHASE, type GamePhase } from "@/application/game/lifecycle";
import { ms, type TimeControlField } from "@/domain/time/timeControl";
import type { TimeType } from "@/components/common/TimeInput";
import type { GoMode } from "@/adapters/tauri/engineTypes";
import type { EngineSettings, LocalEngine } from "@/utils/engines";
import { tabValue } from "./tabScoped";

export type GameInputColor = "white" | "random" | "black";

export const gameInputColorAtom = atomWithStorage<GameInputColor>("game-input-color", "white");

export type OpponentSettings =
    | {
          type: "human";
          timeControl?: TimeControlField;
          name?: string;
          timeUnit?: TimeType;
          incrementUnit?: TimeType;
      }
    | {
          type: "engine";
          timeControl?: TimeControlField;
          engine: LocalEngine | null;
          go: GoMode;
          engineSettings?: EngineSettings;
          timeUnit?: TimeType;
          incrementUnit?: TimeType;
      };

export const DEFAULT_TIME_CONTROL: TimeControlField = {
    milliseconds: ms(180_000),
    increment: ms(2_000),
};

const defaultPlayerSettings: OpponentSettings = {
    type: "human",
    name: "Player",
    timeControl: DEFAULT_TIME_CONTROL,
    timeUnit: "m",
    incrementUnit: "s",
};
export const gamePlayer1SettingsAtom = atomWithStorage<OpponentSettings>(
    "game-player1-settings",
    defaultPlayerSettings,
);

export const gamePlayer2SettingsAtom = atomWithStorage<OpponentSettings>(
    "game-player2-settings",
    defaultPlayerSettings,
);

export const gameSameTimeControlAtom = atomWithStorage<boolean>("game-same-time-control", true);

export const gameOpeningBookPathAtom = atomWithStorage<string | null>(
    "game-opening-book-path",
    null,
);

export const gameOpeningBookEnabledAtom = atomWithStorage<boolean>(
    "game-opening-book-enabled",
    false,
);

export const gameOpeningBookMaxPlyAtom = atomWithStorage<number>("game-opening-book-max-ply", 40);

const gameStateFamily = atomFamily((_tab: string) => atom<GamePhase>(INITIAL_GAME_PHASE));
export const currentGameStateAtom = tabValue(gameStateFamily);

const playersFamily = atomFamily((_tab: string) =>
    atom<{
        white: OpponentSettings;
        black: OpponentSettings;
    }>({ white: {} as OpponentSettings, black: {} as OpponentSettings }),
);
export const currentPlayersAtom = tabValue(playersFamily);

const gameIdFamily = atomFamily((_tab: string) => atom<string | null>(null));
export const currentGameIdAtom = tabValue(gameIdFamily);
