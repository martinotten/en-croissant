import { atom } from "jotai";
import { atomFamily, atomWithStorage, createJSONStorage } from "jotai/utils";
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
// Phase 2 renamed TimeControlField.seconds → .milliseconds (the same ms value).
// Settings persisted before that rename carry `seconds`; carry them over on
// read so startGame never sends a missing initialTime (serde rejects it).
function migrateOpponentSettings(settings: OpponentSettings): OpponentSettings {
    const tc = settings.timeControl as
        | (Partial<TimeControlField> & { seconds?: number })
        | undefined;
    if (!tc || tc.milliseconds !== undefined || typeof tc.seconds !== "number") return settings;
    const { seconds, ...rest } = tc;
    return { ...settings, timeControl: { ...rest, milliseconds: ms(seconds) } };
}

const playerSettingsStorage = createJSONStorage<OpponentSettings>(() => localStorage);
const migratedPlayerSettingsStorage: typeof playerSettingsStorage = {
    ...playerSettingsStorage,
    getItem: (key, initialValue) =>
        migrateOpponentSettings(playerSettingsStorage.getItem(key, initialValue)),
};

export const gamePlayer1SettingsAtom = atomWithStorage<OpponentSettings>(
    "game-player1-settings",
    defaultPlayerSettings,
    migratedPlayerSettingsStorage,
);

export const gamePlayer2SettingsAtom = atomWithStorage<OpponentSettings>(
    "game-player2-settings",
    defaultPlayerSettings,
    migratedPlayerSettingsStorage,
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

// The families are the captured-id level: callers that hold a tab id (e.g.
// startGame's render-captured `activeTab`, S-14) write through these; the
// `tabValue` wrappers below stay for write-time callers that resolve
// `currentTabAtom` at write time.
export const gameStateFamily = atomFamily((_tab: string) => atom<GamePhase>(INITIAL_GAME_PHASE));
export const currentGameStateAtom = tabValue(gameStateFamily);

export const playersFamily = atomFamily((_tab: string) =>
    atom<{
        white: OpponentSettings;
        black: OpponentSettings;
    }>({ white: {} as OpponentSettings, black: {} as OpponentSettings }),
);
export const currentPlayersAtom = tabValue(playersFamily);

export const gameIdFamily = atomFamily((_tab: string) => atom<string | null>(null));
export const currentGameIdAtom = tabValue(gameIdFamily);
