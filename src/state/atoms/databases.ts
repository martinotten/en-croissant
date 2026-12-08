import { atom } from "jotai";
import { atomWithStorage, createJSONStorage, unwrap } from "jotai/utils";
import { createTauriDatabaseAdapter } from "@/adapters/tauri/databases";

const databaseAdapter = createTauriDatabaseAdapter();

export const storedReferenceDbAtom = atomWithStorage<string | null>("reference-database", null);

export const referenceDbAtom = unwrap(
    atom(async (get) => {
        const path = get(storedReferenceDbAtom);
        if (!path) return null;

        try {
            const info = await databaseAdapter.getDatabaseInfo(path);
            return info.type === "success" ? path : null;
        } catch {
            return null;
        }
    }),
    () => null,
);

export type DatabaseConversionState = {
    inProgress: boolean;
    totalGames: number;
    elapsedSeconds: number;
    targetDatabasePath: string | null;
    targetDatabaseTitle: string | null;
    sourceFileName: string | null;
};

/**
 * Recovery contract for the conversion lifecycle: the Rust import runs inside
 * the command call and only emits progress — there is no job id, checkpoint
 * or reattachment mechanism, so an in-flight job does not survive a reload.
 * A persisted `inProgress` at startup is therefore stale and is reset to
 * idle; the display metadata is kept so the user still sees what was
 * converted. (Invariant S-22, reports/invariant-audit.md.)
 */
export function recoverConversionState(state: DatabaseConversionState): DatabaseConversionState {
    return state.inProgress ? { ...state, inProgress: false } : state;
}

export const databaseConversionStateAtom = atomWithStorage<DatabaseConversionState>(
    "database-conversion-state",
    {
        inProgress: false,
        totalGames: 0,
        elapsedSeconds: 0,
        targetDatabasePath: null,
        targetDatabaseTitle: null,
        sourceFileName: null,
    },
    createJSONStorage(() => sessionStorage),
    // Session storage is the source of truth for the recovery contract:
    // readers (including the startup reset) must see a persisted in-progress
    // flag on their first read, not only after a component subscribes.
    { getOnInit: true },
);
