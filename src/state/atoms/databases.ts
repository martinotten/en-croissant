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
);
