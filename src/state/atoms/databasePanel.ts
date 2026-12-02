import { atom } from "jotai";
import { atomFamily, atomWithStorage } from "jotai/utils";
import type { DatabaseGameQuery } from "@/application/databases/types";
import {
    type LichessGamesOptions,
    lichessGamesOptionsSchema,
    type MasterGamesOptions,
    masterOptionsSchema,
} from "@/utils/lichess/explorer";
import { createZodStorage } from "../utils";
import { tabValue } from "./tabScoped";

export type LocalOptions = Omit<DatabaseGameQuery, "options"> & {
    path: string | null;
};

export const lichessOptionsAtom = atomWithStorage<LichessGamesOptions>(
    "lichess-all-options",
    {
        ratings: [1000, 1200, 1400, 1600, 1800, 2000, 2200, 2500],
        speeds: ["bullet", "blitz", "rapid", "classical", "correspondence"],
        color: "white",
    },
    createZodStorage(lichessGamesOptionsSchema, localStorage),
    {
        getOnInit: true,
    },
);

export const masterOptionsAtom = atomWithStorage<MasterGamesOptions>(
    "lichess-master-options",
    {},
    createZodStorage(masterOptionsSchema, localStorage),
    {
        getOnInit: true,
    },
);

const localOptionsFamily = atomFamily((_tab: string) => atom<Omit<LocalOptions, "path">>({}));
export const currentLocalOptionsAtom = tabValue(localOptionsFamily);

const dbTypeFamily = atomFamily((_tab: string) =>
    atom<"local" | "lch_all" | "lch_master">("local"),
);
export const currentDbTypeAtom = tabValue(dbTypeFamily);

const dbTabFamily = atomFamily((_tab: string) => atom("stats"));
export const currentDbTabAtom = tabValue(dbTabFamily);
