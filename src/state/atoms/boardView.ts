import { atom } from "jotai";
import { atomFamily, atomWithDefault, atomWithStorage } from "jotai/utils";
import { tabValue } from "./tabScoped";
import { defaultPanelTabAtom } from "./preferences/app";

// CP / WDL

export const reportTypeAtom = atom<"CP" | "WDL">("CP");

export const scoreTypeFamily = atomFamily((_engine: string) => atom<"cp" | "wdl">("cp"));

// Per tab settings

export const boardEditingFamily = atomFamily((_tab: string) => atom(false));
export const currentBoardEditingAtom = tabValue(boardEditingFamily);

const threatFamily = atomFamily((_tab: string) => atom(false));
export const currentThreatAtom = tabValue(threatFamily);

const evalOpenFamily = atomFamily((_tab: string) => atom(true));
export const currentEvalOpenAtom = tabValue(evalOpenFamily);

const evalBarDisplayFamily = atomFamily((_tab: string) => atom<"cp" | "wdl">("cp"));
export const currentEvalBarDisplayAtom = tabValue(evalBarDisplayFamily);

// A board shows the tab chosen in Settings until another one is picked (repertoires open
// on "practice")
export const tabFamily = atomFamily((_tab: string) =>
    atomWithDefault<string>((get) => get(defaultPanelTabAtom)),
);
export const currentTabSelectedAtom = tabValue(tabFamily);

const reportModalOpenFamily = atomFamily((_tab: string) => atom(false));
export const currentReportModalOpenAtom = tabValue(reportModalOpenFamily);

const analysisTabFamily = atomFamily((_tab: string) => atom("engines"));
export const currentAnalysisTabAtom = tabValue(analysisTabFamily);

const expandedEnginesFamily = atomFamily((_tab: string) => atom<string[] | undefined>(undefined));
export const currentExpandedEnginesAtom = tabValue(expandedEnginesFamily);

export const currentDetachedEngineAtom = atomWithStorage<string | null>("detached-engine", null);
