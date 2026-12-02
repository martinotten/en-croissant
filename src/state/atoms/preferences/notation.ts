import { atomWithStorage } from "jotai/utils";

export const tableViewAtom = atomWithStorage<boolean>("table-view", false);

export const fontSizeAtom = atomWithStorage(
    "font-size",
    Number.parseInt(document.documentElement.style.fontSize) || 100,
);

export const moveNotationTypeAtom = atomWithStorage<"letters" | "symbols" | "lan">(
    "letters",
    "symbols",
);
export const spellCheckAtom = atomWithStorage<boolean>("spell-check", false);
