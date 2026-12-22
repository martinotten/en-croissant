import { atomWithStorage } from "jotai/utils";
import { z } from "zod";
import { createZodStorage } from "../../utils";

export const BOARD_IMAGES_2D: readonly string[] = [
    "blue.png",
    "blue2.jpg",
    "blue3.jpg",
    "blue4.svg",
    "blue-marble.jpg",
    "canvas2.jpg",
    "wood.jpg",
    "wood2.jpg",
    "wood3.jpg",
    "wood4.jpg",
    "maple.jpg",
    "maple2.jpg",
    "leather.jpg",
    "green.png",
    "brown.png",
    "pink-pyramid.png",
    "marble.jpg",
    "green-plastic.png",
    "grey.jpg",
    "metal.jpg",
    "olive.jpg",
    "newspaper.svg",
    "purple.png",
    "purple-diag.png",
    "ic.png",
    "horsey.jpg",
    "gray.svg",
];

export const PIECE_SETS_2D = [
    { label: "Alpha", value: "alpha" },
    { label: "Anarcandy", value: "anarcandy" },
    { label: "California", value: "california" },
    { label: "Cardinal", value: "cardinal" },
    { label: "Cburnett", value: "cburnett" },
    { label: "Chess7", value: "chess7" },
    { label: "Chessnut", value: "chessnut" },
    { label: "Companion", value: "companion" },
    { label: "Disguised", value: "disguised" },
    { label: "Dubrovny", value: "dubrovny" },
    { label: "Fantasy", value: "fantasy" },
    { label: "Fresca", value: "fresca" },
    { label: "Gioco", value: "gioco" },
    { label: "Governor", value: "governor" },
    { label: "Horsey", value: "horsey" },
    { label: "ICpieces", value: "icpieces" },
    { label: "Kiwen Suwi", value: "kiwen-suwi" },
    { label: "Kosal", value: "kosal" },
    { label: "Leipzig", value: "leipzig" },
    { label: "Letter", value: "letter" },
    { label: "Libra", value: "libra" },
    { label: "Maestro", value: "maestro" },
    { label: "Merida", value: "merida" },
    { label: "Pirouetti", value: "pirouetti" },
    { label: "Pixel", value: "pixel" },
    { label: "Reillycraig", value: "reillycraig" },
    { label: "Riohacha", value: "riohacha" },
    { label: "Shapes", value: "shapes" },
    { label: "Spatial", value: "spatial" },
    { label: "Staunty", value: "staunty" },
    { label: "Tatiana", value: "tatiana" },
] as const;

export const DEFAULT_PIECE_SET = "staunty";
export const DEFAULT_BOARD_IMAGE = "gray.svg";

const pieceSetNames = new Set<string>(PIECE_SETS_2D.map((pieceSet) => pieceSet.value));
const boardImageNames = new Set(BOARD_IMAGES_2D);

// Removed 3D piece/board names (and any other stale values) resolve to the
// default 2D preference instead of pointing at assets that are no longer shipped.
const pieceSetSchema = z
    .string()
    .transform((value) => (pieceSetNames.has(value) ? value : DEFAULT_PIECE_SET));
const boardImageSchema = z
    .string()
    .transform((value) => (boardImageNames.has(value) ? value : DEFAULT_BOARD_IMAGE));

export const moveMethodAtom = atomWithStorage<"drag" | "select" | "both">("move-method", "both");
export const pieceAnimationAtom = atomWithStorage<"none" | "fast" | "normal" | "slow">(
    "piece-animation",
    "normal",
);
export const moveInputAtom = atomWithStorage<boolean>("move-input", false);
export const showDestsAtom = atomWithStorage<boolean>("show-dests", true);
export const moveHighlightAtom = atomWithStorage<boolean>("move-highlight", true);
export const snapArrowsAtom = atomWithStorage<boolean>("snap-dests", true);
export const showArrowsAtom = atomWithStorage<boolean>("show-arrows", true);
export const showConsecutiveArrowsAtom = atomWithStorage<boolean>("show-consecutive-arrows", false);
export const showVariationArrowsAtom = atomWithStorage<boolean>("show-variation-arrows", false);
export const eraseDrawablesOnClickAtom = atomWithStorage<boolean>(
    "erase-drawables-on-click",
    false,
);
export const autoPromoteAtom = atomWithStorage<boolean>("auto-promote", true);
export const enableBoardScrollAtom = atomWithStorage<boolean>("board-scroll", true);
export const materialDisplayAtom = atomWithStorage<"diff" | "all" | "none">(
    "material-display",
    "diff",
);
export const forcedEnPassantAtom = atomWithStorage<boolean>("forced-ep", false);
export const showCoordinatesAtom = atomWithStorage<"no" | "edge" | "all">(
    "show-coordinates-v2",
    "no",
    undefined,
    { getOnInit: true },
);
export const pieceSetAtom = atomWithStorage<string>(
    "piece-set",
    DEFAULT_PIECE_SET,
    createZodStorage(pieceSetSchema, localStorage),
);
export const boardImageAtom = atomWithStorage<string>(
    "board-image",
    DEFAULT_BOARD_IMAGE,
    createZodStorage(boardImageSchema, localStorage),
);
export const previewBoardOnHoverAtom = atomWithStorage<boolean>("preview-board-on-hover", true);
export const flipBoardAfterMoveAtom = atomWithStorage<boolean>("flip-board-after-move", true);
