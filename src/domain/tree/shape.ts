type BoardFile = "a" | "b" | "c" | "d" | "e" | "f" | "g" | "h";
type BoardRank = "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8";

/** Includes Chessground's legacy sentinel square used by persisted shapes. */
export type BoardKey = "a0" | `${BoardFile}${BoardRank}`;

export interface BoardShape {
    orig: BoardKey;
    dest?: BoardKey;
    brush?: string;
    modifiers?: {
        lineWidth?: number;
        hilite?: string;
    };
    piece?: {
        role: "pawn" | "knight" | "bishop" | "rook" | "queen" | "king";
        color: "white" | "black";
        scale?: number;
    };
    customSvg?: {
        html: string;
        center?: "orig" | "dest" | "label";
    };
    label?: {
        text: string;
        fill?: string;
    };
    below?: boolean;
}
