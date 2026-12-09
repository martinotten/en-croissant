import { match } from "ts-pattern";
import { sideToMoveFromFen } from "@/domain/chess/position";
import type { GameHeaders } from "@/domain/game/headers";
import {
    parseFirstTimeControl,
    parseTimeControl,
    toSeconds,
    type Milliseconds,
    type Seconds,
    type TimeControlField,
} from "@/domain/time/timeControl";
import type { TreeNode } from "@/domain/tree/node";
import { getNodeAtPath } from "@/domain/tree/path";

function calculateProgress(
    root: TreeNode,
    timeControl: TimeControlField[] | null,
    clock: Seconds | null,
    tc: TimeControlField | null,
) {
    if (!clock) {
        return 0;
    }
    if (tc) {
        return tc.milliseconds > 0 ? clock / toSeconds(tc.milliseconds) : 0;
    }
    if (timeControl?.length) {
        return timeControl[0].milliseconds > 0 ? clock / toSeconds(timeControl[0].milliseconds) : 0;
    }
    if (root.children.length > 0 && root.children[0].clock) {
        return clock / root.children[0].clock;
    }
    return 0;
}

type ClockInfo = {
    progress: number;
    value: Seconds | undefined;
};

// C-9: NaN means "no clock" everywhere else in the lattice (`!clock`); make
// the contract explicit so it can never render as "NaN:NaN".
function finiteSeconds(seconds: Seconds | undefined): Seconds | undefined {
    return seconds !== undefined && Number.isFinite(seconds) ? seconds : undefined;
}

export function getClockInfo({
    headers,
    root,
    currentClock,
    fen,
    position,
    whiteTime,
    blackTime,
}: {
    headers: GameHeaders;
    root: TreeNode;
    currentClock: Seconds | undefined;
    fen: string;
    position: number[];
    whiteTime?: Milliseconds;
    blackTime?: Milliseconds;
}): {
    white: ClockInfo;
    black: ClockInfo;
} {
    const timeControl = headers.time_control ? parseTimeControl(headers.time_control) : null;

    let whiteTc: TimeControlField | null = null;
    let blackTc: TimeControlField | null = null;

    if (headers.white_time_control) {
        whiteTc = parseFirstTimeControl(headers.white_time_control) ?? null;
    } else if (timeControl) {
        whiteTc = timeControl[0];
    }
    if (headers.black_time_control) {
        blackTc = parseFirstTimeControl(headers.black_time_control) ?? null;
    } else if (timeControl) {
        blackTc = timeControl[0];
    }

    // The side to move comes from the node's FEN through the shared domain
    // derivation — the same answer the eval chart's move labels give for the
    // same node (C-1/T-5: the two readers may not disagree). The caller's
    // live inputs stay authoritative for what they drive: the live clocks
    // passed as whiteTime/blackTime override every derived value below.
    let { whiteSeconds, blackSeconds } = match(sideToMoveFromFen(fen))
        .with("white", () => ({
            whiteSeconds: getNodeAtPath(root, position.slice(0, -1))?.clock,
            blackSeconds: currentClock,
        }))
        .with("black", () => ({
            whiteSeconds: currentClock,
            blackSeconds: getNodeAtPath(root, position.slice(0, -1))?.clock,
        }))
        .otherwise(() => {
            return {
                whiteSeconds: undefined as Seconds | undefined,
                blackSeconds: undefined as Seconds | undefined,
            };
        });
    if (position.length <= 1 && timeControl) {
        if (timeControl.length > 0) {
            const seconds = toSeconds(timeControl[0].milliseconds);
            if (whiteSeconds === undefined) {
                whiteSeconds = seconds;
            }
            if (blackSeconds === undefined) {
                blackSeconds = seconds;
            }
        }
    }
    if (whiteTime !== undefined) {
        whiteSeconds = toSeconds(whiteTime);
    }
    if (blackTime !== undefined) {
        blackSeconds = toSeconds(blackTime);
    }

    return {
        white: {
            value: finiteSeconds(whiteSeconds),
            progress: calculateProgress(root, timeControl, whiteSeconds ?? null, whiteTc),
        },
        black: {
            value: finiteSeconds(blackSeconds),
            progress: calculateProgress(root, timeControl, blackSeconds ?? null, blackTc),
        },
    };
}
