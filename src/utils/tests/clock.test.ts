import { parseUci } from "chessops";
import { expect, test } from "vitest";
import { positionFromFen } from "@/domain/chess/position";
import { ms, parseFirstTimeControl, sec, toSeconds } from "@/domain/time/timeControl";
import { getClockInfo } from "../clock";
import { createNode, defaultTree } from "@/domain/tree/tree";

test("toSeconds is the lattice's single ms→s conversion", () => {
    expect(toSeconds(ms(180_000))).toBe(180);
});

test("parseFirstTimeControl is honest about unparseable controls", () => {
    expect(parseFirstTimeControl("-")).toBeUndefined();
    expect(parseFirstTimeControl("garbage")).toBeUndefined();
});

test("a NaN live clock yields no clock value and no progress", () => {
    const input = clockFixture();
    input.headers.time_control = "600+2";
    const clocks = getClockInfo({ ...input, pos: null, position: [0], whiteTime: ms(Number.NaN) });
    expect(clocks.white).toEqual({ value: undefined, progress: 0 });
    expect(clocks.black).toEqual({ value: 600, progress: 1 });
});

test("an unparseable per-player control falls back to the shared control", () => {
    const input = clockFixture();
    input.headers.time_control = "600+2";
    input.headers.white_time_control = "-";
    const clocks = getClockInfo(input);
    expect(clocks.white).toEqual({ value: 598.2, progress: 598.2 / 600 });
    expect(clocks.black).toEqual({ value: 598.5, progress: 598.5 / 600 });
});

test("a zero shared control with an unparseable per-player control yields no progress", () => {
    const input = clockFixture();
    input.headers.time_control = "0+2";
    input.headers.white_time_control = "-";
    const clocks = getClockInfo(input);
    expect(clocks.white).toEqual({ value: 598.2, progress: 0 });
    expect(clocks.black).toEqual({ value: 598.5, progress: 0 });
});

test("the initial-time fallback only applies at the root", () => {
    const input = clockFixture();
    input.headers.time_control = "600+2";
    const clocks = getClockInfo({ ...input, pos: null });
    expect(clocks.white).toEqual({ value: undefined, progress: 0 });
});

test("the first-child clock fallback tolerates an empty tree", () => {
    const clocks = getClockInfo({
        headers: defaultTree().headers,
        root: defaultTree().root,
        currentClock: undefined,
        pos: null,
        position: [],
        whiteTime: ms(60_000),
    });
    expect(clocks.white).toEqual({ value: 60, progress: 0 });
});

test("a game without any time control leaves the clocks unknown", () => {
    const clocks = getClockInfo({
        headers: defaultTree().headers,
        root: defaultTree().root,
        currentClock: undefined,
        pos: null,
        position: [],
    });
    expect(clocks.white).toEqual({ value: undefined, progress: 0 });
});

test("a deep position reads the opponent clock from its true parent", () => {
    const tree = defaultTree();
    const node = (
        fen: string,
        uci: string,
        san: string,
        halfMoves: number,
        clock: ReturnType<typeof ms>,
    ) => createNode({ fen, move: parseUci(uci)!, san, halfMoves, clock });
    const e4 = node(
        "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1",
        "e2e4",
        "e4",
        1,
        ms(598_200),
    );
    const e5 = node(
        "rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2",
        "e7e5",
        "e5",
        2,
        ms(598_500),
    );
    const d4 = node(
        "rnbqkbnr/pppp1ppp/8/4p3/3PP3/8/PPP1PPPP/RNBQKBNR b KQkq - 0 2",
        "d2d4",
        "d4",
        3,
        ms(597_800),
    );
    const d5 = node(
        "rnbqkbnr/ppp2ppp/8/3pp3/3PP3/8/PPP1PPPP/RNBQKBNR w KQkq - 0 3",
        "d7d5",
        "d5",
        4,
        ms(597_900),
    );
    tree.root.children.push(e4);
    e4.children.push(e5);
    e5.children.push(d4);
    d4.children.push(d5);

    const clocks = getClockInfo({
        headers: tree.headers,
        root: tree.root,
        currentClock: d5.clock,
        pos: positionFromFen(d5.fen)[0],
        position: [0, 0, 0, 0],
    });

    // the parent of [0,0,0,0] is [0,0,0] (d4), not the first-move node
    expect(clocks.white.value).toBe(d4.clock);
});

test.each([ms(0), ms(1500), undefined])("node creation preserves clock %s", (clock) => {
    const node = createNode({
        fen: "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1",
        move: parseUci("e2e4")!,
        san: "e4",
        halfMoves: 1,
        clock,
    });
    expect(node.clock).toBe(clock === undefined ? undefined : clock / 1000);
});

test("live zero clocks override historical annotations for both players", () => {
    const clocks = getClockInfo({ ...clockFixture(), whiteTime: ms(0), blackTime: ms(0) });
    expect(clocks.white).toEqual({ value: 0, progress: 0 });
    expect(clocks.black).toEqual({ value: 0, progress: 0 });
});

test("a zero first-move annotation is not replaced by the initial time", () => {
    const input = clockFixture();
    input.headers.time_control = "600+2";
    const clocks = getClockInfo({
        ...input,
        position: [0],
        pos: positionFromFen(input.root.children[0].fen)[0],
        currentClock: sec(0),
    });
    expect(clocks.white).toEqual({ value: 0, progress: 0 });
    expect(clocks.black).toEqual({ value: 600, progress: 1 });
});

test.each(["shared", "per-player"])("zero-base %s control has finite progress", (kind) => {
    const input = clockFixture();
    input.headers.time_control = kind === "shared" ? "0+2" : "600+2";
    if (kind === "per-player") {
        input.headers.white_time_control = "0+2";
        input.headers.black_time_control = "0+2";
    }
    const clocks = getClockInfo({ ...input, whiteTime: ms(2000), blackTime: ms(1000) });
    expect(clocks.white).toEqual({ value: 2, progress: 0 });
    expect(clocks.black).toEqual({ value: 1, progress: 0 });
});

function clockFixture() {
    const tree = defaultTree();
    const e4 = createNode({
        fen: "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1",
        move: parseUci("e2e4")!,
        san: "e4",
        halfMoves: 1,
        clock: ms(598_200),
    });
    const e5 = createNode({
        fen: "rnbqkbnr/pppp1ppp/8/4p3/4P3/8/PPPP1PPP/RNBQKBNR w KQkq - 0 2",
        move: parseUci("e7e5")!,
        san: "e5",
        halfMoves: 2,
        clock: ms(598_500),
    });
    tree.root.children.push(e4);
    e4.children.push(e5);
    return {
        headers: tree.headers,
        root: tree.root,
        currentClock: e5.clock,
        pos: positionFromFen(e5.fen)[0],
        position: [0, 0],
    };
}

test.each(["-", "?", "unknown", undefined])(
    "clock annotations remain usable with TimeControl %s",
    (timeControl) => {
        const input = clockFixture();
        input.headers.time_control = timeControl;

        const clocks = getClockInfo(input);

        expect(clocks.white).toEqual({ value: 598.2, progress: 1 });
        expect(clocks.black).toEqual({ value: 598.5, progress: 598.5 / 598.2 });
    },
);

test("an untimed game's first clock annotation does not invent an opponent clock", () => {
    const input = clockFixture();
    const firstMove = input.root.children[0];
    input.headers.time_control = "-";

    const clocks = getClockInfo({
        ...input,
        currentClock: firstMove.clock,
        pos: positionFromFen(firstMove.fen)[0],
        position: [0],
    });

    expect(clocks.white).toEqual({ value: 598.2, progress: 1 });
    expect(clocks.black).toEqual({ value: undefined, progress: 0 });
});

test("unknown time controls without a reference clock use zero progress", () => {
    const input = clockFixture();
    input.headers.time_control = "?";
    input.root.children[0].clock = undefined;

    expect(getClockInfo(input).black).toEqual({ value: 598.5, progress: 0 });
});

test.each([
    ["600+2", 600],
    ["40/7200:3600", 7200],
] as const)(
    "known time control %s retains its initial-time denominator",
    (timeControl, seconds) => {
        const input = clockFixture();
        input.headers.time_control = timeControl;

        const clocks = getClockInfo(input);

        expect(clocks.white).toEqual({ value: 598.2, progress: 598.2 / seconds });
        expect(clocks.black).toEqual({ value: 598.5, progress: 598.5 / seconds });
    },
);

test("per-player time controls still override an unknown shared control", () => {
    const input = clockFixture();
    input.headers.time_control = "-";
    input.headers.white_time_control = "600+2";
    input.headers.black_time_control = "900+5";

    const clocks = getClockInfo(input);

    expect(clocks.white).toEqual({ value: 598.2, progress: 598.2 / 600 });
    expect(clocks.black).toEqual({ value: 598.5, progress: 598.5 / 900 });
});

test("a game without a known turn falls back to the initial time of the shared control", () => {
    const input = clockFixture();
    input.headers.time_control = "600+2";

    const clocks = getClockInfo({ ...input, pos: null, position: [0] });

    expect(clocks.white).toEqual({ value: 600, progress: 1 });
    expect(clocks.black).toEqual({ value: 600, progress: 1 });
});

test("derives both clocks from the time control when no clock is stored", () => {
    const root = defaultTree().root;
    const clocks = getClockInfo({
        headers: { ...defaultTree().headers, time_control: "600+0" },
        root,
        currentClock: undefined,
        pos: positionFromFen(defaultTree().headers.fen)[0],
        position: [],
    });

    expect(clocks.white).toEqual({ value: 600, progress: 1 });
    expect(clocks.black).toEqual({ value: 600, progress: 1 });
});

test("reports no progress for a zero time control", () => {
    const root = defaultTree().root;
    const clocks = getClockInfo({
        headers: { ...defaultTree().headers, time_control: "0+0" },
        root,
        currentClock: undefined,
        pos: positionFromFen(defaultTree().headers.fen)[0],
        position: [],
    });

    expect(clocks.white).toEqual({ value: 0, progress: 0 });
});
