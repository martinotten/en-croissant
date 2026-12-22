import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { Chess, type Move } from "chessops";
import { INITIAL_FEN, parseFen } from "chessops/fen";
import { makeSan, parseSan } from "chessops/san";

/** Small seeded generator (mulberry32), so a failing game can be reproduced. */
export function seededRandom(seed: number): () => number {
    let state = seed >>> 0;
    return () => {
        state = (state + 0x6d2b79f5) >>> 0;
        let t = state;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

type Random = () => number;

const pick = <T>(random: Random, items: readonly T[]): T =>
    items[Math.floor(random() * items.length)];

/** Setups that random play from the initial position rarely reaches. */
const SPECIAL_FENS = [
    "r3k2r/pppq1ppp/2npbn2/2b1p3/2B1P3/2NPBN2/PPPQ1PPP/R3K2R w KQkq - 0 9",
    "7k/PPPPP3/8/8/8/8/ppppp3/7K b - - 0 40",
    "4k3/2p1p1p1/8/1P1P1P2/1p1p1p2/8/2P1P1P1/4K3 w - - 0 30",
    "8/8/3k4/3q1q2/8/8/1N1K1N2/5N2 w - - 5 61",
    "7k/8/8/1N3N2/8/8/1N3N2/K7 w - - 0 1",
];

const COMMENTS = [
    "good move",
    "see game 12; compare",
    "Überraschend – aber gut",
    "100% theory (main line)",
    "[%eval 0.35] slightly better",
    "[%clk 0:01:30]",
    "[%cal Ge2e4,Rd1h5] [%csl Yd4]",
    'he said "why not"',
];

interface Line {
    moves: string[];
    fen: string;
}

interface Sources {
    /** Move text of real opening lines. */
    openings: string[];
    chess960: string[];
}

function loadSources(repoRoot: string): Sources {
    const column = (file: string, index: number) =>
        readFileSync(resolve(repoRoot, "crates/ec-db/data", file), "utf8")
            .trim()
            .split(/\r?\n/)
            .slice(1)
            .map((row) => row.split("\t")[index]);
    return {
        openings: ["a", "b", "c", "d", "e"].flatMap((volume) => column(`${volume}.tsv`, 2)),
        chess960: column("frc.tsv", 1),
    };
}

function legalMoves(position: Chess): Move[] {
    const moves: Move[] = [];
    for (const [from, targets] of position.allDests()) {
        for (const to of targets) {
            const promotes =
                position.board.get(from)?.role === "pawn" && (to >> 3 === 0 || to >> 3 === 7);
            if (!promotes) moves.push({ from, to });
            else
                for (const promotion of ["queen", "rook", "bishop", "knight"] as const)
                    moves.push({ from, to, promotion });
        }
    }
    return moves;
}

/** Writes games as text, independently of both parsers under test. */
class GameWriter {
    private readonly out: string[] = [];

    constructor(private readonly random: Random) {}

    private chance(probability: number): boolean {
        return this.random() < probability;
    }

    private comment() {
        const text = pick(this.random, COMMENTS);
        this.out.push(this.chance(0.15) ? `; ${text}\n` : `{${text}}`);
    }

    private nextMove(position: Chess, forced: string | undefined): Move | undefined {
        if (forced) return parseSan(position, forced);
        const moves = legalMoves(position);
        const castling = moves.filter((move) => /^O/.test(makeSan(position, move)));
        if (castling.length > 0 && this.chance(0.5)) return pick(this.random, castling);
        return moves.length > 0 ? pick(this.random, moves) : undefined;
    }

    private writeMove(position: Chess, san: string, lineStart: boolean) {
        const number =
            position.turn === "white"
                ? `${position.fullmoves}.`
                : lineStart || this.chance(0.3)
                  ? `${position.fullmoves}...`
                  : "";
        const glyph = this.chance(0.12)
            ? pick(this.random, ["!", "?", "!!", "??", "!?", "?!"])
            : "";
        const glue = this.chance(0.1) ? "" : " ";
        this.out.push(`${number}${number && glue}${san}${glyph}`);
        if (this.chance(0.08)) this.out.push(pick(this.random, ["$10", "$14", "$146", "$99"]));
        if (this.chance(0.15)) this.comment();
    }

    line(start: Chess, plies: number, depth: number, forced: string[] = []) {
        const position = start.clone();
        for (let ply = 0; ply < plies; ply++) {
            const move = this.nextMove(position, forced[ply]);
            if (!move) return;
            const before = position.clone();
            const san = makeSan(position, move);
            this.writeMove(before, san, ply === 0);
            position.play(move);
            while (depth < 3 && this.chance(depth === 0 ? 0.12 : 0.08))
                this.variation(before, san, depth + 1);
        }
    }

    private variation(before: Chess, mainSan: string, depth: number) {
        this.out.push("(");
        if (this.chance(0.2)) this.comment();
        // Every fourth variation repeats the move it is an alternative to.
        const forced = this.chance(0.25) ? [mainSan] : [];
        this.line(before, 1 + Math.floor(this.random() * 8), depth, forced);
        this.out.push(")");
    }

    text(): string {
        return this.out
            .join(" ")
            .replaceAll("( ", "(")
            .replaceAll(" )", ")")
            .replaceAll("\n ", "\n");
    }
}

function openingLine(random: Random, openings: string[]): Line {
    const moves = pick(random, openings)
        .replace(/\d+\.+\s*/g, "")
        .trim()
        .split(/\s+/);
    return { moves, fen: INITIAL_FEN };
}

function startingLine(random: Random, { openings, chess960 }: Sources): Line {
    const kind = random();
    if (kind < 0.6) return openingLine(random, openings);
    if (kind < 0.8) return { moves: [], fen: pick(random, chess960) };
    return { moves: [], fen: pick(random, SPECIAL_FENS) };
}

/** Deterministic games: real openings, Chess960 and special setups. */
export function generateGames(count: number, seed: number, repoRoot: string): string[] {
    const sources = loadSources(repoRoot);
    return Array.from({ length: count }, (_, index) => {
        const random = seededRandom(seed + index);
        const { moves, fen } = startingLine(random, sources);
        const position = Chess.fromSetup(parseFen(fen).unwrap()).unwrap();
        const writer = new GameWriter(random);
        writer.line(position, moves.length + 4 + Math.floor(random() * 40), 0, moves);
        const result = pick(random, ["1-0", "0-1", "1/2-1/2", "*"]);
        const setup = fen === INITIAL_FEN ? "" : `[SetUp "1"]\n[FEN "${fen}"]\n`;
        const headers = `[Event "Corpus ${seed + index}"]\n[White "A \\"x\\" B"]\n[Result "${result}"]\n`;
        return `${headers}${setup}\n${writer.text()} ${result}`;
    });
}

/** Splits a PGN file into games, each ending before the next tag section. */
export function splitGames(source: string): string[] {
    return source
        .replace(/^\uFEFF/, "")
        .replaceAll("\r\n", "\n")
        .split(/\n\s*\n(?=\[[A-Za-z0-9_]+\s+")/)
        .map((game) => game.trim())
        .filter(Boolean);
}
