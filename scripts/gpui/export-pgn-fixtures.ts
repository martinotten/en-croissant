import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { makeUci, parseUci } from "chessops";
import { parseSan } from "chessops/san";
import { ANNOTATION_GROUPS, type Annotation } from "../../src/domain/annotation/annotation.ts";
import { positionFromFen } from "../../src/domain/chess/position.ts";
import type { GameHeaders } from "../../src/domain/game/headers.ts";
import { getPGN } from "../../src/domain/pgn/export.ts";
import { ANNOTATION_NAGS } from "../../src/domain/pgn/nag.ts";
import { parsePgnTokens } from "../../src/domain/pgn/parser.ts";
import type { PgnToken } from "../../src/domain/pgn/types.ts";
import type { TreeNode, TreeState } from "../../src/domain/tree/node.ts";
import { getNodeAtPath, isPrefix } from "../../src/domain/tree/path.ts";
import { createChildNode, defaultTree } from "../../src/domain/tree/tree.ts";
import { lexPgnForFixtures } from "./pgn-lexer.ts";
import {
    PGN_FIXTURES,
    type EditOperation,
    type PgnFixtureDefinition,
} from "./pgn-fixture-cases.ts";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SCRIPT_DIR, "../..");
const OUTPUT_PATH = resolve(REPO_ROOT, "tests/gpui/fixtures/pgn/cases.json");

const EXPORT_OPTIONS = {
    glyphs: true,
    comments: true,
    variations: true,
    extraMarkups: true,
} as const;

function canonicalScore(score: TreeNode["score"]) {
    if (!score) return null;
    return {
        value: { type: score.value.type, value: score.value.value },
        wdl: score.wdl ?? null,
    };
}

function canonicalNode(node: TreeNode) {
    return {
        san: node.san,
        uci: node.move ? makeUci(node.move) : null,
        fen: node.fen,
        halfMoves: node.halfMoves,
        annotations: [...node.annotations],
        unknownNags: node.unknownNags ? [...node.unknownNags] : [],
        comment: node.comment,
        startingComments: node.startingComments ? [...node.startingComments] : [],
        score: canonicalScore(node.score),
        depth: node.depth,
        clock: node.clock ?? null,
        elapsedTime: node.elapsedTime ?? null,
        shapes: node.shapes.map((shape) => ({
            orig: shape.orig,
            dest: shape.dest ?? null,
            brush: shape.brush ?? null,
        })),
        children: node.children.map(canonicalNode),
    };
}

function sortRecord(value: Record<string, string> | undefined): Record<string, string> {
    const entries = Object.entries(value ?? {}).sort(([a], [b]) => a.localeCompare(b));
    return Object.fromEntries(entries);
}

function canonicalHeaders(headers: GameHeaders) {
    return {
        fen: headers.fen,
        result: headers.result,
        white: headers.white,
        black: headers.black,
        round: headers.round ?? null,
        date: headers.date ?? null,
        time: headers.time ?? null,
        site: headers.site,
        event: headers.event,
        white_elo: headers.white_elo ?? null,
        black_elo: headers.black_elo ?? null,
        start: [...(headers.start ?? [])],
        orientation: headers.orientation ?? "white",
        time_control: headers.time_control ?? null,
        variant: headers.variant ?? null,
        other: sortRecord(headers.other ?? undefined),
    };
}

function snapshot(tree: TreeState) {
    return {
        position: [...tree.position],
        headers: canonicalHeaders(tree.headers),
        tree: canonicalNode(tree.root),
        exportedPgn: getPGN(tree.root, {
            headers: tree.headers,
            ...EXPORT_OPTIONS,
        }),
    };
}

function resolveDeleteTarget(state: TreeState, path: number[]) {
    const node = getNodeAtPath(state.root, path);
    if (!node) return null;
    const parent = getNodeAtPath(state.root, path.slice(0, -1));
    if (!parent) return null;
    const index = parent.children.findIndex((child) => child === node);
    if (index === -1) return null;
    return { parent, index };
}

function shiftPositionAfterDeletion(position: number[], path: number[], index: number) {
    if (isPrefix(path, position)) return path.slice(0, -1);
    if (isPrefix(path.slice(0, -1), position)) {
        const childIndex = position[path.length - 1];
        if (childIndex > index) {
            return [
                ...position.slice(0, path.length - 1),
                childIndex - 1,
                ...position.slice(path.length),
            ];
        }
    }
    return position;
}

function shiftStartAfterDeletion(
    start: number[] | undefined,
    path: number[],
    index: number,
): number[] | undefined {
    if (!start) return undefined;
    if (isPrefix(path, start)) return undefined;
    if (!isPrefix(path.slice(0, -1), start)) return start;
    const startIndex = path.length - 1;
    const startValue = start.at(startIndex);
    if (startValue === undefined || startValue <= index) return start;
    return [...start.slice(0, startIndex), startValue - 1, ...start.slice(startIndex + 1)];
}

function deleteMove(state: TreeState, path: number[]) {
    const target = resolveDeleteTarget(state, path);
    if (!target) return;
    const { parent, index } = target;
    parent.children.splice(index, 1);
    state.position = shiftPositionAfterDeletion(state.position, path, index);
    const newStart = shiftStartAfterDeletion(state.headers.start, path, index);
    if (newStart !== state.headers.start) state.headers.start = newStart;
}

function promoteVariation(state: TreeState, path: number[]) {
    const i = path.findLastIndex((value) => value !== 0);
    if (i === -1) return;
    const value = path[i];
    const node = getNodeAtPath(state.root, path.slice(0, i));
    if (!node) return;
    const [promoted] = node.children.splice(value, 1);
    if (!promoted) return;
    node.children.unshift(promoted);
    state.position = [...path];
    state.position[i] = 0;
}

function setAnnotation(state: TreeState, path: number[], payload: Annotation) {
    const node = getNodeAtPath(state.root, path);
    if (!node) return;
    state.dirty = true;
    if (node.annotations.includes(payload)) {
        node.annotations = node.annotations.filter((annotation) => annotation !== payload);
        return;
    }
    const group = ANNOTATION_GROUPS[payload];
    const filtered = group
        ? node.annotations.filter((annotation) => ANNOTATION_GROUPS[annotation] !== group)
        : node.annotations;
    node.annotations = [...filtered, payload].sort(
        (a, b) => ANNOTATION_NAGS[a] - ANNOTATION_NAGS[b],
    );
}

function applyEdit(state: TreeState, operation: EditOperation) {
    switch (operation.op) {
        case "goToMove":
            state.position = [...operation.path];
            return;
        case "makeMove": {
            const parent = getNodeAtPath(state.root, operation.path);
            if (!parent) return;
            const [position] = positionFromFen(parent.fen);
            if (!position) return;
            const move = parseSan(position, operation.san) ?? parseUci(operation.san);
            if (!move) return;
            const result = createChildNode(parent, move, {
                mainline: operation.mainline,
                clock: operation.clockMs,
            });
            if (!result) return;
            state.dirty = true;
            const index = parent.children.findIndex((child) => child === result.node);
            state.position = [...operation.path, index];
            return;
        }
        case "deleteMove":
            state.dirty = true;
            deleteMove(state, operation.path);
            return;
        case "promoteVariation":
            state.dirty = true;
            promoteVariation(state, operation.path);
            return;
        case "setAnnotation":
            setAnnotation(state, operation.path, operation.annotation);
            return;
        case "setComment": {
            const node = getNodeAtPath(state.root, operation.path);
            if (!node) return;
            state.dirty = true;
            node.comment = operation.comment;
            return;
        }
        case "replaceShapes": {
            const node = getNodeAtPath(state.root, operation.path);
            if (!node) return;
            state.dirty = true;
            node.shapes = operation.shapes.map((shape) => ({ ...shape }));
            return;
        }
        case "clearShapes": {
            const node = getNodeAtPath(state.root, operation.path);
            if (!node || node.shapes.length === 0) return;
            state.dirty = true;
            node.shapes = [];
            return;
        }
        case "setResult":
            state.dirty = true;
            state.headers.result = operation.result;
            return;
        case "setFen":
            state.dirty = true;
            state.root = defaultTree(operation.fen).root;
            state.position = [];
            return;
    }
}

function tokensForFixture(fixture: PgnFixtureDefinition): PgnToken[] {
    return lexPgnForFixtures(fixture.pgn);
}

function buildFixture(fixture: PgnFixtureDefinition) {
    const tokens = tokensForFixture(fixture);
    const parsed = parsePgnTokens(tokens, fixture.initialFen);
    const entry: Record<string, unknown> = {
        id: fixture.id,
        description: fixture.description,
        categories: [...fixture.categories],
        input: fixture.initialFen
            ? { pgn: fixture.pgn, initialFen: fixture.initialFen }
            : { pgn: fixture.pgn },
        expected: snapshot(parsed),
    };

    if (fixture.edits) {
        const edited = parsePgnTokens(tokensForFixture(fixture), fixture.initialFen);
        for (const operation of fixture.edits.operations) {
            applyEdit(edited, operation);
        }
        entry.edits = {
            description: fixture.edits.description,
            operations: fixture.edits.operations.map((operation) => ({ ...operation })),
            expected: snapshot(edited),
        };
    }

    return entry;
}

function main() {
    const ids = new Set<string>();
    for (const fixture of PGN_FIXTURES) {
        if (ids.has(fixture.id)) throw new Error(`duplicate fixture id: ${fixture.id}`);
        ids.add(fixture.id);
    }

    const output = {
        schemaVersion: 1,
        generator: "scripts/gpui/export-pgn-fixtures.ts",
        comparisonContract: "docs/gpui/pgn-fixtures.md",
        exportOptions: EXPORT_OPTIONS,
        fixtures: PGN_FIXTURES.map(buildFixture),
    };

    mkdirSync(dirname(OUTPUT_PATH), { recursive: true });
    writeFileSync(OUTPUT_PATH, `${JSON.stringify(output, null, 2)}\n`, "utf8");
    console.log(
        `Wrote ${PGN_FIXTURES.length} PGN fixtures (${PGN_FIXTURES.filter((fixture) => fixture.edits).length} with edit scenarios) to ${OUTPUT_PATH}`,
    );
}

main();
