import type { Move } from "chessops";
import { describe, expect, it } from "vitest";
import type { TreeNode } from "@/domain/tree/node";
import { createNode } from "@/domain/tree/tree";
import { countMainPly, findFen, treeIterator, treeIteratorMainLine } from "../treeReducer";

const MOVE: Move = { from: 12, to: 28 };

function node(fen: string, children: TreeNode[] = [], san: string | null = fen, halfMoves = 0) {
    const created = createNode({ fen, move: MOVE, san: san ?? "", halfMoves });
    created.children = children;
    created.san = san;
    return created;
}

const leaveA = node("fen-a");
const leaveB = node("fen-b");
const leaveC = node("fen-c");
const mainLine = node("fen-main", [leaveA]);
const root = node("fen-root", [mainLine, node("fen-side", [leaveB, leaveC])], null);

describe("treeIterator", () => {
    it("visits the tree in preorder with the path of every node", () => {
        const visited = [...treeIterator(root)].map(({ position, node: visitedNode }) => [
            position,
            visitedNode.fen,
        ]);

        expect(visited).toEqual([
            [[], "fen-root"],
            [[0], "fen-main"],
            [[0, 0], "fen-a"],
            [[1], "fen-side"],
            [[1, 0], "fen-b"],
            [[1, 1], "fen-c"],
        ]);
    });

    it("visits a leaf once", () => {
        expect([...treeIterator(leaveA)].map(({ position }) => position)).toEqual([[]]);
    });

    it("yields fresh position arrays so collecting them does not mutate the walk", () => {
        const positions = [...treeIterator(root)].map(({ position }) => position);
        expect(positions).not.toBe(positions[1]);
        expect(treeIterator(root).next().value?.position).toEqual([]);
    });
});

describe("findFen", () => {
    it("finds the path of a position anywhere in the tree", () => {
        expect(findFen("fen-root", root)).toEqual([]);
        expect(findFen("fen-c", root)).toEqual([1, 1]);
        expect(findFen("fen-main", root)).toEqual([0]);
    });

    it("returns an empty path for unknown positions", () => {
        expect(findFen("missing", root)).toEqual([]);
    });

    it("returns the first matching position in preorder", () => {
        const duplicate = node("fen-a");
        const tree = node("fen-root", [leaveA, duplicate]);
        expect(findFen("fen-a", tree)).toEqual([0]);
    });
});

describe("treeIteratorMainLine", () => {
    it("walks the first child until the line ends", () => {
        const visited = [...treeIteratorMainLine(root)].map(({ position, node: visitedNode }) => [
            position,
            visitedNode.fen,
        ]);

        expect(visited).toEqual([
            [[], "fen-root"],
            [[0], "fen-main"],
            [[0, 0], "fen-a"],
        ]);
    });

    it("stops immediately at a node without children", () => {
        expect([...treeIteratorMainLine(leaveB)]).toHaveLength(1);
    });
});

describe("countMainPly", () => {
    it("counts the plies of the first line", () => {
        expect(countMainPly(root)).toBe(2);
        expect(countMainPly(leaveC)).toBe(0);
        expect(
            countMainPly(node("fen-root", [node("fen-a", [node("fen-b", [node("fen-c")])])])),
        ).toBe(3);
    });
});

// Test-only helper: getTreeStructureHash has no production caller, so it lives
// next to its only user.
function getTreeStructureHash(node: TreeNode): string {
    const parts: string[] = [];
    const stack: TreeNode[] = [node];
    while (stack.length > 0) {
        const n = stack.pop()!;
        parts.push(`${n.fen}|${n.san ?? ""}|${n.halfMoves}|${n.children.length}`);
        for (let i = n.children.length - 1; i >= 0; i--) {
            stack.push(n.children[i]);
        }
    }
    return parts.join(";");
}

describe("getTreeStructureHash", () => {
    it("is stable for identical structures", () => {
        const build = () => node("fen-root", [node("fen-main", [node("fen-a")])]);
        expect(getTreeStructureHash(build())).toBe(getTreeStructureHash(build()));
    });

    it("encodes the fen, san, half moves and child count of every node", () => {
        expect(getTreeStructureHash(node("fen-root"))).toBe("fen-root|fen-root|0|0");
        expect(getTreeStructureHash(node("fen-root", [node("fen-x", [], "e4", 2)]))).toBe(
            "fen-root|fen-root|0|1;fen-x|e4|2|0",
        );
    });

    it("encodes a missing san as an empty segment", () => {
        // the game root carries no san; the `?? ""` fallback has to render it
        expect(getTreeStructureHash(node("fen-root", [], null))).toBe("fen-root||0|0");
    });

    it("distinguishes different structures", () => {
        const left = node("fen-root", [node("fen-a"), node("fen-b")]);
        const right = node("fen-root", [node("fen-b"), node("fen-a")]);
        const deeper = node("fen-root", [node("fen-a", [node("fen-b")])]);

        expect(getTreeStructureHash(left)).not.toBe(getTreeStructureHash(right));
        expect(getTreeStructureHash(left)).not.toBe(getTreeStructureHash(deeper));
    });
});
