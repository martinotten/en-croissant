import { expect, test, vi } from "vitest";
import type { NormalMove } from "chessops";
import { variationArrowsShapes } from "@/components/boards/Board";
import type { TreeNode } from "@/domain/tree/node";

// The native board is an external widget; the helpers under test never render it.
vi.mock("@/chessground/Chessground", () => ({
    Chessground: () => null,
}));

vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => "linux" }));

function node(overrides: Partial<TreeNode> = {}): TreeNode {
    return {
        fen: "8/8/8/8/8/8/8/K6k w - - 0 1",
        move: null,
        san: null,
        children: [],
        score: null,
        depth: null,
        halfMoves: 0,
        shapes: [],
        annotations: [],
        comment: "",
        ...overrides,
    } as TreeNode;
}

test("variationArrowsShapes skips duplicates among children with the same from/to", () => {
    const currentNode = node({
        children: [
            node({ move: { from: 52, to: 60 } as NormalMove }),
            node({ move: { from: 52, to: 60, promotion: "queen" } as NormalMove }),
        ],
    });

    const shapes = variationArrowsShapes(currentNode, true, false, []);

    expect(shapes).toHaveLength(1);
});
