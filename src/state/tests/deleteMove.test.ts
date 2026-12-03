import { parseUci } from "chessops";
import { beforeEach, expect, test } from "vitest";
import { createTreeStore } from "@/state/store/tree";
import { defaultTree } from "@/utils/treeReducer";

const store = createTreeStore();

beforeEach(() => {
    store.setState(defaultTree());
});

function uci(s: string) {
    return parseUci(s)!;
}

function mainLineE4E5() {
    store.getState().makeMove({ payload: uci("e2e4") });
    store.getState().makeMove({ payload: uci("e7e5") });
}

test("deleting a non-first mainline child keeps the remaining position", () => {
    store.getState().makeMove({ payload: uci("e2e4") });
    store.getState().goToStart();
    store.getState().makeMove({ payload: uci("d2d4") });
    expect(store.getState().root.children.map((c) => c.san)).toEqual(["e4", "d4"]);

    store.getState().deleteMove([1]);

    expect(store.getState().root.children.map((c) => c.san)).toEqual(["e4"]);
    expect(store.getState().position).toEqual([]);
});

test("deleting a variation shifts the selection in the same line", () => {
    store.getState().makeMove({ payload: uci("e2e4") });
    store.getState().goToMove([0]);
    store.getState().makeMove({ payload: uci("e7e5") });
    store.getState().goToMove([0]);
    store.getState().makeMove({ payload: uci("e7e6") });
    expect(store.getState().root.children[0].children.map((c) => c.san)).toEqual(["e5", "e6"]);
    expect(store.getState().position).toEqual([0, 1]);

    store.getState().deleteMove([0, 0]);

    expect(store.getState().root.children[0].children.map((c) => c.san)).toEqual(["e6"]);
    expect(store.getState().position).toEqual([0, 0]);
});

test("deleting a variation away from the selection leaves the selection alone", () => {
    mainLineE4E5();
    store.getState().goToStart();
    store.getState().makeMove({ payload: uci("d2d4") });
    expect(store.getState().position).toEqual([1]);

    store.getState().deleteMove([1]);

    expect(store.getState().position).toEqual([]);
    expect(store.getState().root.children.map((c) => c.san)).toEqual(["e4"]);
});

test("deleting a node below the selection on another branch leaves the selection", () => {
    mainLineE4E5();
    store.getState().goToStart();
    store.getState().makeMove({ payload: uci("d2d4") });
    // now position is [1]; move onto e4's first child (e5) and delete e4's sibling
    store.getState().goToMove([0, 0]);

    store.getState().deleteMove([1]);

    expect(store.getState().position).toEqual([0, 0]);
    expect(store.getState().root.children.map((c) => c.san)).toEqual(["e4"]);
});

test("deleting the path the start is on drops headers.start", () => {
    mainLineE4E5();
    store.setState({
        ...store.getState(),
        headers: { ...store.getState().headers, start: [0, 0] },
    });

    store.getState().deleteMove([0]);

    expect(store.getState().headers.start).toBeUndefined();
});

test("deleting a variation shifts headers.start past the deleted child", () => {
    store.getState().makeMove({ payload: uci("e2e4") });
    store.getState().goToMove([0]);
    store.getState().makeMove({ payload: uci("e7e5") });
    store.getState().goToMove([0]);
    store.getState().makeMove({ payload: uci("e7e6") });
    store.setState({
        ...store.getState(),
        headers: { ...store.getState().headers, start: [0, 1] },
    });

    store.getState().deleteMove([0, 0]);

    expect(store.getState().headers.start).toEqual([0, 0]);
});

test("shifts headers.start when the deleted child precedes it", () => {
    mainLineE4E5();
    store.getState().goToStart();
    store.getState().makeMove({ payload: uci("d2d4") });
    store.setState({
        ...store.getState(),
        headers: { ...store.getState().headers, start: [1] },
    });

    store.getState().deleteMove([0]);

    expect(store.getState().headers.start).toEqual([0]);
});

test("deleteMove on an out-of-range path keeps the tree and position", () => {
    mainLineE4E5();
    const before = structuredClone(store.getState().root);
    const position = [...store.getState().position];

    store.getState().deleteMove([]);
    store.getState().deleteMove([9]);
    store.getState().deleteMove([0, 9]);

    expect(store.getState().root).toEqual(before);
    expect(store.getState().position).toEqual(position);
});
