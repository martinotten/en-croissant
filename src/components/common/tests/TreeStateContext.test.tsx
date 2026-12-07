import { useContext } from "react";
import { useStore } from "zustand";
import { expect, test } from "vitest";
import { TreeStateContext, TreeStateProvider } from "@/components/common/TreeStateContext";
import { defaultTree } from "@/domain/tree/tree";
import { render } from "@/tests/harness";

function Probe() {
  const store = useContext(TreeStateContext);
  const position = useStore(store!, (s) => s.position);
  const headers = useStore(store!, (s) => s.headers);
  return (
    <span>
      {position.length}:{headers.orientation ?? "none"}
    </span>
  );
}

test("exposes the same store instance to every consumer", () => {
  const tree = defaultTree();
  const seen: unknown[] = [];

  function Recorder() {
    seen.push(useContext(TreeStateContext));
    return null;
  }

  render(
    <TreeStateProvider initial={tree}>
      <Recorder />
      <Recorder />
    </TreeStateProvider>,
  );

  expect(seen).toHaveLength(2);
  expect(seen[0]).toBeTruthy();
  expect(seen[0]).toBe(seen[1]);
});

test("seeds the store with the given tree", () => {
  const tree = defaultTree();
  tree.headers.orientation = "black";

  const { container } = render(
    <TreeStateProvider initial={tree}>
      <Probe />
    </TreeStateProvider>,
  );

  expect(container.textContent).toBe("0:black");
});

test("is null outside a provider", () => {
  function NullProbe() {
    const store = useContext(TreeStateContext);
    return <span>{store === null ? "no store" : "store"}</span>;
  }

  const { container } = render(<NullProbe />);

  expect(container.textContent).toBe("no store");
});
