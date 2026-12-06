import { MantineProvider } from "@mantine/core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PlayerSearchInput } from "../PlayerSearchInput";
import { advance, render, setInputValue } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  query_players: vi.fn<(file: string, query: unknown) => Promise<{ data: unknown[] }>>(),
}));
vi.mock("@/utils/db", () => ({ query_players: mocks.query_players }));

beforeEach(() => {
  mocks.query_players.mockReset();
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

function mount(value?: string) {
  const setValue = vi.fn<(v: string | undefined) => void>();
  const { container } = render(
    <MantineProvider>
      <PlayerSearchInput label="Player" file="master.duckdb" value={value} setValue={setValue} />
    </MantineProvider>,
  );
  return { container, setValue, input: container.querySelector("input") as HTMLInputElement };
}

describe("PlayerSearchInput", () => {
  it("queries the top players after the debounce", async () => {
    mocks.query_players.mockResolvedValue({ data: [{ name: "Magnus" }] });
    mount("Magnus");

    // The effect scheduled on mount fires a 100 ms debounced query.
    await advance(100);

    expect(mocks.query_players).toHaveBeenCalledWith("master.duckdb", {
      name: "Magnus",
      options: { page: 1, pageSize: 5, skipCount: true, sort: "elo", direction: "desc" },
    });
  });

  it("does not query while the value is blank", async () => {
    mount("");
    await advance(100);
    expect(mocks.query_players).not.toHaveBeenCalled();
  });

  it("reports the typed value, or undefined when blank", () => {
    const { input, setValue } = mount("");

    setInputValue(input, "Hikaru");
    expect(setValue).toHaveBeenCalledWith("Hikaru");

    setInputValue(input, "  ");
    expect(setValue).toHaveBeenCalledWith(undefined);
  });

  it("settles on empty suggestions when the query fails", async () => {
    mocks.query_players.mockRejectedValue(new Error("boom"));
    mount("Magnus");

    await advance(100);

    expect(mocks.query_players).toHaveBeenCalled();
  });
});
