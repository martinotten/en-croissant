import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { EventSearchInput } from "../EventSearchInput";
import { render, setInputValue, waitFor } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  query_tournaments: vi.fn<(file: string, query: unknown) => Promise<{ data: unknown[] }>>(),
}));
vi.mock("@/utils/db", () => ({ query_tournaments: mocks.query_tournaments }));

beforeEach(() => {
  mocks.query_tournaments.mockReset();
});

function mount(value?: string) {
  const setValue = vi.fn<(v: string | undefined) => void>();
  const { container } = render(
    <MantineProvider>
      <EventSearchInput label="Event" file="master.duckdb" value={value} setValue={setValue} />
    </MantineProvider>,
  );
  return { container, setValue, input: container.querySelector("input") as HTMLInputElement };
}

describe("EventSearchInput", () => {
  it("queries the top tournaments for what was typed", async () => {
    mocks.query_tournaments.mockResolvedValue({ data: [{ name: "Tata Steel" }] });
    const { input, setValue } = mount("Master");

    setInputValue(input, "Tata");

    await waitFor(() => expect(mocks.query_tournaments).toHaveBeenCalled());
    expect(setValue).toHaveBeenCalledWith("Tata");
    expect(mocks.query_tournaments).toHaveBeenCalledWith("master.duckdb", {
      name: "Tata",
      options: { page: 1, pageSize: 5, skipCount: true, sort: "games_count", direction: "desc" },
    });
  });

  it("clears the value and skips the query when the input is blank", async () => {
    const { input, setValue } = mount("Master");

    setInputValue(input, "   ");

    await waitFor(() => expect(setValue).toHaveBeenCalledWith(undefined));
    expect(mocks.query_tournaments).not.toHaveBeenCalled();
  });
});
