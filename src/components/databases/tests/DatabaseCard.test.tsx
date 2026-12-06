import { MantineProvider } from "@mantine/core";
import { describe, expect, it, vi } from "vitest";
import DatabaseCard from "../DatabaseCard";
import type { DatabaseInfo, SuccessDatabaseInfo } from "@/application/databases/types";
import { act, click, render, text } from "@/tests/harness";

const common = {
  file: "/db/master.duckdb",
  needs_conversion: false,
  title: "Master Database",
  description: "Everything indexed",
  player_count: 10,
  event_count: 5,
  game_count: 42,
  storage_size: BigInt(2048),
  filename: "master.duckdb",
};

const success: SuccessDatabaseInfo = { ...common, type: "success" };
const legacy: DatabaseInfo = { ...common, type: "legacy" };
const broken: DatabaseInfo = {
  type: "error",
  filename: "broken.duckdb",
  file: "/db/broken.duckdb",
  error: "Corrupt file",
  indexed: false,
};

function renderCard(
  item: DatabaseInfo,
  overrides: { isSelected?: boolean; isReference?: boolean } = {},
) {
  const onSelect = vi.fn<(file: string) => void>();
  const onOpen = vi.fn<(info: SuccessDatabaseInfo) => void>();
  const onChangeReference = vi.fn<(info: DatabaseInfo) => void>();
  const { container } = render(
    <MantineProvider>
      <DatabaseCard
        item={item}
        isSelected={overrides.isSelected ?? false}
        isReference={overrides.isReference ?? false}
        onSelect={onSelect}
        onOpen={onOpen}
        onChangeReference={onChangeReference}
      />
    </MantineProvider>,
  );
  // GenericCard's focusable root is the only tabIndex=0 element and precedes the
  // rating in document order, so this is the clickable card.
  const card = container.querySelector('[tabindex="0"]') as HTMLElement;
  return { container, card, onSelect, onOpen, onChangeReference };
}

describe("DatabaseCard", () => {
  it("shows the title, description and formatted stats of a successful database", () => {
    const { container } = renderCard(success);
    const label = text(container);

    expect(label).toContain("Master Database");
    expect(label).toContain("Everything indexed");
    expect(label).toContain("Databases.Card.Games");
    expect(label).toContain("42");
    expect(label).toContain("Databases.Card.Storage");
    expect(label).toContain("2 KB");
    expect(label).not.toContain("???");
  });

  it("flags a legacy database for conversion", () => {
    const { container } = renderCard(legacy);
    expect(text(container)).toContain("Databases.Conversion.Required");
  });

  it("falls back to the error text and ??? stats for a broken database", () => {
    const { container } = renderCard(broken);
    const label = text(container);

    expect(label).toContain("Corrupt file");
    expect(label).toContain("/db/broken.duckdb");
    expect(label).toContain("???");
    expect(label).not.toContain("Master Database");
  });

  it("selects the card by its file path", () => {
    const { card, onSelect } = renderCard(success);
    click(card);
    expect(onSelect).toHaveBeenCalledWith("/db/master.duckdb");
  });

  it("opens a successful database on double click", () => {
    const { card, onOpen } = renderCard(success);
    act(() => {
      card.dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));
    });
    expect(onOpen).toHaveBeenCalledWith(success);
  });

  it("does not open a broken database on double click", () => {
    const { card, onOpen } = renderCard(broken);
    act(() => {
      card.dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));
    });
    expect(onOpen).not.toHaveBeenCalled();
  });

  it("reports a reference change through the rating", () => {
    const { container, onChangeReference } = renderCard(success);
    const rating = container.querySelector(".mantine-Rating-root") as HTMLElement;
    expect(rating).not.toBeNull();

    // An interactive rating renders a <label> per star whose onClick calls
    // onChange(value); the sibling radio input is not what drives the callback.
    const label = rating.querySelector("label") as HTMLElement;
    expect(label).not.toBeNull();
    act(() => {
      label.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    });

    expect(onChangeReference).toHaveBeenCalledWith(success);
  });
});
