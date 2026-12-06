import { MantineProvider } from "@mantine/core";
import { describe, expect, it, vi } from "vitest";
import { SideInput } from "../SideInput";
import type { Sides } from "@/utils/db";
import { click, render, waitFor } from "@/tests/harness";

function mount(player: 1 | 2, sides: Sides) {
  const setSides = vi.fn<(v: Sides) => void>();
  const { container } = render(
    <MantineProvider>
      <SideInput label="Side" player={player} sides={sides} setSides={setSides} />
    </MantineProvider>,
  );
  return { container, setSides };
}

// In tests `t` resolves to the key itself.
function triggerLabel(container: HTMLElement) {
  return container.querySelector("button")?.getAttribute("aria-label");
}

describe("SideInput", () => {
  it("describes player 1's WhiteBlack as white", () => {
    expect(triggerLabel(mount(1, "WhiteBlack").container)).toBe("Side: Fen.White");
  });

  it("describes player 1's BlackWhite as black", () => {
    expect(triggerLabel(mount(1, "BlackWhite").container)).toBe("Side: Fen.Black");
  });

  it("describes player 2's BlackWhite as white", () => {
    expect(triggerLabel(mount(2, "BlackWhite").container)).toBe("Side: Fen.White");
  });

  it("describes player 2's WhiteBlack as black", () => {
    expect(triggerLabel(mount(2, "WhiteBlack").container)).toBe("Side: Fen.Black");
  });

  it("describes the Any side for either player", () => {
    expect(triggerLabel(mount(1, "Any").container)).toBe("Side: Board.Database.Local.Result.Any");
    expect(triggerLabel(mount(2, "Any").container)).toBe("Side: Board.Database.Local.Result.Any");
  });

  it("reports the side chosen from the menu", async () => {
    const { container, setSides } = mount(1, "Any");
    click(container.querySelector("button") as HTMLButtonElement);

    await waitFor(() =>
      expect(container.querySelectorAll('[role="menuitem"]')).not.toHaveLength(0),
    );
    const white = [...container.querySelectorAll('[role="menuitem"]')].find((item) =>
      item.textContent?.includes("Fen.White"),
    ) as HTMLElement;
    click(white);

    expect(setSides).toHaveBeenCalledWith("WhiteBlack");
  });
});
