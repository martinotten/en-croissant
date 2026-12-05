import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { LocalEngine } from "@/utils/engines";
import { click, render, setInputValue, text, waitFor } from "@/tests/harness";
import JSONModal from "../JSONModal";

const mocks = vi.hoisted(() => {
  // React 19 captures `reportError` when its module loads, so the stub has to
  // exist before react-dom is evaluated — vi.hoisted runs before the imports.
  const reportError = vi.fn<(error: unknown) => void>();
  (globalThis as { reportError?: unknown }).reportError = reportError;
  return {
    reportError,
    toggleOpened: vi.fn<() => void>(),
    setEngine: vi.fn<(engine: unknown) => void>(),
  };
});

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

const engine: LocalEngine = {
  type: "local",
  id: "engine-1",
  name: "Stockfish",
  version: "17.0",
  path: "/usr/bin/stockfish",
  elo: 3593,
  settings: [{ name: "MultiPV", value: 1 }],
};

function mount(opened: boolean, currentEngine: LocalEngine = engine) {
  const rendered = render(
    <MantineProvider>
      <JSONModal
        opened={opened}
        toggleOpened={mocks.toggleOpened}
        engine={currentEngine}
        setEngine={mocks.setEngine}
      />
    </MantineProvider>,
  );
  // The Modal portals its content to document.body.
  const textarea = document.querySelector("textarea") as HTMLTextAreaElement;
  const saveButton = [...document.body.querySelectorAll("button")].find(
    (b) => b.textContent === "Common.Save",
  ) as HTMLButtonElement;
  return { ...rendered, textarea, saveButton };
}

beforeEach(() => {
  mocks.reportError.mockReset();
  mocks.toggleOpened.mockReset();
  mocks.setEngine.mockReset();
});

describe("JSONModal", () => {
  it("shows the engine as JSON when opened", () => {
    const { textarea } = mount(true);

    expect(textarea.value).toBe(JSON.stringify(engine, null, 2));
    expect(text(textarea)).toContain("Stockfish");
  });

  it("saves a valid edited engine and closes the modal", () => {
    const { textarea, saveButton } = mount(true);

    setInputValue(textarea, JSON.stringify({ ...engine, name: "Renamed" }, null, 2));
    click(saveButton);

    expect(mocks.setEngine).toHaveBeenCalledTimes(1);
    expect(mocks.setEngine.mock.calls[0][0]).toMatchObject({ name: "Renamed", id: "engine-1" });
    expect(mocks.toggleOpened).toHaveBeenCalledTimes(1);
  });

  it("reports an invalid configuration without closing", () => {
    const { textarea, saveButton } = mount(true);

    setInputValue(textarea, '{"type": "nope"}');
    click(saveButton);

    expect(text(saveButton.closest(".mantine-Modal-content") as HTMLElement)).toContain(
      "Invalid Configuration",
    );
    expect(mocks.setEngine).not.toHaveBeenCalled();
    expect(mocks.toggleOpened).not.toHaveBeenCalled();
  });

  it("clears the error when the JSON is edited again", async () => {
    const { textarea, saveButton } = mount(true);

    setInputValue(textarea, '{"type": "nope"}');
    click(saveButton);
    await waitFor(() =>
      expect((saveButton.closest(".mantine-Modal-content") as HTMLElement).textContent).toContain(
        "Invalid Configuration",
      ),
    );

    setInputValue(textarea, JSON.stringify(engine, null, 2));
    await waitFor(() =>
      expect(
        (saveButton.closest(".mantine-Modal-content") as HTMLElement).textContent,
      ).not.toContain("Invalid Configuration"),
    );

    click(saveButton);
    expect(mocks.setEngine).toHaveBeenCalledTimes(1);
  });

  it("re-reads the engine when it changes while open", () => {
    const renamed: LocalEngine = { ...engine, name: "Other" };
    const { rerender, textarea } = mount(true, engine);

    setInputValue(textarea, '{"dirty": true}');
    rerender(
      <MantineProvider>
        <JSONModal
          opened
          toggleOpened={mocks.toggleOpened}
          engine={renamed}
          setEngine={mocks.setEngine}
        />
      </MantineProvider>,
    );

    expect(textarea.value).toBe(JSON.stringify(renamed, null, 2));
  });

  it("throws on malformed JSON", () => {
    const { textarea, saveButton } = mount(true);
    setInputValue(textarea, "{oops");

    click(saveButton);

    // The parse error escapes the handler; React routes it to `reportError`.
    expect(mocks.reportError).toHaveBeenCalledWith(expect.any(SyntaxError));
    expect(mocks.setEngine).not.toHaveBeenCalled();
  });
});
