import { MantineProvider } from "@mantine/core";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { CompleteOption, OptionValue } from "../settingsHelpers";
import EngineOptionFields from "../EngineOptionFields";
import { click, render, setInputValue, text, waitFor } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  platform: "macos" as string,
  open: vi.fn<(options: unknown) => Promise<string | string[] | null>>(),
}));

vi.mock("@tauri-apps/plugin-os", () => ({ platform: () => mocks.platform }));
vi.mock("@tauri-apps/plugin-dialog", () => ({ open: mocks.open }));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

const options: CompleteOption[] = [
  {
    type: "spin",
    value: { name: "MultiPV", default: BigInt(1), min: BigInt(1), max: BigInt(10), value: 3 },
  },
  {
    type: "combo",
    value: { name: "UCI_Variant", default: "normal", var: ["normal", "chess960"], value: "normal" },
  },
  { type: "string", value: { name: "SyzygyPath", default: "", value: "" } },
  { type: "string", value: { name: "BookFile", default: "", value: "/old/book.bin" } },
  // An empty file option and an empty plain string exercise the falsy-value
  // fallbacks of their branches.
  { type: "string", value: { name: "OldFile", default: "", value: "" } },
  { type: "string", value: { name: "Comment", default: "", value: "hello" } },
  { type: "string", value: { name: "Note", default: "", value: "" } },
  { type: "check", value: { name: "UCI_Chess960", default: false, value: false } },
  { type: "check", value: { name: "OwnBook", default: true, value: true } },
];

function mount() {
  const setSetting = vi.fn<(name: string, value: OptionValue, def: OptionValue) => void>();
  const { container } = render(
    <MantineProvider>
      <EngineOptionFields options={options} setSetting={setSetting} />
    </MantineProvider>,
  );
  return { container, setSetting };
}

/** The input belonging to the labelled field. */
function fieldInput(container: HTMLElement, label: string) {
  const labelEl = [...container.querySelectorAll("label")].find(
    (el) => el.textContent?.replace("*", "").trim() === label,
  ) as HTMLElement;
  // The label is not always a direct sibling of the input (Checkboxes nest it
  // differently), so walk up until an ancestor contains the input.
  let scope: HTMLElement | null = labelEl;
  while (scope && !scope.querySelector("input")) scope = scope.parentElement;
  return scope!.querySelector("input") as HTMLInputElement;
}

/** Mantine's FileInput: the clickable root button and its clear button. */
function fileInputParts(container: HTMLElement) {
  const wrapper = container.querySelector(".mantine-FileInput-root") as HTMLElement;
  const root = wrapper.querySelector(".mantine-FileInput-input") as HTMLButtonElement;
  const clear = [...wrapper.querySelectorAll("button")].find((b) => b !== root);
  return { root, clear: clear as HTMLButtonElement };
}

function buttonByText(container: HTMLElement, label: string) {
  return [...container.querySelectorAll("button")].find(
    (b) => b.textContent === label,
  ) as HTMLButtonElement;
}

beforeEach(() => {
  mocks.platform = "macos";
  mocks.open.mockReset().mockResolvedValue(null);
});

describe("EngineOptionFields", () => {
  it("reports spin changes with the option default", () => {
    const { container, setSetting } = mount();

    setInputValue(fieldInput(container, "MultiPV"), "5");

    expect(setSetting).toHaveBeenCalledWith("MultiPV", 5, 1);
  });

  it("reports combo changes", async () => {
    const { container, setSetting } = mount();

    click(fieldInput(container, "UCI_Variant"));
    let option: HTMLElement | undefined;
    await waitFor(() => {
      option = [...document.querySelectorAll('[role="option"]')].find(
        (el) => el.textContent === "chess960",
      ) as HTMLElement | undefined;
      if (!option) throw new Error("no option");
    });
    click(option!);

    expect(setSetting).toHaveBeenCalledWith("UCI_Variant", "chess960", "normal");
  });

  it("reports plain string changes", () => {
    const { container, setSetting } = mount();

    setInputValue(fieldInput(container, "Comment"), "yo");

    expect(setSetting).toHaveBeenCalledWith("Comment", "yo", "");
  });

  it("reports syzygy path typing", () => {
    const { container, setSetting } = mount();

    setInputValue(fieldInput(container, "SyzygyPath"), "/tb");

    expect(setSetting).toHaveBeenCalledWith("SyzygyPath", "/tb", "");
  });

  it("joins the picked syzygy directories with the platform separator", async () => {
    mocks.open.mockResolvedValue(["/tb1", "/tb2"]);
    const { container, setSetting } = mount();

    click(buttonByText(container, "Common.Open"));

    await waitFor(() => expect(setSetting).toHaveBeenCalledWith("SyzygyPath", "/tb1:/tb2", ""));
    expect(mocks.open).toHaveBeenCalledWith({ multiple: true, directory: true });
  });

  it("uses semicolons as the syzygy separator on windows", async () => {
    mocks.platform = "windows";
    mocks.open.mockResolvedValue("/tb1");
    const { container, setSetting } = mount();

    click(buttonByText(container, "Common.Open"));

    await waitFor(() => expect(setSetting).toHaveBeenCalledWith("SyzygyPath", "/tb1", ""));
  });

  it("keeps the syzygy path when the dialog is cancelled", async () => {
    const { container, setSetting } = mount();

    click(buttonByText(container, "Common.Open"));

    await waitFor(() => expect(mocks.open).toHaveBeenCalled());
    expect(setSetting).not.toHaveBeenCalled();
  });

  it("reports file options picked through the dialog", async () => {
    mocks.open.mockResolvedValue("/new/book.bin");
    const { container, setSetting } = mount();

    click(fileInputParts(container).root);

    await waitFor(() => expect(setSetting).toHaveBeenCalledWith("BookFile", "/new/book.bin", ""));
    expect(mocks.open).toHaveBeenCalledWith({ multiple: false });
  });

  it("reports a cleared file option as null", () => {
    const { container, setSetting } = mount();

    click(fileInputParts(container).clear);

    expect(setSetting).toHaveBeenCalledWith("BookFile", null, "");
  });

  it("keeps the file option when the dialog is cancelled", async () => {
    const { container, setSetting } = mount();

    click(fileInputParts(container).root);

    await waitFor(() => expect(mocks.open).toHaveBeenCalled());
    expect(setSetting).not.toHaveBeenCalled();
  });

  it("renders empty file and string options as empty fields", () => {
    const { container } = mount();

    // OldFile (empty) still renders a file input; Note renders an empty text field.
    expect(container.querySelectorAll(".mantine-FileInput-root")).toHaveLength(2);
    expect(fieldInput(container, "Note").value).toBe("");
  });

  it("checks and unchecks boolean options", () => {
    const { container, setSetting } = mount();

    const ownBook = fieldInput(container, "OwnBook");
    expect(ownBook.checked).toBe(true);
    click(ownBook);
    expect(setSetting).toHaveBeenCalledWith("OwnBook", false, true);
  });

  it("disables the chess960 checkbox", () => {
    const { container, setSetting } = mount();

    const chess960 = fieldInput(container, "UCI_Chess960");
    expect(chess960.disabled).toBe(true);
    expect(text(container)).toContain("UCI_Chess960");
    expect(setSetting).not.toHaveBeenCalled();
  });
});
