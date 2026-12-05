import { MantineProvider } from "@mantine/core";
import { useForm } from "@mantine/form";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { UciOptionConfig } from "@/bindings";
import type { LocalEngine } from "@/utils/engines";
import { click, render, text, waitFor } from "@/tests/harness";
import EngineForm from "../EngineForm";

const mocks = vi.hoisted(() => ({
  os: undefined as string | undefined,
  open: vi.fn<(options: unknown) => Promise<string | null>>(),
  getEngineConfig: vi.fn<(path: string) => Promise<{ status: "ok"; data: unknown }>>(),
}));

vi.mock("@/hooks/usePlatform", () => ({ usePlatform: () => ({ os: mocks.os }) }));
vi.mock("@tauri-apps/plugin-dialog", () => ({ open: mocks.open }));
vi.mock("@/bindings", () => ({ commands: { getEngineConfig: mocks.getEngineConfig } }));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

const n = (value: number) => value as unknown as bigint;

const config = {
  name: "Detected Engine",
  options: [
    { type: "spin" as const, value: { name: "MultiPV", default: n(1), min: n(1), max: n(10) } },
    { type: "spin" as const, value: { name: "Threads", default: n(2), min: n(1), max: n(8) } },
    { type: "spin" as const, value: { name: "Hash", default: n(128), min: n(1), max: n(1024) } },
    { type: "check" as const, value: { name: "UCI_Chess960", default: false } },
    { type: "button" as const, value: { name: "UCI_Quit" } },
  ] satisfies UciOptionConfig[],
};

function initialValues(): LocalEngine {
  return { type: "local", id: "engine-1", name: "", version: "", path: "", image: "" };
}

function Harness({ onSubmit }: { onSubmit: (values: LocalEngine) => void }) {
  const form = useForm<LocalEngine>({ initialValues: initialValues() });
  return <EngineForm form={form} onSubmit={onSubmit} submitLabel="Submit" />;
}

function mount(onSubmit: (values: LocalEngine) => void) {
  const { container } = render(
    <MantineProvider>
      <Harness onSubmit={onSubmit} />
    </MantineProvider>,
  );
  const form = container.querySelector("form") as HTMLFormElement;
  // The file pickers render as Mantine `Input` buttons; NumberInput adds its own
  // control buttons, so identify the pickers by their input class.
  const inputButtons = [...form.querySelectorAll("button.mantine-Input-input")];
  const buttons = [...form.querySelectorAll("button")];
  return {
    container,
    form,
    binaryButton: inputButtons[0] as HTMLButtonElement,
    imageButton: inputButtons[1] as HTMLButtonElement,
    submitButton: buttons.find((b) => b.textContent === "Submit") as HTMLButtonElement,
    inputs: [...form.querySelectorAll("input")] as HTMLInputElement[],
  };
}

function nameInput(form: HTMLFormElement) {
  return [...form.querySelectorAll("input")].find(
    (input) => input.getAttribute("placeholder") === "Engines.Add.Name.Autodetect",
  ) as HTMLInputElement;
}

beforeEach(() => {
  mocks.os = "linux";
  mocks.open.mockReset().mockResolvedValue(null);
  mocks.getEngineConfig.mockReset();
});

describe("EngineForm", () => {
  it("renders the file, name, elo and image fields with the submit label", () => {
    const { container } = mount(() => {});
    const visible = text(container);
    expect(visible).toContain("Engines.Add.BinaryFile");
    expect(visible).toContain("Engines.Add.BinaryFile.Desc");
    expect(visible).toContain("Engines.Add.Name");
    expect(visible).toContain("Elo");
    expect(visible).toContain("Engines.Add.ImageFile");
    expect(visible).toContain("Submit");
  });

  it("detects the engine from the chosen binary and fills name and path", async () => {
    mocks.open.mockResolvedValue("/usr/bin/engine");
    mocks.getEngineConfig.mockResolvedValue({ status: "ok", data: config });
    const view = mount(() => {});

    click(view.binaryButton);

    await waitFor(() => expect(mocks.getEngineConfig).toHaveBeenCalledWith("/usr/bin/engine"));
    expect(mocks.open).toHaveBeenCalledWith({ multiple: false, filters: [] });
    expect(text(view.container)).toContain("/usr/bin/engine");
    expect(nameInput(view.form).value).toBe("Detected Engine");
  });

  it("filters executables on windows", async () => {
    mocks.os = "windows";
    mocks.open.mockResolvedValue("engine.exe");
    mocks.getEngineConfig.mockResolvedValue({ status: "ok", data: config });
    const view = mount(() => {});

    click(view.binaryButton);

    await waitFor(() =>
      expect(mocks.open).toHaveBeenCalledWith({
        multiple: false,
        filters: [{ name: "Executable Files", extensions: ["exe"] }],
      }),
    );
  });

  it("keeps the form untouched when the dialog is cancelled", async () => {
    mocks.open.mockResolvedValue(null);
    const view = mount(() => {});

    click(view.binaryButton);

    await waitFor(() => expect(mocks.open).toHaveBeenCalled());
    expect(mocks.getEngineConfig).not.toHaveBeenCalled();
    expect(nameInput(view.form).value).toBe("");
  });

  it("stores the chosen image", async () => {
    mocks.open.mockResolvedValue("/images/engine.png");
    const view = mount(() => {});

    click(view.imageButton);

    await waitFor(() => expect(text(view.container)).toContain("/images/engine.png"));
    expect(mocks.open).toHaveBeenCalledWith({
      multiple: false,
      filters: [{ name: "Image", extensions: ["png", "jpeg"] }],
    });
  });

  it("submits the values with loaded flag and the required settings of the detected config", async () => {
    const submitted = vi.fn<(values: LocalEngine) => void>();
    mocks.open.mockResolvedValue("/usr/bin/engine");
    mocks.getEngineConfig.mockResolvedValue({ status: "ok", data: config });
    const view = mount(submitted);

    click(view.binaryButton);
    await waitFor(() => expect(mocks.getEngineConfig).toHaveBeenCalled());

    click(view.submitButton);

    await waitFor(() => expect(submitted).toHaveBeenCalledTimes(1));
    expect(submitted.mock.calls[0][0]).toEqual({
      ...initialValues(),
      name: "Detected Engine",
      path: "/usr/bin/engine",
      loaded: true,
      // Required settings only, at their defaults; buttons are dropped.
      settings: [
        { name: "MultiPV", value: 1 },
        { name: "Threads", value: 2 },
        { name: "Hash", value: 128 },
      ],
    });
  });

  it("submits empty settings when no binary was detected", async () => {
    const submitted = vi.fn<(values: LocalEngine) => void>();
    const view = mount(submitted);

    click(view.submitButton);

    await waitFor(() => expect(submitted).toHaveBeenCalledTimes(1));
    expect(submitted.mock.calls[0][0]).toMatchObject({ path: "", loaded: true, settings: [] });
  });
});
