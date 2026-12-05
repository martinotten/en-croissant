import { MantineProvider } from "@mantine/core";
import { SWRConfig } from "swr";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Engine } from "@/utils/engines";
import { render, waitFor } from "@/tests/harness";
import EngineName from "../EngineName";

const mocks = vi.hoisted(() => ({
  fileExists: vi.fn<(path: string) => Promise<{ status: "ok" | "error"; error?: string }>>(),
}));

vi.mock("@/adapters/tauri/engineCompatibility", () => ({
  fileExists: mocks.fileExists,
  getEngineConfig: vi.fn<(path: string) => Promise<{ status: "ok"; data: unknown }>>(),
}));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

const localEngine: Engine = {
  type: "local",
  id: "engine-1",
  name: "Stockfish",
  version: "17.0",
  path: "/usr/local/bin/stockfish",
};

const cloudEngine: Engine = {
  type: "chessdb",
  id: "cloud-1",
  name: "ChessDB",
  url: "https://chessdb.cn",
};

function mount(engine: Engine) {
  const { container } = render(
    <MantineProvider>
      {/* A fresh SWR cache per mount keeps the file-exists lookup isolated. */}
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <EngineName engine={engine} />
      </SWRConfig>
    </MantineProvider>,
  );
  return { container };
}

beforeEach(() => {
  mocks.fileExists.mockReset();
});

describe("EngineName", () => {
  it("shows the name and the binary's file name for an installed local engine", async () => {
    mocks.fileExists.mockResolvedValue({ status: "ok" });
    const { container } = mount(localEngine);

    await waitFor(() => expect(mocks.fileExists).toHaveBeenCalledWith("/usr/local/bin/stockfish"));
    const visible = container.textContent ?? "";
    expect(visible).toContain("Stockfish");
    expect(visible).toContain("stockfish");
    expect(visible).not.toContain("(file missing)");
    expect(container.querySelector("img")).toBeNull();
  });

  it("flags a missing binary", async () => {
    mocks.fileExists.mockResolvedValue({ status: "error", error: "not found" });
    const { container } = mount(localEngine);

    await waitFor(() => expect(container.textContent).toContain("(file missing)"));
    expect(container.textContent).toContain("Stockfish");
  });

  it("shows the url for a cloud engine without checking the file system", async () => {
    const { container } = mount(cloudEngine);

    await waitFor(() => expect(container.textContent).toContain("https://chessdb.cn"));
    expect(container.textContent).toContain("ChessDB");
    expect(container.textContent).not.toContain("(file missing)");
    expect(mocks.fileExists).not.toHaveBeenCalled();
  });

  it("shows the engine image when one is set", async () => {
    mocks.fileExists.mockResolvedValue({ status: "ok" });
    const { container } = mount({ ...localEngine, image: "https://example.com/stockfish.png" });

    await waitFor(() => expect(container.querySelector("img")).not.toBeNull());
    expect(container.querySelector("img")?.getAttribute("src")).toBe(
      "https://example.com/stockfish.png",
    );
  });
});
