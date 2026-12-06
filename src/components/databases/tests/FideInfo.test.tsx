import { MantineProvider } from "@mantine/core";
import { SWRConfig } from "swr";
import { beforeEach, describe, expect, it, vi } from "vitest";
import FideInfo from "../FideInfo";
import { act, click, render, text } from "@/tests/harness";

const mocks = vi.hoisted(() => ({
  getFidePlayer: vi.fn<() => Promise<unknown>>(),
}));

vi.mock("@/utils/lichess/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/utils/lichess/api")>()),
  getFidePlayer: mocks.getFidePlayer,
}));
vi.mock("mantine-flagpack", () => ({
  NOFlag: () => <svg data-testid="flag" />,
  ALFlag: () => <svg data-testid="other-flag" />,
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

type FidePlayer = {
  id: number;
  name: string;
  federation?: string;
  title?: string;
  year?: number;
  photo?: { small?: string };
  standard?: number;
  rapid?: number;
  blitz?: number;
};

const carlsen: FidePlayer = {
  id: 123,
  name: "Magnus Carlsen",
  federation: "NOR",
  title: "GM",
  year: 1990,
  photo: { small: "/photo.jpg" },
  standard: 2837,
  rapid: 2818,
  blitz: 2854,
};

function renderInfo(opened: boolean, name = "Magnus Carlsen") {
  const setOpened = vi.fn<(opened: boolean) => void>();
  const view = render(
    <MantineProvider>
      <SWRConfig value={{ provider: () => new Map() }}>
        <FideInfo opened={opened} setOpened={setOpened} name={name} />
      </SWRConfig>
    </MantineProvider>,
  );
  return { ...view, setOpened };
}

beforeEach(() => {
  vi.clearAllMocks();
  document.body.innerHTML = "";
  mocks.getFidePlayer.mockResolvedValue(carlsen);
});

describe("FideInfo", () => {
  it("does not look anybody up while the modal is closed", () => {
    renderInfo(false);

    expect(mocks.getFidePlayer).not.toHaveBeenCalled();
  });

  it("looks the player up by name", async () => {
    renderInfo(true);
    await act(async () => {});

    expect(mocks.getFidePlayer).toHaveBeenCalledWith("Magnus Carlsen");
  });

  it("shows the loading placeholder", () => {
    mocks.getFidePlayer.mockReturnValue(new Promise(() => {}));
    renderInfo(true);

    expect(text(document.body)).toContain("Common.Loading");
  });

  it("shows the profile, the federation flag and the ratings", async () => {
    renderInfo(true);
    await act(async () => {});

    const label = text(document.body);
    expect(label).toContain("Magnus Carlsen");
    expect(label).toContain("GM");
    expect(label).toContain("Norway");
    expect(label).toContain("Databases.FIDE.Born");
    expect(label).toContain("2837");
    expect(label).toContain("2818");
    expect(label).toContain("2854");
    expect(document.body.querySelector('[data-testid="flag"]')).not.toBeNull();
    expect(document.body.querySelector('[data-testid="other-flag"]')).toBeNull();
  });

  it("links to the FIDE profile", async () => {
    renderInfo(true);
    await act(async () => {});

    const link = document.body.querySelector('a[href="https://ratings.fide.com/profile/123"]');
    expect(link).not.toBeNull();
    expect(link?.getAttribute("target")).toBe("_blank");
  });

  it("notes the closest match when the searched name differs", async () => {
    renderInfo(true, "Magnus Carleson");
    await act(async () => {});

    expect(text(document.body)).toContain("Databases.FIDE.ClosestMatchTo");
    expect(text(document.body)).toContain("Magnus Carleson");
  });

  it("hides the title, the flag, the birth year and the photo when they are missing", async () => {
    mocks.getFidePlayer.mockResolvedValue({
      id: 9,
      name: "Magnus Carlsen",
      standard: 0,
    });
    renderInfo(true);
    await act(async () => {});

    const label = text(document.body);
    expect(label).not.toContain("GM");
    expect(label).not.toContain("Norway");
    expect(label).not.toContain("Databases.FIDE.Born");
    expect(document.body.querySelector('[data-testid="flag"]')).toBeNull();
    // a zero rating reads as "not rated"
    expect(label).toContain("Databases.FIDE.NotRated");
    expect(document.body.querySelector('[class*="mantine-Avatar"]')).toBeNull();
  });

  it("reports a player that was not found", async () => {
    mocks.getFidePlayer.mockResolvedValue(undefined);
    renderInfo(true);
    await act(async () => {});

    expect(text(document.body)).toContain("Databases.FIDE.PlayerNotFound");
    expect(document.body.querySelector('a[href^="https://ratings.fide.com"]')).toBeNull();
  });

  it("reports a failed search", async () => {
    mocks.getFidePlayer.mockRejectedValue(new Error("offline"));
    renderInfo(true);
    await act(async () => {});

    expect(text(document.body)).toContain("Databases.FIDE.SearchError");
    expect(text(document.body)).toContain("offline");
  });

  it("closes the modal", async () => {
    const { setOpened } = renderInfo(true);
    await act(async () => {});

    click(document.body.querySelector('[class*="mantine-Modal-close"]') as Element);

    expect(setOpened).toHaveBeenCalledWith(false);
  });
});
