import { describe, expect, it } from "vitest";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { buildExportMap, rewriteSource } from "./split-atoms-imports.mjs";

const MAP = {
  activeTabAtom: "@/state/atoms/tabs",
  moveMethodAtom: "@/state/atoms/preferences/board",
  enginesAtom: "@/state/atoms/engines",
  PracticeData: "@/state/atoms/practice",
  RecentFile: "@/application/recent-files/RecentFilesPort",
};

describe("rewriteSource", () => {
  it("splits a single-line import into one statement per module, sorted by specifier", () => {
    const out = rewriteSource(
      `import { activeTabAtom, moveMethodAtom } from "@/state/atoms";\n`,
      MAP,
    );
    expect(out).toBe(
      `import { moveMethodAtom } from "@/state/atoms/preferences/board";\n` +
        `import { activeTabAtom } from "@/state/atoms/tabs";\n`,
    );
  });

  it("rewrites a multi-line import with trailing comma", () => {
    const out = rewriteSource(
      `import {\n  activeTabAtom,\n  moveMethodAtom,\n} from "@/state/atoms";\n`,
      MAP,
    );
    expect(out).toBe(
      `import { moveMethodAtom } from "@/state/atoms/preferences/board";\n` +
        `import { activeTabAtom } from "@/state/atoms/tabs";\n`,
    );
  });

  it("keeps import type as import type", () => {
    const out = rewriteSource(`import type { PracticeData } from "@/state/atoms";\n`, MAP);
    expect(out).toBe(`import type { PracticeData } from "@/state/atoms/practice";\n`);
  });

  it("keeps per-specifier type markers", () => {
    const out = rewriteSource(
      `import { type PracticeData, activeTabAtom } from "@/state/atoms";\n`,
      MAP,
    );
    expect(out).toBe(
      `import { type PracticeData } from "@/state/atoms/practice";\n` +
        `import { activeTabAtom } from "@/state/atoms/tabs";\n`,
    );
  });

  it("keeps as aliases", () => {
    const out = rewriteSource(`import { activeTabAtom as Tab } from "@/state/atoms";\n`, MAP);
    expect(out).toBe(`import { activeTabAtom as Tab } from "@/state/atoms/tabs";\n`);
  });

  it("rewrites export type statements", () => {
    const out = rewriteSource(`export type { PracticeData } from "@/state/atoms";\n`, MAP);
    expect(out).toBe(`export type { PracticeData } from "@/state/atoms/practice";\n`);
  });

  it("moves only specifiers in `only` and leaves a remainder", () => {
    const out = rewriteSource(
      `import { activeTabAtom, moveMethodAtom, enginesAtom } from "@/state/atoms";\n`,
      MAP,
      { only: ["@/state/atoms/tabs"] },
    );
    expect(out).toBe(
      `import { activeTabAtom } from "@/state/atoms/tabs";\n` +
        `import { moveMethodAtom, enginesAtom } from "@/state/atoms";\n`,
    );
  });

  it("drops the remainder when everything moves", () => {
    const out = rewriteSource(
      `import { activeTabAtom, moveMethodAtom } from "@/state/atoms";\n`,
      MAP,
      { only: ["@/state/atoms/tabs", "@/state/atoms/preferences/board"] },
    );
    expect(out).toBe(
      `import { moveMethodAtom } from "@/state/atoms/preferences/board";\n` +
        `import { activeTabAtom } from "@/state/atoms/tabs";\n`,
    );
  });

  it("maps RecentFile to the port module with a RecentFileRecord specifier", () => {
    expect(rewriteSource(`import { RecentFile } from "@/state/atoms";\n`, MAP)).toBe(
      `import { type RecentFileRecord as RecentFile } from "@/application/recent-files/RecentFilesPort";\n`,
    );
    expect(rewriteSource(`import { RecentFile as RF } from "@/state/atoms";\n`, MAP)).toBe(
      `import { type RecentFileRecord as RF } from "@/application/recent-files/RecentFilesPort";\n`,
    );
    expect(rewriteSource(`import type { RecentFile } from "@/state/atoms";\n`, MAP)).toBe(
      `import type { RecentFileRecord as RecentFile } from "@/application/recent-files/RecentFilesPort";\n`,
    );
  });

  it("throws for names missing from the map", () => {
    expect(() => rewriteSource(`import { nope } from "@/state/atoms";\n`, MAP)).toThrow(/nope/);
  });

  it("returns the identical string when there is no barrel import", () => {
    const src = `const x = 1;\nconsole.log("@/state/atoms");\n`;
    expect(rewriteSource(src, MAP)).toBe(src);
  });

  it("leaves a statement untouched when --only moves none of its names", () => {
    const src = `import {\n  activeTabAtom,\n} from "@/state/atoms";\n`;
    expect(rewriteSource(src, MAP, { only: ["@/state/atoms/engines"] })).toBe(src);
  });

  it("rewrites the relative ./state/atoms import used by App.tsx", () => {
    const out = rewriteSource(`import { activeTabAtom } from "./state/atoms";\n`, MAP);
    expect(out).toBe(`import { activeTabAtom } from "@/state/atoms/tabs";\n`);
  });

  it("leaves dynamic imports alone", () => {
    const src = `const p = import("@/state/atoms");\n`;
    expect(rewriteSource(src, MAP)).toBe(src);
  });
});

describe("buildExportMap", () => {
  it("maps names from the real atoms directory", () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const map = buildExportMap(join(here, "..", "..", "src", "state", "atoms"));
    expect(map.get("tabsAtom")).toBe("@/state/atoms/tabs");
    expect(map.get("moveMethodAtom")).toBe("@/state/atoms/preferences/board");
    expect(map.get("tabValue")).toBe("@/state/atoms/tabScoped");
  });
});
