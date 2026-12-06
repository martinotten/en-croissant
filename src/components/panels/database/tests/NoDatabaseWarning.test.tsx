import { MantineProvider } from "@mantine/core";
import { describe, expect, it, vi } from "vitest";
import NoDatabaseWarning from "../NoDatabaseWarning";
import { render, text } from "@/tests/harness";

vi.mock("@tanstack/react-router", () => ({
  Link: ({ to, children }: { to: string; children: React.ReactNode }) => (
    <a href={to}>{children}</a>
  ),
}));
vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (key: string) => key }) }));

describe("NoDatabaseWarning", () => {
  it("explains the missing reference and links to the databases page", () => {
    const { container } = render(
      <MantineProvider>
        <NoDatabaseWarning />
      </MantineProvider>,
    );

    const label = text(container);
    expect(label).toContain("Board.Database.NoReference1");
    expect(label).toContain("Board.Database.NoReference2");
    expect(label).toContain("Board.Database.SelectReference");
    expect(label).toContain("Board.Database.NoReference3");
    expect(container.querySelector("a")?.getAttribute("href")).toBe("/databases");
  });
});
