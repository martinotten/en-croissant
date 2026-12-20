import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import MigrationExport from "@/components/settings/MigrationExport";
import { act, click, flush, render, text, waitFor } from "@/tests/harness";

const exportMigrationFile = vi.hoisted(() =>
  vi.fn<
    (options: { includeSessionSnapshot?: boolean }) => Promise<
      | { status: "cancelled" }
      | {
          status: "exported";
          path: string;
          summary: {
            localEntries: number;
            snapshotIncluded: boolean;
            treeCount: number;
            missingTreeCount: number;
          };
        }
    >
  >(),
);

vi.mock("@/adapters/session/migrationExport", () => ({ exportMigrationFile }));
vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (key: string, values?: Record<string, unknown>) =>
      values ? `${key}:${JSON.stringify(values)}` : key,
  }),
}));

function mount() {
  const { container } = render(
    <MantineProvider>
      <MigrationExport />
    </MantineProvider>,
  );
  return {
    container,
    checkbox: container.querySelector('input[type="checkbox"]') as HTMLInputElement,
    button: container.querySelector('[data-testid="migration-export-button"]') as HTMLButtonElement,
  };
}

test("warns about private data and excluded credentials", () => {
  const { container } = mount();
  const visible = text(container);

  expect(visible).toContain("Settings.Privacy.Migration.Private");
  expect(visible).toContain("Settings.Privacy.Migration.Credentials");
  expect(visible).toContain("Settings.Privacy.Migration.Snapshot");
});

test("keeps the session snapshot unchecked unless explicitly chosen", async () => {
  exportMigrationFile.mockResolvedValue({ status: "cancelled" });
  const { checkbox, button } = mount();

  expect(checkbox.checked).toBe(false);
  await act(async () => {
    click(button);
  });
  await waitFor(() => expect(exportMigrationFile).toHaveBeenCalledTimes(1));
  expect(exportMigrationFile).toHaveBeenCalledWith({ includeSessionSnapshot: false });
  await flush();
  expect(button.disabled).toBe(false);
});

test("requests the snapshot only after the user opts in", async () => {
  exportMigrationFile.mockResolvedValue({ status: "cancelled" });
  const { checkbox, button } = mount();

  click(checkbox);
  expect(checkbox.checked).toBe(true);
  await act(async () => {
    click(button);
  });

  await waitFor(() =>
    expect(exportMigrationFile).toHaveBeenCalledWith({ includeSessionSnapshot: true }),
  );
  await flush();
});

test("shows exported summary and skipped discarded sessions", async () => {
  exportMigrationFile.mockResolvedValue({
    status: "exported",
    path: "/tmp/export.json",
    summary: {
      localEntries: 3,
      snapshotIncluded: true,
      treeCount: 1,
      missingTreeCount: 2,
    },
  });
  const { container, button } = mount();

  await act(async () => {
    click(button);
  });
  await waitFor(() => expect(text(container)).toContain("Settings.Privacy.Migration.Success"));

  const status = container.querySelector('[role="status"]') as HTMLElement;
  expect(text(status)).toContain('"localCount":3');
  expect(text(status)).toContain('"treeCount":1');
  expect(text(status)).toContain("/tmp/export.json");
  expect(text(status)).toContain("Settings.Privacy.Migration.Snapshot.Unavailable");
  expect(text(status)).toContain('"count":2');
});

test("hides the unavailable note when every open tree was captured", async () => {
  exportMigrationFile.mockResolvedValue({
    status: "exported",
    path: "/tmp/export.json",
    summary: {
      localEntries: 1,
      snapshotIncluded: true,
      treeCount: 1,
      missingTreeCount: 0,
    },
  });
  const { container, button } = mount();

  await act(async () => {
    click(button);
  });
  await waitFor(() => expect(text(container)).toContain("Settings.Privacy.Migration.Success"));
  expect(text(container)).not.toContain("Settings.Privacy.Migration.Snapshot.Unavailable");
});

test("shows a failed export and allows retrying", async () => {
  exportMigrationFile.mockRejectedValueOnce(new Error("disk full"));
  const { container, button } = mount();

  await act(async () => {
    click(button);
  });
  await waitFor(() => expect(text(container)).toContain("Settings.Privacy.Migration.Failed"));

  const alert = container.querySelector('[role="alert"]') as HTMLElement;
  expect(text(alert)).toContain("disk full");
  expect(button.disabled).toBe(false);

  exportMigrationFile.mockResolvedValueOnce({ status: "cancelled" });
  await act(async () => {
    click(button);
  });
  await waitFor(() => expect(exportMigrationFile).toHaveBeenCalledTimes(2));
  await flush();
  expect(container.querySelector('[role="alert"]')).toBeNull();
});
