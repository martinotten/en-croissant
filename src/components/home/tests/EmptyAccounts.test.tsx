import { MantineProvider } from "@mantine/core";
import { expect, test, vi } from "vitest";
import { EmptyAccounts } from "@/components/home/EmptyAccounts";
import { click, render } from "@/tests/harness";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

function visibleText(container: HTMLElement) {
  const clone = container.cloneNode(true) as HTMLElement;
  for (const style of clone.querySelectorAll("style")) style.remove();
  return clone.textContent ?? "";
}

test("explains that there are no accounts yet", () => {
  const { container } = render(
    <MantineProvider>
      <EmptyAccounts onAddAccount={vi.fn<() => void>()} />
    </MantineProvider>,
  );

  expect(visibleText(container)).toContain("Home.Accounts.Empty.Title");
  expect(visibleText(container)).toContain("Home.Accounts.Empty.Description");
  expect(visibleText(container)).toContain("Home.Accounts.Add");
  expect(container.querySelector("svg")).not.toBeNull();
});

test("reports the add account click", () => {
  const onAddAccount = vi.fn<() => void>();
  const { container } = render(
    <MantineProvider>
      <EmptyAccounts onAddAccount={onAddAccount} />
    </MantineProvider>,
  );

  click(container.querySelector("button") as HTMLButtonElement);

  expect(onAddAccount).toHaveBeenCalledTimes(1);
});
