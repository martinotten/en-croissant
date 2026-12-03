import { MantineProvider } from "@mantine/core";
import { createInstance } from "i18next";
import { I18nextProvider } from "react-i18next";
import { expect, test, vi, beforeEach } from "vitest";
import ErrorComponent from "@/components/ErrorComponent";
import { click, flush, render, text } from "@/tests/harness";

const navigate = vi.hoisted(() =>
  vi.fn<(options: { to: string }) => Promise<void>>().mockResolvedValue(undefined),
);
vi.mock("@tanstack/react-router", () => ({ useNavigate: () => navigate }));

const clipboard = vi.hoisted(() => ({ writeText: vi.fn() }));

function mount(error: unknown) {
  const rendered = render(
    <MantineProvider>
      <ErrorComponent error={error} />
    </MantineProvider>,
  );
  return rendered;
}

beforeEach(() => {
  navigate.mockClear();
  clipboard.writeText.mockReset().mockResolvedValue(undefined);
  Object.defineProperty(globalThis.navigator, "clipboard", {
    value: clipboard,
    configurable: true,
  });
});

test("renders an Error's name, message and stack", () => {
  const error = new TypeError("boom");
  error.stack = "TypeError: boom\n    at foo (bar.ts:1:1)";
  const { container } = mount(error);

  expect(text(container)).toContain("TypeError: boom");
  expect(text(container)).toContain("at foo (bar.ts:1:1)");
});

test("renders the error cause when present", () => {
  const error = new Error("outer", { cause: "root cause" });
  const { container } = mount(error);

  expect(text(container)).toContain("root cause");
});

test("serializes an object cause as JSON", () => {
  const error = new Error("outer", { cause: { code: 42, detail: "x" } });
  const { container } = mount(error);

  expect(text(container)).toContain('{"code":42,"detail":"x"}');
});

test("falls back to String() when the cause cannot be serialized", () => {
  const circular: Record<string, unknown> = {};
  circular.self = circular;
  const error = new Error("outer", { cause: circular });
  const { container } = mount(error);

  expect(text(container)).toContain("[object Object]");
});

test("renders a non-Error value as an unexpected error", () => {
  const { container } = mount("plain failure");

  expect(text(container)).toContain("plain failure");
  expect(text(container)).toContain("Error.Unexpected");
});

test("serializes a non-Error object as JSON", () => {
  const { container } = mount({ code: 7 });

  expect(text(container)).toContain('{"code":7}');
});

test("renders nothing extra for a null error", () => {
  const { container } = mount(null);

  expect(text(container)).toContain("Error.Unexpected");
});

test("copy button copies message and stack and shows the copied label", async () => {
  const error = new Error("copy me");
  error.stack = "Error: copy me\n    at baz (baz.ts:9:9)";
  const { container } = mount(error);

  const copyButton = Array.from(container.querySelectorAll("button")).find((b) =>
    b.textContent?.includes("Error.CopyStackTrace"),
  ) as HTMLButtonElement;
  click(copyButton);
  await flush();

  expect(clipboard.writeText).toHaveBeenCalledWith(
    "copy me\nError: copy me\n    at baz (baz.ts:9:9)",
  );
  expect(text(container)).toContain("Common.Copied");
});

test("copy button is hidden for non-Error values", () => {
  const { container } = mount("nope");

  expect(text(container)).not.toContain("Error.CopyStackTrace");
});

test("reload button navigates home", () => {
  const { container } = mount(new Error("x"));

  const reload = Array.from(container.querySelectorAll("button")).find((b) =>
    b.textContent?.includes("Menu.View.Reload"),
  ) as HTMLButtonElement;
  click(reload);

  expect(navigate).toHaveBeenCalledWith({ to: "/" });
});

test("report-issue anchors point at github and discord", async () => {
  const i18n = createInstance();
  await i18n.init({
    lng: "en-US",
    keySeparator: false,
    resources: {
      "en-US": {
        translation: {
          "Error.ReportIssue":
            "Please report this on <github>GitHub</github> or on the <discord>Discord server</discord>",
        },
      },
    },
  });
  const { container } = render(
    <MantineProvider>
      <I18nextProvider i18n={i18n}>
        <ErrorComponent error={new Error("x")} />
      </I18nextProvider>
    </MantineProvider>,
  );

  const hrefs = Array.from(container.querySelectorAll("a")).map((a) => a.getAttribute("href"));
  expect(hrefs.some((h) => h?.startsWith("https://github.com/"))).toBe(true);
  expect(hrefs.some((h) => h?.startsWith("https://discord.com/"))).toBe(true);
});
