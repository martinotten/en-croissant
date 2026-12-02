import { MantineProvider } from "@mantine/core";
import { SWRConfig } from "swr";
import { expect, test, vi } from "vitest";
import LocalImage from "@/components/common/LocalImage";
import { render, waitFor } from "@/tests/harness";

const convertFileSrc = vi.hoisted(() =>
  vi.fn<(path: string) => string>((path) => `asset://localhost/${encodeURIComponent(path)}`),
);

vi.mock("@tauri-apps/api/core", () => ({ convertFileSrc }));

function mount(props: { src?: string; alt?: string }) {
  const { container } = render(
    <MantineProvider>
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <LocalImage {...props} />
      </SWRConfig>
    </MantineProvider>,
  );
  return container.querySelector("img") as HTMLImageElement;
}

test("passes remote images straight through", async () => {
  const img = mount({ src: "https://example.test/piece.png", alt: "piece" });

  await waitFor(() => expect(img.getAttribute("src")).toBe("https://example.test/piece.png"));
  expect(convertFileSrc).not.toHaveBeenCalled();
  expect(img.getAttribute("alt")).toBe("piece");
});

test("resolves local paths through the tauri asset protocol", async () => {
  const img = mount({ src: "/home/me/pictures/board.png" });

  await waitFor(() =>
    expect(img.getAttribute("src")).toBe(
      `asset://localhost/${encodeURIComponent("/home/me/pictures/board.png")}`,
    ),
  );
  expect(convertFileSrc).toHaveBeenCalledWith("/home/me/pictures/board.png");
});

test("renders without a source when none is given", () => {
  const img = mount({});

  expect(convertFileSrc).not.toHaveBeenCalled();
  expect(img.hasAttribute("src")).toBe(false);
});
