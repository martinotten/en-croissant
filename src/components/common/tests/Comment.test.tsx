import { MantineProvider } from "@mantine/core";
import { expect, test } from "vitest";
import Comment from "@/components/common/Comment";
import { render, text } from "@/tests/harness";

function mount(comment: string) {
  const { container } = render(
    <MantineProvider>
      <Comment comment={comment} />
    </MantineProvider>,
  );
  return container;
}

test("renders plain text as text without markdown processing", () => {
  const container = mount("  A quiet move.  ");

  expect(text(container)).toBe("A quiet move.");
  expect(container.querySelector("p")).toBeNull();
});

test("renders markdown formatting", () => {
  const container = mount("**bold** move");

  expect(container.querySelector("strong")?.textContent).toBe("bold");
});

test("converts tiptap underline markers into real underlines", () => {
  const container = mount("play ++this++ now");

  expect(container.querySelector("u")?.textContent).toBe("this");
});

test("opens links in a new tab", () => {
  const container = mount("[docs](https://example.test/docs)");

  const link = container.querySelector("a");
  expect(link?.getAttribute("href")).toBe("https://example.test/docs");
  expect(link?.getAttribute("target")).toBe("_blank");
  expect(link?.getAttribute("rel")).toBe("noreferrer");
});

test("keeps a single formatted line inline and wraps a multi line comment in a block", () => {
  const inline = mount("*one* line");
  const block = mount("*one*\n*line*");

  expect(inline.querySelector("p")).toBeNull();
  expect(inline.querySelector("span em")?.textContent).toBe("one");

  expect(block.querySelectorAll("p")).toHaveLength(1);
  expect(block.querySelectorAll("em")).toHaveLength(2);
});
