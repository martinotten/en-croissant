import { describe, expect, it } from "vitest";
import type { FeedbackText } from "@/application/feedback/feedback";
import { createFeedbackTextTranslator } from "../mantineFeedback";

const cases: [FeedbackText, string][] = [
  [{ key: "Feedback.GenericError" }, "Error"],
  [{ key: "Feedback.CommandLineOpenFailed" }, "Failed to open file"],
  [{ key: "Feedback.ImportingGame" }, "Importing game"],
  [
    { key: "Feedback.LoadingGameFrom", params: { url: "https://x" } },
    "Loading game from https://x...",
  ],
  [{ key: "Feedback.ImportSuccessful" }, "Import successful"],
  [{ key: "Feedback.ImportSuccessfulMessage" }, "Game imported successfully"],
  [{ key: "Feedback.ImportFailed" }, "Import failed"],
  [{ key: "Feedback.ImportError" }, "Import error"],
  [{ key: "Feedback.DeepLinkMissingUrl" }, "No URL parameter provided in encroissant://import"],
  [{ key: "Feedback.DeepLinkMissingPgn" }, "No PGN data found"],
  [{ key: "Feedback.ChessComEventUrlNotSupported" }, "Event URLs not supported"],
  [
    { key: "Feedback.ChessComEventUrlNotSupportedMessage" },
    "Event URLs cannot be imported directly. Please import the PGN instead.",
  ],
  [{ key: "Feedback.ChessComUnsupportedUrl" }, "Unsupported URL format"],
  [
    { key: "Feedback.ChessComUnsupportedUrlMessage" },
    "The URL format is not recognized. Please use a direct game link like https://www.chess.com/game/live/12345",
  ],
  [{ key: "Feedback.ChessComFetchFailed" }, "Failed to fetch Chess.com game"],
  [
    { key: "Feedback.ChessComGameNotFound", params: { url: "https://x" } },
    'Could not find game "https://x" on chess.com',
  ],
  [
    { key: "Feedback.ChessComInvalidResponse", params: { url: "https://x" } },
    'Invalid response for "https://x" on chess.com',
  ],
  [{ key: "Feedback.ChessComAccountFetchFailed" }, "Failed to fetch Chess.com account"],
  [
    { key: "Feedback.ChessComAccountNotFound", params: { username: "alice" } },
    'Could not find account "alice" on chess.com',
  ],
  [
    { key: "Feedback.ChessComAccountInvalidResponse", params: { username: "alice" } },
    'Invalid response for "alice" on chess.com',
  ],
  [{ key: "Feedback.LichessAccountFetchFailed" }, "Failed to fetch Lichess account"],
  [
    { key: "Feedback.LichessAccountNotFound", params: { username: "alice" } },
    'Could not find account "alice" on lichess.org',
  ],
  [{ key: "Feedback.ChessComGamesFetchFailed" }, "Failed to fetch Chess.com games"],
  [
    { key: "Feedback.ChessComGamesNotFound", params: { username: "alice", archive: "2024/01" } },
    'Could not find games for "alice" on chess.com for 2024/01',
  ],
  [{ key: "Feedback.ErrorDetails", params: { message: "boom" } }, "boom"],
];

describe("createFeedbackTextTranslator", () => {
  it.each(cases)("translates %j through i18next", (text) => {
    const calls: unknown[][] = [];
    const translate = createFeedbackTextTranslator({
      t: (...args: unknown[]) => {
        calls.push(args);
        return "translated";
      },
    } as never);

    expect(translate(text)).toBe("translated");
    expect(calls).toHaveLength(1);
    expect(calls[0][0]).toBe(text.key);
  });

  it.each(cases)("falls back to the default copy for %j", (text, expected) => {
    const translate = createFeedbackTextTranslator({
      t: () => "",
    } as never);

    expect(translate(text)).toBe(expected);
  });

  it.each(cases)("passes params with escaping disabled for %j", (text, expected) => {
    const seen: unknown[] = [];
    const translate = createFeedbackTextTranslator({
      t: (...args: unknown[]) => {
        seen.push(args[1]);
        return "translated";
      },
    } as never);

    translate(text);

    const options = seen[0] as Record<string, unknown> | undefined;
    if ("params" in text) {
      expect(options).toMatchObject({ interpolation: { escapeValue: false } });
      expect(options).toMatchObject(text.params);
      const template = String(options?.defaultValue);
      for (const name of Object.keys(text.params)) {
        expect(template).toContain(name);
      }
    } else {
      // Without params there is nothing to interpolate, so the only option is
      // the English fallback used when the translation is missing.
      expect(options).toEqual({ defaultValue: expected });
    }
  });

  it("returns undefined for an unknown key", () => {
    const translate = createFeedbackTextTranslator({ t: () => "x" } as never);

    expect(translate({ key: "Feedback.Unknown" } as never)).toBeUndefined();
  });
});
