import { describe, expect, it, vi } from "vitest";
import { createFeedbackTextTranslator, createMantineFeedbackPort } from "../mantineFeedback";

type Translator = Parameters<typeof createFeedbackTextTranslator>[0];

const translatorWith = (values: Record<string, string>) =>
    ({ t: (key: string) => values[key] ?? "" }) as unknown as Translator;

describe("createFeedbackTextTranslator", () => {
    it("translates a message without parameters", () => {
        const translate = createFeedbackTextTranslator(translatorWith({ "Feedback.GenericError": "Fehler" }));

        expect(translate({ key: "Feedback.GenericError" })).toBe("Fehler");
    });

    it("falls back to the english default when the key is missing", () => {
        const translate = createFeedbackTextTranslator(translatorWith({}));

        expect(translate({ key: "Feedback.ImportSuccessful" })).toBe("Import successful");
    });

    it("interpolates parameters", () => {
        const translate = createFeedbackTextTranslator(translatorWith({}));

        expect(translate({ key: "Feedback.LoadingGameFrom", params: { url: "https://x.test" } })).toBe(
            "Loading game from https://x.test...",
        );
        expect(
            translate({
                key: "Feedback.ChessComGamesNotFound",
                params: { username: "alice", archive: "2024-01" },
            }),
        ).toBe('Could not find games for "alice" on chess.com for 2024-01');
    });

    it("falls back to the parameter when the translated detail is empty", () => {
        const translate = createFeedbackTextTranslator(translatorWith({}));

        expect(translate({ key: "Feedback.ErrorDetails", params: { message: "boom" } })).toBe("boom");
    });
});

describe("createMantineFeedbackPort", () => {
    const message = { title: { key: "Feedback.ImportingGame" } as const, message: { key: "Feedback.ImportSuccessful" } as const };
    const translate = (text: { key: string }) => text.key;

    function createPort() {
        const driver = { show: vi.fn(), update: vi.fn() };
        return { driver, port: createMantineFeedbackPort(driver, translate) };
    }

    it("shows an id-less notification without a close handler", () => {
        const { driver, port } = createPort();

        port.show(null, message);

        expect(driver.show).toHaveBeenCalledExactlyOnceWith({
            title: "Feedback.ImportingGame",
            message: "Feedback.ImportSuccessful",
        });
    });

    it("tracks notifications with an id and forgets them once closed", () => {
        const { driver, port } = createPort();

        port.show("job-1", { ...message, tone: "loading", timeout: 3000 });
        const shown = driver.show.mock.calls[0][0];

        expect(shown).toMatchObject({
            id: "job-1",
            loading: true,
            autoClose: 3000,
            onClose: expect.any(Function),
        });

        port.update("job-1", { ...message, tone: "success", icon: "success" });
        expect(driver.update).toHaveBeenCalledWith(
            expect.objectContaining({ id: "job-1", color: "green", loading: false, icon: expect.anything() }),
        );

        shown.onClose();
        driver.update.mockClear();
        port.update("job-1", message);
        expect(driver.update).not.toHaveBeenCalled();
    });

    it("ignores updates for unknown notifications", () => {
        const { driver, port } = createPort();

        port.update("unknown", message);

        expect(driver.update).not.toHaveBeenCalled();
    });

    it("updates a tracked notification on failure", () => {
        const { driver, port } = createPort();

        port.show("job-1", message);
        port.fail("job-1", message);

        expect(driver.update).toHaveBeenCalledWith(
            expect.objectContaining({ id: "job-1", color: "red" }),
        );
    });

    it("shows a new notification when failing without a tracked id", () => {
        const { driver, port } = createPort();

        port.fail("job-2", message);

        expect(driver.show).toHaveBeenCalledWith(expect.objectContaining({ id: "job-2", color: "red" }));
    });

    it("maps an error icon", () => {
        const { driver, port } = createPort();

        port.show(null, { ...message, icon: "error" });

        expect(driver.show.mock.calls[0][0].icon).toBeDefined();
    });
});
