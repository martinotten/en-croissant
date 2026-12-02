import { describe, expect, it } from "vitest";
import { feedback } from "../feedback";

describe("feedback message factories", () => {
    it("pin the error report shapes", () => {
        expect(feedback.genericError("boom")).toEqual({
            title: { key: "Feedback.GenericError" },
            message: { key: "Feedback.ErrorDetails", params: { message: "boom" } },
            tone: "error",
            icon: "error",
        });
        expect(feedback.commandLineOpenFailed("denied")).toEqual({
            title: { key: "Feedback.CommandLineOpenFailed" },
            message: { key: "Feedback.ErrorDetails", params: { message: "denied" } },
            tone: "error",
        });
    });

    it("pin the import lifecycle shapes", () => {
        expect(feedback.importingGame("https://x.test/g")).toEqual({
            title: { key: "Feedback.ImportingGame" },
            message: { key: "Feedback.LoadingGameFrom", params: { url: "https://x.test/g" } },
            tone: "loading",
            timeout: false,
        });
        expect(feedback.importSuccessful()).toEqual({
            title: { key: "Feedback.ImportSuccessful" },
            message: { key: "Feedback.ImportSuccessfulMessage" },
            tone: "success",
            timeout: 3000,
        });
    });

    it("switches the import failure title and timeout on a shown notification", () => {
        expect(feedback.importFailed("bad game", true)).toEqual({
            title: { key: "Feedback.ImportFailed" },
            message: { key: "Feedback.ErrorDetails", params: { message: "bad game" } },
            tone: "error",
            timeout: 5000,
        });
        expect(feedback.importFailed({ key: "Feedback.ChessComFetchFailed" }, false)).toEqual({
            title: { key: "Feedback.ImportError" },
            message: { key: "Feedback.ChessComFetchFailed" },
            tone: "error",
            timeout: undefined,
        });
    });

    it("pin the deep link text keys", () => {
        expect(feedback.deepLinkMissingUrl()).toEqual({ key: "Feedback.DeepLinkMissingUrl" });
        expect(feedback.deepLinkMissingPgn()).toEqual({ key: "Feedback.DeepLinkMissingPgn" });
    });

    it("pin the chess.com failure shapes", () => {
        expect(feedback.chessComEventUrlNotSupported()).toEqual({
            title: { key: "Feedback.ChessComEventUrlNotSupported" },
            message: { key: "Feedback.ChessComEventUrlNotSupportedMessage" },
            tone: "error",
            icon: "error",
        });
        expect(feedback.chessComUnsupportedUrl()).toEqual({
            title: { key: "Feedback.ChessComUnsupportedUrl" },
            message: { key: "Feedback.ChessComUnsupportedUrlMessage" },
            tone: "error",
            icon: "error",
        });
        expect(feedback.chessComFetchFailed("u")).toEqual({
            title: { key: "Feedback.ChessComFetchFailed" },
            message: { key: "Feedback.ChessComGameNotFound", params: { url: "u" } },
            tone: "error",
            icon: "error",
        });
        expect(feedback.chessComInvalidResponse("u")).toEqual({
            title: { key: "Feedback.ChessComFetchFailed" },
            message: { key: "Feedback.ChessComInvalidResponse", params: { url: "u" } },
            tone: "error",
            icon: "error",
        });
        expect(feedback.chessComGamesNotFound("alice", "2024/01")).toEqual({
            title: { key: "Feedback.ChessComGamesFetchFailed" },
            message: {
                key: "Feedback.ChessComGamesNotFound",
                params: { username: "alice", archive: "2024/01" },
            },
            tone: "error",
            icon: "error",
        });
    });

    it("pin the account lookup shapes", () => {
        expect(feedback.chessComAccountNotFound("alice")).toEqual({
            title: { key: "Feedback.ChessComAccountFetchFailed" },
            message: { key: "Feedback.ChessComAccountNotFound", params: { username: "alice" } },
            tone: "error",
            icon: "error",
        });
        expect(feedback.chessComAccountInvalidResponse("alice")).toEqual({
            title: { key: "Feedback.ChessComAccountFetchFailed" },
            message: {
                key: "Feedback.ChessComAccountInvalidResponse",
                params: { username: "alice" },
            },
            tone: "error",
            icon: "error",
        });
        expect(feedback.lichessAccountNotFound("bob")).toEqual({
            title: { key: "Feedback.LichessAccountFetchFailed" },
            message: { key: "Feedback.LichessAccountNotFound", params: { username: "bob" } },
            tone: "error",
            icon: "error",
        });
    });
});
