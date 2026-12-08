import { CommandError } from "@/application/errors";
import { importPgn } from "@/application/pgn/importPgn";
import { tauriPgnLexer } from "@/adapters/tauri/pgnLexer";
import type { TreeState } from "@/domain/tree/node";
import { unwrap } from "./unwrap";

export async function parsePGN(pgn: string, initialFen?: string): Promise<TreeState> {
    try {
        // return await keeps lexer rejections inside the try, exactly like the
        // inline `await tauriPgnLexer.lex(...)` this replaced.
        return await importPgn(pgn, tauriPgnLexer, initialFen);
    } catch (cause) {
        if (cause instanceof CommandError) {
            return unwrap({ status: "error", error: cause.rawMessage });
        }
        throw cause;
    }
}
