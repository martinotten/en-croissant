import { CommandError } from "@/application/errors";
import { parsePgnTokens } from "@/domain/pgn/parser";
import { tauriPgnLexer } from "@/adapters/tauri/pgnLexer";
import type { TreeState } from "@/domain/tree/node";
import { unwrap } from "./unwrap";

export async function parsePGN(pgn: string, initialFen?: string): Promise<TreeState> {
    try {
        return parsePgnTokens(await tauriPgnLexer.lex(pgn), initialFen);
    } catch (cause) {
        if (cause instanceof CommandError) {
            return unwrap({ status: "error", error: cause.rawMessage });
        }
        throw cause;
    }
}
