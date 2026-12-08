import type { PgnLexer } from "@/application/pgn/types";
import { parsePgnTokens } from "@/domain/pgn/parser";
import type { TreeState } from "@/domain/tree/node";

export async function importPgn(
    pgn: string,
    lexer: PgnLexer,
    initialFen?: string,
): Promise<TreeState> {
    return parsePgnTokens(await lexer.lex(pgn), initialFen);
}
