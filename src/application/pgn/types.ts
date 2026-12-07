import type { PgnToken } from "@/domain/pgn/types";

export interface PgnLexer {
    lex(pgn: string): Promise<PgnToken[]>;
}
