export type Outcome = "1-0" | "0-1" | "1/2-1/2" | "*";

export type GameHeaders = {
    id: number;
    fen: string;
    event: string;
    site: string;
    date?: string | null;
    time?: string | null;
    round?: string | null;
    white: string;
    white_elo?: number | null;
    black: string;
    black_elo?: number | null;
    result: Outcome;
    time_control?: string | null;
    white_time_control?: string | null;
    black_time_control?: string | null;
    eco?: string | null;
    variant?: string | null;
    other?: Partial<Record<string, string>> | null;
    // Repertoire headers
    start?: number[];
    orientation?: "white" | "black";
};
