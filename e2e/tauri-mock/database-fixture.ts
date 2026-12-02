// Fixed "E2E Games" database served by e2e/tauri-mock/commands.ts: 3 games, 4 players.
export const DB_FILENAME = "test.db3";
export const DB_PATH = `/home/e2e/.local/share/org.encroissant.app/db/${DB_FILENAME}`;

export const DB_INFO = {
    needs_conversion: false,
    title: "E2E Games",
    description: "Fixed fixture database for E2E tests",
    player_count: 4,
    event_count: 3,
    game_count: 3,
    storage_size: 512000,
    filename: DB_FILENAME,
};

export const GAMES = [
    {
        id: 1,
        fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1",
        event: "World Championship",
        site: "Reykjavik",
        date: "2024.10.13",
        time: "10:00",
        round: "1",
        white: "Magnus Carlsen",
        white_elo: 2830,
        black: "Fabiano Caruana",
        black_elo: 2800,
        result: "1-0",
        ply_count: 20,
        moves: "e4 e5 Nf3 Nc6 Bb5 a6 Ba4 Nf6 O-O Be7 Re1 b5 Bb3 O-O c3 d6 h3 Nb8 d4 Nbd7",
        time_control: "90+30",
        other: null,
    },
    {
        id: 2,
        fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1",
        event: "Grand Chess Tour",
        site: "Dubai",
        date: "2024.11.02",
        time: "14:00",
        round: "5",
        white: "Hikaru Nakamura",
        white_elo: 2810,
        black: "Fabiano Caruana",
        black_elo: 2800,
        result: "1/2-1/2",
        ply_count: 13,
        moves: "d4 d5 c4 e6 Nc3 Nf6 Bg5 Be7 e3 O-O Nf3 Nbd7 Bd3",
        time_control: "40+10",
        other: null,
    },
    {
        id: 3,
        fen: "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1",
        event: "Candidates Tournament",
        site: "Budapest",
        date: "2024.04.20",
        time: "12:00",
        round: "7",
        white: "Magnus Carlsen",
        white_elo: 2830,
        black: "Ian Nepomniachtchi",
        black_elo: 2795,
        result: "0-1",
        ply_count: 24,
        moves: "e4 e6 d4 d5 Nc3 Nf6 e5 Nfd7 f4 c5 Nf3 Nc6 Be3 Qb6 Be2 a6 O-O cxd4 Nxd4 Nxd4 Bxd4 Bc5 Bxc5 Qxc5",
        time_control: "120+30",
        other: null,
    },
];

export const PLAYERS = [
    { name: "Magnus Carlsen", elo: 2830 },
    { name: "Fabiano Caruana", elo: 2800 },
    { name: "Hikaru Nakamura", elo: 2810 },
    { name: "Ian Nepomniachtchi", elo: 2795 },
];

export const TOURNAMENTS = [
    { name: "World Championship", games_count: 1 },
    { name: "Grand Chess Tour", games_count: 1 },
    { name: "Candidates Tournament", games_count: 1 },
];
