#!/usr/bin/env python3
"""Generate the deterministic 10,000-game PGN used by the perf scenarios.

The games are derived from the repository fixture
`apps/ec-gpui/scripts/perf-sample.pgn`: even games keep the full annotated
fixture movetext (comments, NAGs and nested variations), odd games use a
deterministic legal prefix of its mainline with comments and a variation so
move lengths are mixed. Headers vary deterministically per game; there is no
randomness, locale or timestamp input, so the output and its SHA-256 are
reproducible.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_FIXTURE = SCRIPT_DIR / "perf-sample.pgn"

WHITE_NAMES = [
    "Fixture White",
    "Ruy Lopez",
    "Queen Pawn",
    "King Pawn",
    "Open Game",
    "Closed Game",
    "Sicilian Fan",
    "Endgame Study",
]
BLACK_NAMES = [
    "Fixture Black",
    "Philidor",
    "Steinitz",
    "Morphy",
    "Anderssen",
    "Capablanca",
    "Alekhine",
    "Tal",
]
SHORT_LENGTHS = [4, 8, 12, 16, 20]


def parse_fixture(text: str) -> tuple[dict[str, str], str]:
    lines = text.splitlines()
    blank = next((index for index, line in enumerate(lines) if not line.strip()), None)
    if blank is None:
        raise SystemExit("fixture has no blank line between headers and movetext")
    headers: dict[str, str] = {}
    for line in lines[:blank]:
        line = line.strip()
        if line.startswith("[") and line.endswith("]") and " " in line:
            key, rest = line[1:-1].split(" ", 1)
            headers[key] = rest.strip().strip('"')
    movetext = " ".join(line.strip() for line in lines[blank + 1 :] if line.strip())
    if not movetext:
        raise SystemExit("fixture has no movetext")
    return headers, movetext


def extract_mainline(movetext: str) -> list[str]:
    """Return the SAN mainline moves of the fixture, ignoring annotations."""
    without_comments: list[str] = []
    depth = 0
    index = 0
    while index < len(movetext):
        ch = movetext[index]
        if ch == "{":
            end = movetext.find("}", index + 1)
            if end < 0:
                raise SystemExit("unterminated comment in fixture movetext")
            index = end + 1
            continue
        if ch == "(":
            depth += 1
            index += 1
            continue
        if ch == ")":
            if depth > 0:
                depth -= 1
            index += 1
            continue
        if depth == 0:
            if ch == "$":
                index += 1
                while index < len(movetext) and movetext[index].isdigit():
                    index += 1
                continue
            without_comments.append(ch)
        index += 1
    moves: list[str] = []
    for token in "".join(without_comments).split():
        if token in {"*", "1-0", "0-1", "1/2-1/2"}:
            continue
        if all(ch.isdigit() or ch == "." for ch in token):
            continue
        san = token.rstrip("!?")
        if not san or all(ch.isdigit() or ch == "." for ch in san):
            continue
        moves.append(san)
    return moves


def short_movetext(moves: list[str], plies: int, game_index: int) -> str:
    plies = max(2, min(plies, len(moves)))
    parts: list[str] = []
    for index, san in enumerate(moves[:plies]):
        move_number = index // 2 + 1
        if index % 2 == 0:
            parts.append(f"{move_number}. {san}")
        else:
            parts.append(f"{move_number}... {san}")
        if index in {0, plies // 2, plies - 1}:
            centipawns = 10 + (game_index + index * 7) % 90
            parts.append(
                f"{{[%eval +0.{centipawns:02d}] Fixture line {plies} move {index + 1}.}}"
            )
        if index == 1 and plies >= 4:
            parts.append("(1... c5 2. Nf3)")
    parts.append("*")
    return " ".join(parts)


def generate(fixture: Path, output: Path, games: int) -> tuple[int, str]:
    fixture_headers, fixture_movetext = parse_fixture(fixture.read_text(encoding="utf-8"))
    mainline = extract_mainline(fixture_movetext)
    if len(mainline) < 4:
        raise SystemExit("fixture mainline is too short")
    fixture_result = fixture_headers.get("Result", "0-1")
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", newline="\n") as handle:
        for index in range(games):
            if index % 2 == 0:
                movetext = fixture_movetext
                result = fixture_result
            else:
                plies = SHORT_LENGTHS[(index // 2) % len(SHORT_LENGTHS)]
                movetext = short_movetext(mainline, plies, index)
                result = "*"
            date = f"2026.{index % 12 + 1:02d}.{index % 28 + 1:02d}"
            white = WHITE_NAMES[index % len(WHITE_NAMES)]
            black = BLACK_NAMES[(index * 7) % len(BLACK_NAMES)]
            white_elo = 2000 + (index * 37) % 1400
            black_elo = 2000 + (index * 53) % 1400
            headers = [
                '[Event "En Croissant Perf 10000"]',
                '[Site "Fixture"]',
                f'[Date "{date}"]',
                f'[Round "{index + 1}"]',
                f'[White "{white}"]',
                f'[Black "{black}"]',
                f'[WhiteElo "{white_elo}"]',
                f'[BlackElo "{black_elo}"]',
                f'[Result "{result}"]',
            ]
            handle.write("\n".join(headers) + "\n\n" + movetext + "\n\n")
    data = output.read_bytes()
    return len(data), hashlib.sha256(data).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate the deterministic perf large-PGN fixture."
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        required=True,
        help="Output PGN path.",
    )
    parser.add_argument(
        "--games",
        type=int,
        default=10000,
        help="Number of games to generate (default: 10000).",
    )
    parser.add_argument(
        "--fixture",
        type=Path,
        default=DEFAULT_FIXTURE,
        help="Source annotated PGN fixture (default: perf-sample.pgn).",
    )
    args = parser.parse_args()
    if args.games <= 0:
        parser.error("--games must be positive")
    if not args.fixture.is_file():
        parser.error(f"fixture not found: {args.fixture}")
    size, digest = generate(args.fixture, args.output, args.games)
    print(
        f"wrote {args.output}: {args.games} games, {size} bytes, sha256 {digest}"
    )


if __name__ == "__main__":
    main()
