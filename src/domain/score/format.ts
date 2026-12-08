import type { ScoreValue } from "@/domain/score/types";

export function formatScore(score: ScoreValue, precision = 2): string {
    const scoreType = score.type;
    let scoreText: string;
    switch (scoreType) {
        case "cp":
            scoreText = Math.abs(score.value / 100).toFixed(precision);
            break;
        case "mate":
            scoreText = `M${Math.abs(score.value)}`;
            break;
        case "dtz":
            scoreText = `DTZ${Math.abs(score.value)}`;
            break;
        default: {
            // Compile-time guard: a future ScoreValue variant must add a case,
            // restoring ts-pattern's exhaustive() rejection at 0edb953d.
            const unreachable: never = scoreType;
            void unreachable;
            // ts-pattern's exhaustive() threw a plain Error (NonExhaustiveError
            // exists only as a type) with JSON.stringify(input), falling back
            // to the raw input when stringify throws. Reproduce that message;
            // a symbol therefore renders as "undefined", as it did before.
            let value: unknown = scoreType;
            try {
                value = JSON.stringify(scoreType);
            } catch {
                // keep the raw value, like ts-pattern
            }
            throw new Error(`Pattern matching error: no pattern matches value ${value}`);
        }
    }
    if (scoreType !== "dtz") {
        if (score.value > 0) {
            scoreText = `+${scoreText}`;
        }
        if (score.value < 0) {
            scoreText = `-${scoreText}`;
        }
    }
    return scoreText;
}
