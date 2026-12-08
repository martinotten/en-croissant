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
        default:
            // ts-pattern's exhaustive() throws at runtime for an unknown type.
            throw new Error(`Unexpected score type: ${scoreType}`);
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
