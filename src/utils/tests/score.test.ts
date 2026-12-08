import { expect, test } from "vitest";
import { INITIAL_SCORE } from "../score";

test("should expose the neutral initial score", () => {
    expect(INITIAL_SCORE).toEqual({ value: { type: "cp", value: 15 }, wdl: null });
});
