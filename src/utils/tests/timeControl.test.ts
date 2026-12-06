import { expect, test } from "vitest";
import { getTimeControl } from "../timeControl";

test("classifies chess.com daily controls by format, not by website selection", () => {
    expect(getTimeControl("Chess.com", "1/259200")).toBe("daily");
    expect(getTimeControl("All websites", "1/259200")).toBe("daily");
    expect(getTimeControl(null, "1/86400")).toBe("daily");
});

test("classifies lichess correspondence controls by format, not by website selection", () => {
    expect(getTimeControl("Lichess", "-")).toBe("correspondence");
    expect(getTimeControl("All websites", "-")).toBe("correspondence");
    expect(getTimeControl(null, "-")).toBe("correspondence");
});

test("keeps chess.com rapid and blitz buckets for clock controls", () => {
    expect(getTimeControl("Chess.com", "180+0")).toBe("blitz");
    expect(getTimeControl("Chess.com", "600+0")).toBe("rapid");
});

test("counts the increment of a chess.com control into its bucket", () => {
    // 60 + 0 * 40 = 60, below the bullet ceiling
    expect(getTimeControl("Chess.com", "60+0")).toBe("bullet");
    // 100 + 10 * 40 = 500, exactly the blitz ceiling; an ignored or divided
    // increment would land in bullet instead
    expect(getTimeControl("Chess.com", "100+10")).toBe("blitz");
});

test("keeps lichess buckets for clock controls", () => {
    expect(getTimeControl("Lichess", "29+0")).toBe("ultra_bullet");
    expect(getTimeControl("Lichess", "179+0")).toBe("bullet");
    expect(getTimeControl("Lichess", "180+0")).toBe("blitz");
    expect(getTimeControl("Lichess", "300+0")).toBe("blitz");
    expect(getTimeControl("Lichess", "600+0")).toBe("rapid");
    expect(getTimeControl("Lichess", "1800+0")).toBe("classical");
});

test("sits exactly on every lichess bucket boundary", () => {
    // 30, 480 and 1500 are the first total *above* each bucket; a relaxed
    // comparison pulls them down into the bucket they no longer belong to
    expect(getTimeControl("Lichess", "30+0")).toBe("bullet");
    expect(getTimeControl("Lichess", "240+6")).toBe("rapid");
    expect(getTimeControl("Lichess", "300+30")).toBe("classical");
});
