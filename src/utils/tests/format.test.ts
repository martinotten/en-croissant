import { describe, expect, it } from "vitest";
import {
    capitalize,
    formatBytes,
    formatNodes,
    formatNumber,
    formatThemeLabel,
    formatTime,
    getInitials,
    roundKeepSum,
} from "../format";

describe("formatNumber", () => {
    it("renders zero and missing values as 0", () => {
        expect(formatNumber(0)).toBe("0");
        expect(formatNumber(undefined)).toBe("0");
        expect(formatNumber(Number.NaN)).toBe("0");
    });

    it("groups thousands with the locale separator", () => {
        expect(formatNumber(1234567)).toBe(new Intl.NumberFormat().format(1234567));
    });
});

describe("formatBytes", () => {
    it("keeps small values in bytes", () => {
        expect(formatBytes(0)).toBe("0 Bytes");
        expect(formatBytes(12)).toBe("12 Bytes");
        expect(formatBytes(1023)).toBe("1023 Bytes");
    });

    it("scales to binary units with the requested decimals", () => {
        expect(formatBytes(1024)).toBe("1 KB");
        expect(formatBytes(1536)).toBe("1.5 KB");
        expect(formatBytes(1536, 0)).toBe("2 KB");
        expect(formatBytes(1048576, 0)).toBe("1 MB");
        expect(formatBytes(1073741824)).toBe("1 GB");
        expect(formatBytes(1099511627776)).toBe("1 TB");
    });

    it("accepts bigint input", () => {
        expect(formatBytes(BigInt(2048))).toBe("2 KB");
    });

    it("keeps fractional bytes below one unit on the byte scale", () => {
        expect(formatBytes(0.5)).toBe("0.5 Bytes");
        expect(formatBytes(0.25, 1)).toBe("0.3 Bytes");
    });

    it("treats negative decimals as none", () => {
        expect(formatBytes(1536, -1)).toBe("2 KB");
    });

    it("treats a negative size as zero bytes", () => {
        expect(formatBytes(-5)).toBe("0 Bytes");
    });

    it("clamps beyond the largest unit", () => {
        expect(formatBytes(1024 ** 5)).toBe("1024 TB");
    });
});

describe("capitalize", () => {
    it("uppercases only the first character", () => {
        expect(capitalize("abc")).toBe("Abc");
        expect(capitalize("ABC")).toBe("ABC");
        expect(capitalize("")).toBe("");
    });
});

describe("formatThemeLabel", () => {
    it("splits camelCase, snake_case and kebab-case words", () => {
        expect(formatThemeLabel("backRankMate")).toBe("Back Rank Mate");
        expect(formatThemeLabel("kingsideAttack")).toBe("Kingside Attack");
        expect(formatThemeLabel("endgame_rook")).toBe("Endgame Rook");
        expect(formatThemeLabel("no-op")).toBe("No Op");
    });

    it("separates digits from surrounding letters", () => {
        expect(formatThemeLabel("mateIn1")).toBe("Mate In 1");
        expect(formatThemeLabel("Nf6")).toBe("Nf 6");
    });

    it("separates words before an acronym followed by a word", () => {
        expect(formatThemeLabel("ABCAttack")).toBe("Abc Attack");
    });

    it("keeps a digit-separated word apart from its letters", () => {
        expect(formatThemeLabel("a1b")).toBe("A 1 B");
    });

    it("does not let a double space collapse into a word", () => {
        expect(formatThemeLabel("a  b")).toBe("A B");
    });

    it("returns the original value when nothing is left to normalize", () => {
        expect(formatThemeLabel("")).toBe("");
        expect(formatThemeLabel("  ")).toBe("  ");
    });
});

describe("formatNodes", () => {
    it("formats with an SI suffix", () => {
        expect(formatNodes(999)).toBe("999");
        expect(formatNodes(1500, 1)).toBe("1.5k");
        expect(formatNodes(1_000_000, 2)).toBe("1.00M");
        expect(formatNodes(2_500_000_000, 1)).toBe("2.5B");
    });

    it("keeps scaling past the tera unit", () => {
        expect(formatNodes(1_000_000_000_000)).toBe("1T");
        expect(formatNodes(1_000_000_000_000_000)).toBe("1000T");
    });
});

describe("formatTime", () => {
    it("uses seconds below a minute", () => {
        expect(formatTime(0)).toBe("0.0s");
        expect(formatTime(9500)).toBe("9.5s");
        expect(formatTime(59_999)).toBe("59.9s");
    });

    it("uses minutes and seconds above a minute", () => {
        expect(formatTime(60_000)).toBe("1:00.0");
        expect(formatTime(65_000)).toBe("1:05.0");
        expect(formatTime(3_599_999)).toBe("59:59.9");
    });
});

describe("getInitials", () => {
    it("takes one letter from every space-separated name", () => {
        expect(getInitials("Ivan Petrov")).toBe("IP");
        expect(getInitials("magnus carlsen")).toBe("MC");
        expect(getInitials("Ana")).toBe("A");
        expect(getInitials("")).toBe("");
    });
});

describe("roundKeepSum", () => {
    it("rounds percentages so they still add up to 100", () => {
        expect(roundKeepSum([33.3, 33.3, 33.4])).toEqual([33, 33, 34]);
        expect(roundKeepSum([10.1, 20.2, 69.7])).toEqual([10, 20, 70]);
        expect(roundKeepSum([1.2, 1.7, 0.1], 3)).toEqual([1, 2, 0]);
    });

    it("leaves an all-zero distribution untouched", () => {
        expect(roundKeepSum([0, 0, 0])).toEqual([0, 0, 0]);
    });

    it("distributes the remainder by the true decimal part", () => {
        expect(roundKeepSum([0.6, 0.4, 99])).toEqual([1, 0, 99]);
    });

    it("only short-circuits when every value is zero", () => {
        expect(roundKeepSum([0, 33.3, 33.3, 33.4])).toEqual([0, 33, 33, 34]);
    });
});
