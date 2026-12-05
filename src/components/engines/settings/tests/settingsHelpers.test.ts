import { describe, expect, it } from "vitest";
import type { EngineConfig, UciOptionConfig } from "@/adapters/tauri/engineTypes";
import type { LocalEngine } from "@/utils/engines";
import {
    applySetting,
    completeOptions,
    mergeMissingSettings,
    resetSettings,
} from "../settingsHelpers";

function makeEngine(overrides: Partial<LocalEngine> = {}): LocalEngine {
    return {
        type: "local",
        id: "engine-1",
        name: "Engine",
        version: "1.0",
        path: "/usr/bin/engine",
        ...overrides,
    };
}

const spin = (name: string, def: bigint, min = BigInt(1), max = BigInt(10)): UciOptionConfig => ({
    type: "spin",
    value: { name, default: def, min, max },
});
const check = (name: string, def: boolean): UciOptionConfig => ({
    type: "check",
    value: { name, default: def },
});
const combo = (name: string, def: string, vars: string[]): UciOptionConfig => ({
    type: "combo",
    value: { name, default: def, var: vars },
});
const string = (name: string, def: string): UciOptionConfig => ({
    type: "string",
    value: { name, default: def },
});
const button = (name: string): UciOptionConfig => ({
    type: "button",
    value: { name },
});

const requiredOptions: UciOptionConfig[] = [
    spin("MultiPV", BigInt(1)),
    spin("Threads", BigInt(2)),
    spin("Hash", BigInt(128)),
];

function options(...opts: UciOptionConfig[]): EngineConfig {
    return { name: "test", options: opts };
}

describe("mergeMissingSettings", () => {
    it("fills missing required settings with their defaults", () => {
        const engine = makeEngine();
        const settings = mergeMissingSettings(engine, options(...requiredOptions));
        expect(settings).toEqual([
            { name: "MultiPV", value: 1 },
            { name: "Threads", value: 2 },
            { name: "Hash", value: 128 },
        ]);
    });

    it("keeps existing settings and only fills the missing ones", () => {
        const engine = makeEngine({ settings: [{ name: "MultiPV", value: 3 }] });
        const settings = mergeMissingSettings(engine, options(...requiredOptions));
        expect(settings).toEqual([
            { name: "MultiPV", value: 3 },
            { name: "Threads", value: 2 },
            { name: "Hash", value: 128 },
        ]);
    });

    it("skips button options", () => {
        const engine = makeEngine();
        const settings = mergeMissingSettings(
            engine,
            options(spin("MultiPV", BigInt(1)), button("Threads"), spin("Hash", BigInt(128))),
        );
        expect(settings).toEqual([
            { name: "MultiPV", value: 1 },
            { name: "Hash", value: 128 },
        ]);
    });

    it("returns the same array when nothing is missing", () => {
        const engine = makeEngine({
            settings: [
                { name: "MultiPV", value: 1 },
                { name: "Threads", value: 2 },
                { name: "Hash", value: 128 },
            ],
        });
        expect(mergeMissingSettings(engine, options(...requiredOptions))).toBe(engine.settings);
    });
});

describe("completeOptions", () => {
    it("merges settings over the option defaults", () => {
        const engine = makeEngine({ settings: [{ name: "MultiPV", value: 5 }] });
        const result = completeOptions(
            engine,
            options(spin("MultiPV", BigInt(1)), check("UCI_Chess960", false)),
        );
        expect(result).toEqual([
            {
                type: "spin",
                value: {
                    name: "MultiPV",
                    default: BigInt(1),
                    min: BigInt(1),
                    max: BigInt(10),
                    value: 5,
                },
            },
            { type: "check", value: { name: "UCI_Chess960", default: false, value: false } },
        ]);
    });

    it("falls back to the option default", () => {
        const engine = makeEngine();
        const result = completeOptions(engine, options(combo("UCI_Variant", "normal", ["normal"])));
        expect(result[0]).toEqual({
            type: "combo",
            value: { name: "UCI_Variant", default: "normal", var: ["normal"], value: "normal" },
        });
    });

    it("filters out buttons", () => {
        const engine = makeEngine();
        const result = completeOptions(engine, options(button("Start"), string("SyzygyPath", "")));
        expect(result.map((o) => o.type)).toEqual(["string"]);
    });

    it("returns [] when options are missing", () => {
        expect(completeOptions(makeEngine(), undefined)).toEqual([]);
    });
});

describe("applySetting", () => {
    it("sets an existing setting", () => {
        const engine = makeEngine({ settings: [{ name: "MultiPV", value: 1 }] });
        const result = applySetting(engine, "MultiPV", 5, 1);
        expect(result.settings).toEqual([{ name: "MultiPV", value: 5 }]);
    });

    it("keeps required settings even at their default", () => {
        const engine = makeEngine({ settings: [{ name: "MultiPV", value: 1 }] });
        const result = applySetting(engine, "MultiPV", 1, 1);
        expect(result.settings).toEqual([{ name: "MultiPV", value: 1 }]);
    });

    it("drops an optional setting reset to its default", () => {
        const engine = makeEngine({ settings: [{ name: "UCI_Variant", value: "chess960" }] });
        const result = applySetting(engine, "UCI_Variant", "normal", "normal");
        expect(result.settings).toEqual([]);
    });

    it("pushes a missing setting", () => {
        const engine = makeEngine();
        const result = applySetting(engine, "UCI_Variant", "chess960", "normal");
        expect(result.settings).toEqual([{ name: "UCI_Variant", value: "chess960" }]);
    });
});

describe("resetSettings", () => {
    it("keeps only required, non-button options", () => {
        const engine = makeEngine();
        const settings = resetSettings(
            options(
                spin("MultiPV", BigInt(1)),
                spin("Threads", BigInt(2)),
                spin("Hash", BigInt(128)),
                check("UCI_Chess960", false),
                combo("UCI_Variant", "normal", ["normal"]),
                string("SyzygyPath", ""),
            ),
        );
        expect(settings).toEqual([
            { name: "MultiPV", value: 1 },
            { name: "Threads", value: 2 },
            { name: "Hash", value: 128 },
        ]);
        expect(engine).toBeDefined();
    });

    it("skips required button options", () => {
        const settings = resetSettings(
            options(spin("MultiPV", BigInt(1)), button("Threads"), spin("Hash", BigInt(128))),
        );
        expect(settings).toEqual([
            { name: "MultiPV", value: 1 },
            { name: "Hash", value: 128 },
        ]);
    });

    it("maps nullish option defaults to null", () => {
        const settings = resetSettings(
            options(
                {
                    type: "spin",
                    value: {
                        name: "MultiPV",
                        default: undefined as unknown as bigint,
                        min: null,
                        max: null,
                    },
                },
                { type: "spin", value: { name: "Threads", default: null, min: null, max: null } },
            ),
        );
        expect(settings).toEqual([
            { name: "MultiPV", value: null },
            { name: "Threads", value: null },
        ]);
    });
});
