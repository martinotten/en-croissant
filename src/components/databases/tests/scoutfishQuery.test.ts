import { describe, expect, it } from "vitest";
import {
    buildScoutfishJson,
    changeQueryMode,
    createEmptyCondition,
    createEmptyRule,
    getDefaultQueryState,
    getAvailableRuleTypes,
    getDuplicateRuleTypes,
    hasDuplicateRules,
    RULE_LABELS,
    STM_OPTIONS,
    type ConditionRule,
    type ConditionRuleType,
    type ScoutfishCondition,
    type ScoutfishQueryState,
} from "../scoutfishQuery";

function rule(type: ConditionRuleType, ...values: string[]): ConditionRule {
    return { type, values };
}
function condition(id: string, ...rules: ConditionRule[]): ScoutfishCondition {
    return { id, rules };
}

describe("scoutfishQuery", () => {
    describe("factories", () => {
        it("createEmptyRule defaults to a valueless material rule", () => {
            expect(createEmptyRule()).toEqual({ type: "material", values: [] });
            expect(createEmptyRule("stm")).toEqual({ type: "stm", values: [] });
        });

        it("createEmptyCondition seeds one empty rule with a unique id", () => {
            const a = createEmptyCondition();
            const b = createEmptyCondition();
            expect(a.rules).toHaveLength(1);
            expect(a.rules[0]).toEqual({ type: "material", values: [] });
            expect(a.id).not.toBe(b.id);
        });

        it("getDefaultQueryState starts in simple mode with one condition", () => {
            const state = getDefaultQueryState();
            expect(state.mode).toBe("simple");
            expect(state.conditions).toHaveLength(1);
            expect(state.orderedConditions).toBeUndefined();
        });
    });

    describe("rule metadata", () => {
        it("labels every rule type exactly once", () => {
            expect(Object.keys(RULE_LABELS).sort()).toEqual(
                [
                    "material",
                    "imbalance",
                    "sub-fen",
                    "white-move",
                    "black-move",
                    "moved",
                    "captured",
                    "stm",
                    "pass",
                ].sort(),
            );
            expect(RULE_LABELS.material).toBe("Material");
            expect(RULE_LABELS["sub-fen"]).toBe("Sub-FEN");
        });

        it("offers white and black as the side-to-move options", () => {
            expect(STM_OPTIONS).toEqual([
                { value: "white", label: "White" },
                { value: "black", label: "Black" },
            ]);
        });
    });

    describe("getAvailableRuleTypes", () => {
        it("drops the rule types already in use", () => {
            const available = getAvailableRuleTypes([rule("material"), rule("stm")]);
            expect(available).not.toContain("material");
            expect(available).not.toContain("stm");
            expect(available).toContain("pass");
            expect(available).toHaveLength(Object.keys(RULE_LABELS).length - 2);
        });

        it("returns every type when nothing is used yet", () => {
            expect(getAvailableRuleTypes([])).toHaveLength(Object.keys(RULE_LABELS).length);
        });
    });

    describe("getDuplicateRuleTypes", () => {
        it("reports each repeated type once", () => {
            expect(
                getDuplicateRuleTypes([rule("material"), rule("material"), rule("material")]),
            ).toEqual(["material"]);
        });

        it("is empty when every rule type is distinct", () => {
            expect(getDuplicateRuleTypes([rule("material"), rule("stm")])).toEqual([]);
        });
    });

    describe("hasDuplicateRules", () => {
        it("flattens all conditions in simple mode, so cross-condition repeats count", () => {
            const state: ScoutfishQueryState = {
                mode: "simple",
                conditions: [condition("a", rule("material")), condition("b", rule("material"))],
            };
            expect(hasDuplicateRules(state)).toBe(true);
        });

        it("checks each condition separately in sequence mode", () => {
            const acrossConditions: ScoutfishQueryState = {
                mode: "sequence",
                conditions: [condition("a", rule("material")), condition("b", rule("material"))],
            };
            expect(hasDuplicateRules(acrossConditions)).toBe(false);

            const withinCondition: ScoutfishQueryState = {
                mode: "sequence",
                conditions: [condition("a", rule("material"), rule("material"))],
            };
            expect(hasDuplicateRules(withinCondition)).toBe(true);
        });
    });

    describe("changeQueryMode", () => {
        it("flattens multiple conditions into one when entering simple mode", () => {
            const state: ScoutfishQueryState = {
                mode: "sequence",
                conditions: [
                    condition("a", rule("material", "1")),
                    condition("b", rule("stm", "white")),
                ],
            };
            const next = changeQueryMode(state, "simple");

            expect(next.mode).toBe("simple");
            // The ordered steps are retained for the round trip back.
            expect(next.orderedConditions).toEqual(state.conditions);
            expect(next.conditions).toHaveLength(1);
            expect(next.conditions[0].id).toBe("a");
            expect(next.conditions[0].rules).toEqual([rule("material", "1"), rule("stm", "white")]);
        });

        it("keeps a single condition (same reference) when entering simple mode", () => {
            const state: ScoutfishQueryState = {
                mode: "sequence",
                conditions: [condition("a", rule("material", "1"))],
            };
            const next = changeQueryMode(state, "simple");

            expect(next.mode).toBe("simple");
            expect(next.orderedConditions).toEqual(state.conditions);
            expect(next.conditions).toBe(state.conditions);
        });

        it("restores the ordered conditions when leaving simple mode", () => {
            const ordered = [
                condition("a", rule("material", "1")),
                condition("b", rule("stm", "white")),
            ];
            const state: ScoutfishQueryState = {
                mode: "simple",
                conditions: [{ ...ordered[0], rules: [...ordered[0].rules, ...ordered[1].rules] }],
                orderedConditions: ordered,
            };
            const next = changeQueryMode(state, "sequence");

            expect(next.mode).toBe("sequence");
            expect(next.conditions).toEqual(ordered);
        });

        it("only swaps the mode between two non-simple modes", () => {
            const state: ScoutfishQueryState = { mode: "sequence", conditions: [condition("a")] };
            expect(changeQueryMode(state, "streak")).toEqual({ ...state, mode: "streak" });
        });

        it("leaves a simple-mode switch without ordered steps as a mode-only change", () => {
            const state: ScoutfishQueryState = {
                mode: "simple",
                conditions: [condition("a", rule("pass"))],
            };
            const next = changeQueryMode(state, "streak");
            expect(next.mode).toBe("streak");
            expect(next.conditions).toEqual(state.conditions);
        });

        it("keeps conditions when simple is re-selected", () => {
            const state: ScoutfishQueryState = {
                mode: "simple",
                conditions: [condition("a", rule("pass"))],
            };
            const next = changeQueryMode(state, "simple");
            expect(next.mode).toBe("simple");
            expect(next.conditions).toEqual(state.conditions);
        });
    });

    describe("buildScoutfishJson", () => {
        it("returns null when a rule type is duplicated", () => {
            const state: ScoutfishQueryState = {
                mode: "simple",
                conditions: [condition("a", rule("material"), rule("material"))],
            };
            expect(buildScoutfishJson(state)).toBeNull();
        });

        it("returns null when no rule yields a value", () => {
            // A material rule with no values serialises to nothing.
            const state: ScoutfishQueryState = {
                mode: "simple",
                conditions: [condition("a", rule("material"))],
            };
            expect(buildScoutfishJson(state)).toBeNull();
        });

        it("collapses simple-mode rules into one merged object", () => {
            const state: ScoutfishQueryState = {
                mode: "simple",
                conditions: [condition("a", rule("material", "queen"), rule("stm", "white"))],
            };
            expect(buildScoutfishJson(state)).toEqual({ material: "queen", stm: "white" });
        });

        it("uses an array only for multi-valued piece rules", () => {
            const multi: ScoutfishQueryState = {
                mode: "simple",
                conditions: [condition("a", rule("material", "queen", "rook"))],
            };
            expect(buildScoutfishJson(multi)).toEqual({ material: ["queen", "rook"] });

            const single: ScoutfishQueryState = {
                mode: "simple",
                conditions: [condition("a", rule("imbalance", "queen"))],
            };
            expect(buildScoutfishJson(single)).toEqual({ imbalance: "queen" });
        });

        it("emits moved/captured with the first value, or an empty string", () => {
            const moved: ScoutfishQueryState = {
                mode: "simple",
                conditions: [condition("a", rule("moved", "e4"))],
            };
            expect(buildScoutfishJson(moved)).toEqual({ moved: "e4" });

            const captured: ScoutfishQueryState = {
                mode: "simple",
                conditions: [condition("b", rule("captured"))],
            };
            expect(buildScoutfishJson(captured)).toEqual({ captured: "" });
        });

        it("skips stm when no side is chosen but keeps the other rules", () => {
            const state: ScoutfishQueryState = {
                mode: "simple",
                conditions: [condition("a", rule("stm"), rule("pass"))],
            };
            expect(buildScoutfishJson(state)).toEqual({ pass: "" });
        });

        it("wraps sequence and streak modes in their own key", () => {
            const sequence: ScoutfishQueryState = {
                mode: "sequence",
                conditions: [
                    condition("a", rule("material", "queen")),
                    condition("b", rule("stm", "black")),
                ],
            };
            expect(buildScoutfishJson(sequence)).toEqual({
                sequence: [{ material: "queen" }, { stm: "black" }],
            });

            const streak: ScoutfishQueryState = {
                mode: "streak",
                conditions: [condition("a", rule("material", "queen"))],
            };
            expect(buildScoutfishJson(streak)).toEqual({ streak: [{ material: "queen" }] });
        });
    });
});
