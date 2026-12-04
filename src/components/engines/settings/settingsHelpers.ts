import type { EngineConfig } from "@/adapters/tauri/engineTypes";
import { requiredEngineSettings, type EngineSettings, type LocalEngine } from "@/utils/engines";

export type OptionValue = string | number | boolean | null;

export type CompleteValue = string | number | boolean | bigint | null;

function toOptionValue(value: unknown): OptionValue {
    if (value === null || value === undefined) return null;
    if (typeof value === "bigint") return Number(value);
    return value as OptionValue;
}

export type CompleteOption =
    | { type: "check"; value: { name: string; default: boolean | null; value: CompleteValue } }
    | {
          type: "spin";
          value: {
              name: string;
              default: bigint | null;
              min: bigint | null;
              max: bigint | null;
              value: CompleteValue;
          };
      }
    | {
          type: "combo";
          value: { name: string; default: string | null; var: string[]; value: CompleteValue };
      }
    | { type: "string"; value: { name: string; default: string | null; value: CompleteValue } };

/**
 * Fills required settings with their option defaults for missing, non-button fields.
 * Returns the same array reference when nothing was added, so callers can gate the
 * state update on reference identity.
 */
export function mergeMissingSettings(engine: LocalEngine, options: EngineConfig): EngineSettings {
    const current = engine.settings ?? [];
    const missing = requiredEngineSettings.filter(
        (field) => !current.find((setting) => setting.name === field),
    );
    if (missing.length === 0) return current;
    const settings = [...current];
    for (const field of missing) {
        const option = options.options.find((option) => option.value.name === field);
        if (option && option.type !== "button") {
            settings.push({
                name: field,
                value: toOptionValue(option.value.default),
            });
        }
    }
    return settings;
}

/** Options merged with the engine's settings; falls back to the option default. */
export function completeOptions(
    engine: LocalEngine,
    options: EngineConfig | undefined,
): CompleteOption[] {
    if (!options) return [];
    const result: CompleteOption[] = [];
    for (const option of options.options) {
        if (option.type === "button") continue;
        const setting = engine.settings?.find((s) => s.name === option.value.name);
        const value = setting?.value !== undefined ? setting.value : option.value.default;
        if (option.type === "check") {
            result.push({
                type: "check",
                value: { name: option.value.name, default: option.value.default, value },
            });
        } else if (option.type === "spin") {
            result.push({
                type: "spin",
                value: {
                    name: option.value.name,
                    default: option.value.default,
                    min: option.value.min,
                    max: option.value.max,
                    value,
                },
            });
        } else if (option.type === "combo") {
            result.push({
                type: "combo",
                value: {
                    name: option.value.name,
                    default: option.value.default,
                    var: option.value.var,
                    value,
                },
            });
        } else {
            result.push({
                type: "string",
                value: { name: option.value.name, default: option.value.default, value },
            });
        }
    }
    return result;
}

/** Sets a setting; required settings are always kept, optional ones are dropped at default. */
export function applySetting(
    engine: LocalEngine,
    name: string,
    value: OptionValue,
    def: OptionValue,
): LocalEngine {
    const newSettings = [...(engine.settings ?? [])];
    const existingIndex = newSettings.findIndex((s) => s.name === name);
    if (existingIndex >= 0) {
        newSettings[existingIndex] = { ...newSettings[existingIndex], value };
    } else {
        newSettings.push({ name, value });
    }
    if (value !== def || requiredEngineSettings.includes(name)) {
        return { ...engine, settings: newSettings };
    }
    return { ...engine, settings: newSettings.filter((s) => s.name !== name) };
}

/** Required, non-button options as settings at their defaults. */
export function resetSettings(options: EngineConfig): EngineSettings {
    return options.options
        .filter((option) => requiredEngineSettings.includes(option.value.name))
        .filter((option) => option.type !== "button")
        .map((option) => ({
            name: option.value.name,
            value: toOptionValue(option.value.default),
        }));
}
