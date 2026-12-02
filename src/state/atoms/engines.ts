import { resolve } from "@tauri-apps/api/path";
import { exists, mkdir, readTextFile, writeTextFile } from "@tauri-apps/plugin-fs";
import { atomWithStorage, unwrap } from "jotai/utils";
import type { AsyncStorage, AsyncStringStorage } from "jotai/vanilla/utils/atomWithStorage";
import { z } from "zod";
import { engineSchema, type Engine } from "@/utils/engines";
import { getEnginesDir } from "@/utils/directories";
import { createAsyncZodStorage } from "../utils";

const zodArray = <Input, Output>(itemSchema: z.ZodType<Output, z.ZodTypeDef, Input>) => {
    const catchValue = {} as never;

    const res = z
        .array(itemSchema.catch(catchValue))
        .transform((a) => a.filter((o): o is Output => o !== catchValue))
        .catch([]);

    return res as z.ZodType<Output[], z.ZodTypeDef, Input[]>;
};

async function ensureParentDir(path: string): Promise<void> {
    const separator = path.includes("\\") ? "\\" : "/";
    const lastSeparator = path.lastIndexOf(separator);
    if (lastSeparator === -1) return;

    const parentDir = path.slice(0, lastSeparator);
    if (!parentDir) return;

    if (!(await exists(parentDir))) {
        await mkdir(parentDir, { recursive: true });
    }
}

async function getEnginesStoragePath(key: string): Promise<string> {
    const enginesDir = await getEnginesDir();
    const filename = key.replace(/^engines[\\/]/, "");
    return resolve(enginesDir, filename);
}

const enginesFileStorage: AsyncStringStorage = {
    async getItem(key) {
        try {
            return await readTextFile(await getEnginesStoragePath(key));
        } catch {
            return null;
        }
    },
    async setItem(key, newValue) {
        const path = await getEnginesStoragePath(key);
        await ensureParentDir(path);
        await writeTextFile(path, newValue);
    },
    async removeItem(key) {
        const path = await getEnginesStoragePath(key);
        try {
            await writeTextFile(path, "[]");
        } catch {
            // no-op
        }
    },
};

const enginesSchema = zodArray(engineSchema).transform((engines) => {
    const ids = new Set<string>();

    return engines.map((engine) => {
        if (ids.has(engine.id)) {
            return { ...engine, id: crypto.randomUUID() };
        }
        ids.add(engine.id);
        return engine;
    });
});

export const enginesAtom = unwrap(
    atomWithStorage<Engine[]>(
        "engines/engines.json",
        [],
        createAsyncZodStorage(enginesSchema, enginesFileStorage) as AsyncStorage<Engine[]>,
    ),
    (prev) => prev,
);
