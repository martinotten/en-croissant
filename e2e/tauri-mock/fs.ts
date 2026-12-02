// In-memory file system for plugin-fs, saved to localStorage so it survives page reloads.
const STORAGE_KEY = "__e2e_fs__";

type Node = { kind: "file"; text: string } | { kind: "dir" };

export type MockFs = ReturnType<typeof createFs>;

export function createFs(seed: Record<string, string>) {
    const saved = localStorage.getItem(STORAGE_KEY);
    const nodes = new Map<string, Node>(saved ? JSON.parse(saved) : []);
    if (!saved) {
        for (const [path, text] of Object.entries(seed)) writeText(path, text);
    }

    function persist() {
        localStorage.setItem(STORAGE_KEY, JSON.stringify([...nodes]));
    }
    function norm(path: string) {
        return path.replace(/\/+/g, "/").replace(/(.)\/$/, "$1");
    }
    function mkdirs(path: string) {
        const parts = norm(path).split("/");
        for (let i = 2; i <= parts.length; i++) {
            const dir = parts.slice(0, i).join("/");
            if (!nodes.has(dir)) nodes.set(dir, { kind: "dir" });
        }
    }
    function parent(path: string) {
        return norm(path).split("/").slice(0, -1).join("/") || "/";
    }
    function writeText(path: string, text: string) {
        mkdirs(parent(path));
        nodes.set(norm(path), { kind: "file", text });
        persist();
    }
    function readText(path: string): string {
        const node = nodes.get(norm(path));
        if (!node || node.kind !== "file") throw new Error(`No such file: ${path}`);
        return node.text;
    }
    function stat(path: string) {
        const node = nodes.get(norm(path));
        if (!node) throw new Error(`No such file or directory: ${path}`);
        const size = node.kind === "file" ? new TextEncoder().encode(node.text).length : 0;
        return {
            isFile: node.kind === "file",
            isDirectory: node.kind === "dir",
            isSymlink: false,
            size,
            mtime: Date.now(),
            atime: Date.now(),
            birthtime: Date.now(),
            readonly: false,
            fileAttributes: null,
            dev: null,
            ino: null,
            mode: null,
            nlink: null,
            uid: null,
            gid: null,
            rdev: null,
            blksize: null,
            blocks: null,
        };
    }

    return {
        readText,
        writeText,
        exists: (path: string) => nodes.has(norm(path)),
        paths: () => [...nodes.keys()],
        writeBytes(path: string, bytes: Uint8Array, append: boolean) {
            const text = new TextDecoder().decode(bytes);
            writeText(path, append && nodes.has(norm(path)) ? readText(path) + text : text);
            return null;
        },
        handle(name: string, a: Record<string, any>): unknown {
            switch (name) {
                case "exists":
                    return nodes.has(norm(a.path));
                case "mkdir":
                    mkdirs(a.path);
                    persist();
                    return null;
                case "read_text_file":
                case "read_file":
                    return Array.from(new TextEncoder().encode(readText(a.path)));
                case "read_dir": {
                    const dir = norm(a.path);
                    return [...nodes]
                        .filter(([p]) => parent(p) === dir && p !== dir)
                        .map(([p, n]) => ({
                            name: p.split("/").pop(),
                            isDirectory: n.kind === "dir",
                            isFile: n.kind === "file",
                            isSymlink: false,
                        }));
                }
                case "remove": {
                    const target = norm(a.path);
                    for (const p of [...nodes.keys()]) {
                        if (p === target || p.startsWith(`${target}/`)) nodes.delete(p);
                    }
                    persist();
                    return null;
                }
                case "rename": {
                    const from = norm(a.oldPath);
                    const to = norm(a.newPath);
                    for (const [p, n] of [...nodes]) {
                        if (p === from || p.startsWith(`${from}/`)) {
                            nodes.delete(p);
                            nodes.set(to + p.slice(from.length), n);
                        }
                    }
                    persist();
                    return null;
                }
                case "stat":
                case "lstat":
                    return stat(a.path);
            }
            return undefined;
        },
    };
}
