export type E2EConfig = {
    /** Files that exist on first start, keyed by absolute path. Ignored after the first load. */
    files?: Record<string, string>;
    /** Answers for the next `open`/`save` dialogs, in order (a path, or null for "cancelled"). */
    dialogOpen?: (string | string[] | null)[];
};
