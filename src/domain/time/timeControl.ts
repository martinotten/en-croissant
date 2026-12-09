/**
 * The `TimeControl` value object and the clock unit lattice (audit C-4/T-6/P-24).
 *
 * `Milliseconds` and `Seconds` are brands over `number`: mutually
 * unassignable, both assignable to plain `number` (Rust bindings, string
 * formatting and display math stay untouched). Every unpaired conversion in
 * the lattice becomes a type error; `toSeconds` is the single division.
 */
declare const unit: unique symbol;

type Brand<T, U extends string> = T & { readonly [unit]: U };

export type Milliseconds = Brand<number, "milliseconds">;
export type Seconds = Brand<number, "seconds">;

export function ms(n: number): Milliseconds {
    return n as Milliseconds;
}

export function sec(n: number): Seconds {
    return n as Seconds;
}

/** The only ms→s conversion in the lattice (T-6/P-24). */
export function toSeconds(n: Milliseconds): Seconds {
    return (n / 1000) as Seconds;
}

export type TimeControlField = {
    milliseconds: Milliseconds;
    increment?: Milliseconds;
    moves?: number;
};

export function parseTimeControl(timeControl: string): TimeControlField[] {
    const fields = timeControl.split(":");
    const timeControlFields: TimeControlField[] = [];
    for (const field of fields) {
        const match = field.match(/(?:(\d+)\/)?(\d+)(?:\+(\d+))?/);
        if (!match) {
            continue;
        }
        const moves = match[1];
        const seconds = match[2];
        const increment = match[3];
        const timeControlField: TimeControlField = {
            milliseconds: ms(Number.parseInt(seconds) * 1000),
        };
        if (increment) {
            timeControlField.increment = ms(Number.parseInt(increment) * 1000);
        }
        if (moves) {
            timeControlField.moves = Number.parseInt(moves);
        }
        timeControlFields.push(timeControlField);
    }
    return timeControlFields;
}

/** The honest `[0]`: `""`, `"-"` or garbage yields `undefined` (C-10). */
export function parseFirstTimeControl(timeControl: string): TimeControlField | undefined {
    return parseTimeControl(timeControl)[0];
}
