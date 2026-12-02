// Fixture for scripts/quality/quality.test.mjs: every structural rule of quality/oxlintrc.json and
// every strict tsc flag must fire on this file. Do not fix it.
export function tooComplex(a: number, b: number, c: number, d: number): number {
    let r = 0;
    if (a > 1) r++;
    if (b > 1) r++;
    if (c > 1) r++;
    if (d > 1) r++;
    if (a > 2 && b > 2) r++;
    if (c > 2 || d > 2) r++;
    if (a > 3) {
        if (b > 3) {
            if (c > 3) {
                if (d > 3) r++;
            }
        }
    }
    for (let i = 0; i < a; i++) r += i > 5 ? 1 : 0;
    return r;
}

export function firstItem(items: string[]): string {
    return items[0].toUpperCase();
}

export function unused(value: number, extra: number) {
    const local = 1;
    if (value > 0) return value;
}

// @ts-ignore
export const anyValue: any = 1;

export function tooLong(): number {
    let n = 0;
    n += 0;
    n += 1;
    n += 2;
    n += 3;
    n += 4;
    n += 5;
    n += 6;
    n += 7;
    n += 8;
    n += 9;
    n += 10;
    n += 11;
    n += 12;
    n += 13;
    n += 14;
    n += 15;
    n += 16;
    n += 17;
    n += 18;
    n += 19;
    n += 20;
    n += 21;
    n += 22;
    n += 23;
    n += 24;
    n += 25;
    n += 26;
    n += 27;
    n += 28;
    n += 29;
    n += 30;
    n += 31;
    n += 32;
    n += 33;
    n += 34;
    n += 35;
    n += 36;
    n += 37;
    n += 38;
    n += 39;
    n += 40;
    n += 41;
    n += 42;
    n += 43;
    n += 44;
    n += 45;
    n += 46;
    n += 47;
    n += 48;
    n += 49;
    n += 50;
    n += 51;
    n += 52;
    n += 53;
    n += 54;
    n += 55;
    n += 56;
    n += 57;
    n += 58;
    n += 59;
    return n;
}
