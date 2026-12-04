// The custom web titlebar only replaces native window chrome on win32/linux
// when the native bar is off; everywhere else the window keeps native decorations.
// `platform` is the compile-time value of `import.meta.env.VITE_PLATFORM`.
export function shouldUseWebChrome(isNative: boolean, platform: string | undefined): boolean {
    return !isNative && (platform === "win32" || platform === "linux");
}
