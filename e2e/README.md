# End-to-end tests

Playwright specs that drive the real React frontend. The Tauri IPC layer is mocked, so they run
in a normal browser without Rust, a webview, or native dialogs.

## What they cover

- Startup, opening PGN files, the analysis board and move list
- Settings, engines, puzzles and recent files surviving a restart
- The database views over a fixed fixture database

Not covered: the Rust backend (`src-tauri/`: commands, SQLite, PGN parsing), native menus,
windows and dialogs, real webview behaviour, engine processes/UCI, and networking.

## Running

```bash
pnpm test:e2e                                            # all specs, webkit + chromium
npx playwright test e2e/open-pgn.spec.ts                 # one spec
npx playwright test --project=webkit                     # one browser
npx playwright test --ui                                 # interactive UI mode
npx playwright show-trace test-results/<test>/trace.zip  # trace of a failed test
```

`playwright.config.ts` starts Vite on port 1430 and retains traces of failed tests.
`test-results/<test>/error-context.md` holds an ARIA snapshot of the page at the failure.

## How the mock works

`vite.e2e.config.ts` injects `e2e/tauri-mock/install.ts` into `index.html` before the app boots.
It replaces Tauri's `invoke` (via `@tauri-apps/api/mocks`) with an in-browser backend:

- `install.ts` routes plugin commands (fs, path, dialog, menu, http, …) and delegates app
  commands to `e2e/tauri-mock/commands.ts`, which answers with shapes from
  `src/bindings/generated.ts`.
- `fs.ts` is an in-memory file system persisted to localStorage (`__e2e_fs__`). A reload
  therefore behaves like an app restart: files and app settings (also localStorage) survive.
  `files` are seeded on the first load only.
- Tests seed data with `test.use({ e2eConfig: { files: {...}, dialogOpen: [...] } })`:
  `files` maps absolute paths to contents, `dialogOpen` queues answers for the next `open`/`save`
  dialogs (`null` = cancelled). Fixture data lives in `e2e/tauri-mock/`.
- `restartApp()` simulates closing and reopening the app: it clears sessionStorage (tabs, active
  tab and other session state live there), reloads, and waits for the app. `reloadApp()` keeps
  sessionStorage, like the app's Reload menu item. Test durable state with `restartApp()`. Before restarting after a
  change the app writes to a file asynchronously, wait for it with
  `expect.poll(() => mockFileExists(page, "engines.json")).toBe(true)`.
- `commands.ts` reimplements a few Rust parsers in miniature (e.g. `lex_pgn` mirrors
  `src-tauri/src/lexer.rs`). Keep them in step when the Rust side changes shape.

An IPC call with no handler is recorded in `window.__E2E_UNHANDLED__` and fails the test, as does
an uncaught page error. Add a small handler to fix it: app commands go in the `commands.ts`
switch (`case "my_command": return ...`), plugin commands in `install.ts`. The bindings already
unwrap `Result<T, E>`, so return the plain `T`; throw an `Error` to simulate a failure.

## Conventions

- Import `test`/`expect` from `./fixtures`, never from `@playwright/test`.
- Locate elements by role, label or text rather than CSS/DOM structure. Some icon-only buttons
  (new tab "+", tab close, add engine) have no accessible name yet and are matched by their
  Tabler icon class; give them an `aria-label` when touching those components.
- No fixed sleeps: use web-first assertions (`await expect(locator).toBeVisible()`) or
  `expect.poll`.
- Keep per-test files and dialog answers in `test.use`; put shared fixture data under
  `e2e/tauri-mock/`.
