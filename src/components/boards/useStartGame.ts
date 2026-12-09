import { useAtomValue, useSetAtom, useStore } from "jotai";
import { CommandError } from "@/application/errors";
import { nextGamePhase } from "@/application/game/lifecycle";
import {
    startGame as startGameUseCase,
    type StartGameOpponent,
} from "@/application/game/startGame";
import { tauriStartGamePort } from "@/adapters/tauri/startGame";
import {
    gameIdFamily,
    gameInputColorAtom,
    gameOpeningBookEnabledAtom,
    gameOpeningBookMaxPlyAtom,
    gameOpeningBookPathAtom,
    gamePlayer1SettingsAtom,
    gamePlayer2SettingsAtom,
    gameStateFamily,
    playersFamily,
    type OpponentSettings,
} from "@/state/atoms/game";
import { activeTabAtom, tabsAtom } from "@/state/atoms/tabs";
import type { TreeStore } from "@/state/store/tree";
import { reportCommandError } from "@/utils/unwrap";
import { appendBackendMoves, mainlineMoves } from "./gameMoves";
import { gameClocks } from "./useLiveGame";

function opponentSettings(settings: OpponentSettings): StartGameOpponent {
    if (settings.type === "human") {
        return { type: "human", name: settings.name, timeControl: settings.timeControl };
    }
    return {
        type: "engine",
        name: settings.engine?.name,
        path: settings.engine?.path,
        elo: settings.engine?.elo,
        settings: settings.engineSettings ?? settings.engine?.settings ?? [],
        go: settings.go,
        timeControl: settings.timeControl,
    };
}

export function useStartGame(
    store: TreeStore,
    setClocks: (clocks: ReturnType<typeof gameClocks>) => void,
) {
    const activeTab = useAtomValue(activeTabAtom);
    const color = useAtomValue(gameInputColorAtom);
    const first = useAtomValue(gamePlayer1SettingsAtom);
    const second = useAtomValue(gamePlayer2SettingsAtom);
    const enabled = useAtomValue(gameOpeningBookEnabledAtom);
    const path = useAtomValue(gameOpeningBookPathAtom);
    const maxPly = useAtomValue(gameOpeningBookMaxPlyAtom);
    const jotaiStore = useStore();
    const setTabs = useSetAtom(tabsAtom);

    return async function startGame() {
        const { root, setFen, appendMove, headers, setHeaders } = store.getState();
        const firstPlayer = opponentSettings(first);
        const secondPlayer = opponentSettings(second);
        // S-14: every tab-scoped write targets the render-captured tab id, so
        // switching tabs during the await cannot redirect them (matching the
        // rename below, which already keyed on the captured id).
        const targetTab = activeTab;
        // A start needs a tab to record its players/game id/phase (S-14). The
        // old tabValue setter threw in onStarting, before the backend command;
        // keep that "no start" outcome instead of starting an unowned game.
        if (targetTab === null) return;
        try {
            const started = await startGameUseCase(
                {
                    activeTabId: targetTab,
                    color,
                    first: firstPlayer,
                    second: secondPlayer,
                    initialFen: root.fen,
                    initialMoves: mainlineMoves(root),
                    openingBook: { enabled, path, maxPly },
                },
                tauriStartGamePort,
                {
                    onStarting: (id, players) => {
                        jotaiStore.set(playersFamily(targetTab), {
                            white: players.white === firstPlayer ? first : second,
                            black: players.black === firstPlayer ? first : second,
                        });
                        jotaiStore.set(gameIdFamily(targetTab), id);
                    },
                },
            );
            setClocks(gameClocks(started.state));
            jotaiStore.set(gameStateFamily(targetTab), (prev) =>
                nextGamePhase(prev, { type: "gameStarted" }),
            );
            setFen(started.state.initialFen);
            appendBackendMoves(appendMove, started.state.moves);
            setHeaders({ ...headers, ...started.headers });
            setTabs((tabs) =>
                tabs.map((tab) =>
                    tab.value === targetTab ? { ...tab, name: started.tabName } : tab,
                ),
            );
        } catch (err) {
            if (err instanceof CommandError) {
                reportCommandError(err.rawMessage);
            }
            console.error("Failed to start game:", err);
        }
    };
}
