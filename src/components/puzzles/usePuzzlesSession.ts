import { useSessionStorage } from "@mantine/hooks";
import { parseUci } from "chessops";
import { useAtom } from "jotai";
import { useContext, useEffect, useRef, useState } from "react";
import { useStore } from "zustand";
import { puzzleCommands } from "@/adapters/tauri/puzzleCommands";
import type { PuzzleDatabaseInfo } from "@/application/databases/types";
import {
    currentPuzzleAtom,
    currentPuzzleTimerAtom,
    progressivePuzzlesAtom,
    puzzleRatingRangeAtom,
    puzzleThemeAtom,
    selectedPuzzleDbAtom,
    trackPuzzleTimeAtom,
} from "@/state/atoms/puzzles";
import { positionFromFen } from "@/domain/chess/position";
import { getPuzzleDatabases, type Completion, type Puzzle } from "@/utils/puzzles";
import { unwrap } from "@/utils/unwrap";
import { TreeStateContext } from "../common/TreeStateContext";
import {
    findNextIncompleteIndex,
    nextRatingRange,
    puzzleOrientation,
    toSessionPuzzle,
} from "./puzzleSessionHelpers";
import { hintSquaresFor, nextHintShapes, SOLUTION_STEP_DELAY_MS } from "./puzzleSolution";

const TIMER_TICK_MS = 100;
const NO_SUCH_TABLE = "no such table";

export function usePuzzleThemes(selectedDb: string | null) {
    const [selectedTheme, setSelectedTheme] = useAtom(puzzleThemeAtom);
    const [availableThemes, setAvailableThemes] = useState<string[]>([]);
    const [themesTableMissing, setThemesTableMissing] = useState(false);
    const effectiveSelectedTheme =
        selectedTheme && availableThemes.includes(selectedTheme) ? selectedTheme : null;

    useEffect(() => {
        setThemesTableMissing(false);

        if (!selectedDb) {
            setAvailableThemes([]);
            return;
        }

        puzzleCommands.getPuzzleThemes(selectedDb).then((res) => {
            if (res.status === "ok") {
                setAvailableThemes(res.data);
                return;
            }

            setAvailableThemes([]);

            if (typeof res.error === "string" && res.error.includes(NO_SUCH_TABLE)) {
                setThemesTableMissing(true);
            }
        });
    }, [selectedDb]);

    return { availableThemes, effectiveSelectedTheme, setSelectedTheme, themesTableMissing };
}

function usePuzzleCatalog(
    setSelectedDb: (updater: (current: string | null) => string | null) => void,
) {
    const [puzzleDbs, setPuzzleDbs] = useState<PuzzleDatabaseInfo[]>([]);

    useEffect(() => {
        getPuzzleDatabases().then((databases) => {
            setPuzzleDbs(databases);
            setSelectedDb((current) =>
                databases.some((db) => db.path === current) ? current : null,
            );
        });
    }, [setSelectedDb]);

    return { puzzleDbs, setPuzzleDbs };
}

function useTimerTick(enabled: boolean) {
    const [tick, setTick] = useState(0);

    useEffect(() => {
        if (!enabled) return;
        const displayInterval = setInterval(() => {
            setTick((t) => t + 1);
        }, TIMER_TICK_MS);
        return () => clearInterval(displayInterval);
    }, [enabled]);

    return tick;
}

// Persist the elapsed time when the puzzle changes or the panel unmounts
function useTimerPersist({
    enabled,
    timerStart,
    currentPuzzle,
    setPuzzles,
}: {
    enabled: boolean;
    timerStart: number | null;
    currentPuzzle: number;
    setPuzzles: (updater: (prev: Puzzle[]) => Puzzle[]) => void;
}) {
    useEffect(() => {
        return () => {
            if (!enabled || timerStart === null) return;
            const finalElapsed = Date.now() - timerStart;
            setPuzzles((prev) => {
                const next = [...prev];
                if (next[currentPuzzle]) {
                    next[currentPuzzle].timeSpent = finalElapsed;
                }
                return next;
            });
        };
    }, [enabled, timerStart, currentPuzzle, setPuzzles]);
}

function usePuzzleClock({
    trackTime,
    isPuzzleIncomplete,
    timerStart,
    setTimerStart,
    currentPuzzle,
    setPuzzles,
    storedTimeSpent,
}: {
    trackTime: boolean;
    isPuzzleIncomplete: boolean;
    timerStart: number | null;
    setTimerStart: (value: number | null) => void;
    currentPuzzle: number;
    setPuzzles: (updater: (prev: Puzzle[]) => Puzzle[]) => void;
    storedTimeSpent: number;
}) {
    const timed = trackTime && isPuzzleIncomplete;
    const running = timed && timerStart !== null;

    useEffect(() => {
        if (timed && timerStart === null) {
            setTimerStart(Date.now());
        }
    }, [timed, timerStart, setTimerStart]);

    useTimerPersist({ enabled: running, timerStart, currentPuzzle, setPuzzles });
    const tick = useTimerTick(running);
    const elapsedTime = running ? Date.now() - (timerStart ?? 0) : storedTimeSpent;

    return { tick, elapsedTime };
}

export function usePuzzlesSession(id: string) {
    const store = useContext(TreeStateContext)!;
    const setFen = useStore(store, (s) => s.setFen);
    const reset = useStore(store, (s) => s.reset);
    const makeMove = useStore(store, (s) => s.makeMove);

    const [puzzles, setPuzzles] = useSessionStorage<Puzzle[]>({
        key: `${id}-puzzles`,
        defaultValue: [],
    });
    const [currentPuzzle, setCurrentPuzzle] = useAtom(currentPuzzleAtom);
    const [selectedDb, setSelectedDb] = useAtom(selectedPuzzleDbAtom);

    const [settingsOpened, setSettingsOpened] = useState(false);
    const [addOpened, setAddOpened] = useState(false);
    const [deleteModalOpened, setDeleteModalOpened] = useState(false);
    const [isPlayingSolution, setIsPlayingSolution] = useState(false);

    const [ratingRange, setRatingRange] = useAtom(puzzleRatingRangeAtom);
    const [progressive] = useAtom(progressivePuzzlesAtom);
    const [trackTime, setTrackTime] = useAtom(trackPuzzleTimeAtom);
    const [timerStart, setTimerStart] = useAtom(currentPuzzleTimerAtom);

    const solutionAbortRef = useRef<AbortController | null>(null);
    // Identifies the latest generation request: a response from a superseded
    // request must not replace the board. Actions that replace or discard the
    // session (clear, delete, select, cached load, unmount) bump the ticket
    // too, so their pending response is dropped instead of landing on the
    // new session.
    const generationRef = useRef(0);

    // Changing tabs can unmount the panel while the runner is mid-delay; stop
    // the loop so it stops touching the tree.
    useEffect(() => {
        return () => {
            solutionAbortRef.current?.abort();
            solutionAbortRef.current = null;
            generationRef.current += 1;
        };
    }, []);

    const { puzzleDbs, setPuzzleDbs } = usePuzzleCatalog(setSelectedDb);
    const themes = usePuzzleThemes(selectedDb);

    const activePuzzle = puzzles[currentPuzzle];
    const isPuzzleIncomplete = activePuzzle?.completion === "incomplete";

    const { tick, elapsedTime } = usePuzzleClock({
        trackTime,
        isPuzzleIncomplete,
        timerStart,
        setTimerStart,
        currentPuzzle,
        setPuzzles,
        storedTimeSpent: activePuzzle?.timeSpent || 0,
    });

    const turnToMove = activePuzzle ? (positionFromFen(activePuzzle.fen)[0]?.turn ?? null) : null;

    function abortSolution() {
        solutionAbortRef.current?.abort();
        solutionAbortRef.current = null;
        setIsPlayingSolution(false);
    }

    function setPuzzle(puzzle: { fen: string; moves: string[] }) {
        setFen(puzzle.fen);
        makeMove({ payload: parseUci(puzzle.moves[0])! });
    }

    function loadPuzzleAt(index: number) {
        abortSolution();
        generationRef.current += 1;
        setCurrentPuzzle(index);
        setPuzzle(puzzles[index]);
        if (trackTime) {
            setTimerStart(Date.now() - (puzzles[index].timeSpent || 0));
        }
    }

    async function generatePuzzle(db: string, force: boolean = false) {
        const nextIndex = findNextIncompleteIndex(puzzles, currentPuzzle, force);
        if (nextIndex !== -1) {
            loadPuzzleAt(nextIndex);
            return;
        }

        abortSolution();

        const ticket = ++generationRef.current;
        const range = nextRatingRange(ratingRange, progressive, activePuzzle?.rating);
        if (range !== ratingRange) setRatingRange(range);

        const res = await puzzleCommands.getPuzzle(
            db,
            range[0],
            range[1],
            themes.effectiveSelectedTheme,
        );
        if (ticket !== generationRef.current) return;

        const newPuzzle = toSessionPuzzle(unwrap(res));
        // Playback may have started on the old board while the request was
        // pending; the replacement owns the board from here on.
        abortSolution();

        setPuzzles((prev) => [...prev, newPuzzle]);
        setCurrentPuzzle(puzzles.length);
        setPuzzle(newPuzzle);
        if (trackTime) {
            setTimerStart(Date.now());
        }
    }

    async function changeCompletion(completion: Completion) {
        const timeSpent = timerStart !== null ? Date.now() - timerStart : 0;
        setPuzzles((prev) => {
            prev[currentPuzzle].completion = completion;
            prev[currentPuzzle].timeSpent = timeSpent;
            return [...prev];
        });
        setTimerStart(null);

        if (!selectedDb || !activePuzzle?.id) return;

        const res = await puzzleCommands.getThemesForPuzzle(selectedDb, activePuzzle.id);
        if (res.status !== "ok") return;
        setPuzzles((prev) => {
            prev[currentPuzzle].themes = res.data;
            return [...prev];
        });
    }

    /**
     * The solution runner lives here so every playback transition goes
     * through the session: `abortSolution` stops the actual async loop
     * (clear, delete, select and load all call it), and a restarted solution
     * owns the playback flag exclusively — an aborted loop returns instead of
     * clearing a newer run's flag.
     */
    function showHint() {
        abortSolution();
        if (!activePuzzle) return;

        if (activePuzzle.completion === "incomplete") {
            void changeCompletion("incorrect");
        }

        const node = store.getState().currentNode();
        const squares = hintSquaresFor(activePuzzle, node.move);
        if (!squares) return;

        // Replace the node's shapes wholesale: the board's setShapes action
        // toggles a single shape and would drop the computed hint cycle.
        store.getState().replaceShapes(nextHintShapes(node.shapes, squares.from, squares.to));
    }

    async function playSolution() {
        if (!activePuzzle) return;
        abortSolution();

        const abortController = new AbortController();
        solutionAbortRef.current = abortController;

        if (activePuzzle.completion === "incomplete") {
            void changeCompletion("incorrect");
        }
        setIsPlayingSolution(true);
        store.getState().goToStart();
        for (const move of activePuzzle.moves) {
            if (abortController.signal.aborted) return;
            makeMove({ payload: parseUci(move)!, mainline: true });
            await new Promise((resolve) => setTimeout(resolve, SOLUTION_STEP_DELAY_MS));
        }
        // Only the run that still owns the ref clears the flag: a superseded
        // run wakes after its final delay and must not end a newer playback.
        if (solutionAbortRef.current === abortController) {
            solutionAbortRef.current = null;
            setIsPlayingSolution(false);
        }
    }

    function selectPuzzle(index: number) {
        if (index === currentPuzzle) return;
        abortSolution();
        generationRef.current += 1;
        setCurrentPuzzle(index);
        setPuzzle(puzzles[index]);
        setTimerStart(
            puzzles[index].completion === "incomplete"
                ? Date.now() - (puzzles[index].timeSpent || 0)
                : null,
        );
    }

    function clearSession() {
        abortSolution();
        generationRef.current += 1;
        setPuzzles([]);
        reset();
        setTimerStart(null);
    }

    async function confirmDelete() {
        try {
            if (!selectedDb) return;
            const res = await puzzleCommands.deletePuzzleDatabase(selectedDb);
            if (res.status !== "ok") return;
            generationRef.current += 1;
            setPuzzleDbs((dbs) => dbs.filter((db) => db.path !== selectedDb));
            setSelectedDb(null);
            abortSolution();
            setPuzzles([]);
            reset();
            setTimerStart(null);
        } finally {
            setDeleteModalOpened(false);
        }
    }

    function analyzePuzzle() {
        if (!activePuzzle) return null;
        return {
            pgn: activePuzzle.moves.join(" "),
            fen: activePuzzle.fen,
            orientation: puzzleOrientation(activePuzzle),
        };
    }

    return {
        puzzles,
        setPuzzles,
        currentPuzzle,
        setCurrentPuzzle,
        puzzleDbs,
        setPuzzleDbs,
        selectedDb,
        setSelectedDb,
        settingsOpened,
        setSettingsOpened,
        addOpened,
        setAddOpened,
        deleteModalOpened,
        setDeleteModalOpened,
        isPlayingSolution,
        showHint,
        playSolution,
        trackTime,
        setTrackTime,
        timerStart,
        setTimerStart,
        themes,
        isPuzzleIncomplete,
        elapsedTime,
        turnToMove,
        generatePuzzle,
        changeCompletion,
        selectPuzzle,
        clearSession,
        confirmDelete,
        analyzePuzzle,
        tick,
    };
}
