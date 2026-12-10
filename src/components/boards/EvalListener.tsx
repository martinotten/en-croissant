import { parseUci } from "chessops";
import { INITIAL_FEN, makeFen } from "chessops/fen";
import { useAtom, useAtomValue } from "jotai";
import { startTransition, useContext, useEffect, useMemo, useRef } from "react";
import { match } from "ts-pattern";
import { useStore } from "zustand";
import { useShallow } from "zustand/react/shallow";
import { type EngineOptions, events, type GoMode } from "@/bindings";
import { currentThreatAtom } from "@/state/atoms/boardView";
import {
  engineMovesFamily,
  engineProgressFamily,
  firstEngineWithLinesFamily,
  tabEngineSettingsFamily,
} from "@/state/atoms/engineAnalysis";
import { enginesAtom } from "@/state/atoms/engines";
import { activeTabAtom } from "@/state/atoms/tabs";
import { getVariationLine } from "@/domain/tree/line";
import { getBestMoves as chessdbGetBestMoves } from "@/utils/chessdb/api";
import { positionFromFen } from "@/domain/chess/position";
import { swapMove } from "@/utils/chessops";
import {
  type Engine,
  type LocalEngine,
  getBestMoves as localGetBestMoves,
  stopEngine,
} from "@/utils/engines";
import { getBestMoves as lichessGetBestMoves } from "@/utils/lichess/api";
import { useThrottledEffect } from "@/hooks/useThrottledEffect";
import { TreeStateContext } from "../common/TreeStateContext";

function EvalListener() {
  const [engines] = useAtom(enginesAtom);
  const threat = useAtomValue(currentThreatAtom);
  const store = useContext(TreeStateContext)!;
  const fen = useStore(store, (s) => s.root.fen);

  const moves = useStore(
    store,
    useShallow((s) => getVariationLine(s.root, s.position)),
  );

  const [pos, error] = positionFromFen(fen);
  if (pos) {
    for (const uci of moves) {
      const move = parseUci(uci);
      if (!move) {
        console.log("Invalid move", uci);
        break;
      }
      pos.play(move);
    }
  }

  const isGameOver = pos?.isEnd() ?? false;
  const isCheck = pos?.isCheck() ?? false;
  const effectiveThreat = (threat as boolean) && !isCheck;
  const finalFen = useMemo(() => (pos ? makeFen(pos.toSetup()) : null), [pos]);

  const { searchingFen, searchingMoves } = useMemo(
    () =>
      match(effectiveThreat)
        .with(true, () => ({
          searchingFen: swapMove(finalFen || INITIAL_FEN),
          searchingMoves: [],
        }))
        .with(false, () => ({
          searchingFen: fen,
          searchingMoves: moves,
        }))
        .exhaustive(),
    [fen, moves, effectiveThreat, finalFen],
  );

  const firstEngineWithLines = useAtomValue(
    firstEngineWithLinesFamily({
      fen: searchingFen,
      gameMoves: searchingMoves,
    }),
  );

  return (engines ?? [])
    .filter((e) => e.loaded)
    .map((e) => (
      <EngineListener
        key={e.id}
        engine={e}
        firstEngineWithLines={firstEngineWithLines}
        isGameOver={isGameOver}
        finalFen={finalFen || ""}
        searchingFen={searchingFen}
        searchingMoves={searchingMoves}
        fen={fen}
        moves={moves}
        threat={effectiveThreat}
        isCheck={isCheck}
      />
    ));
}

// Search ids are unique module-wide, not per listener: a remounted
// EngineListener would restart a per-instance counter at 0 and re-admit the
// previous mount's in-flight payloads (R-30).
let nextSearchId = 0;

function EngineListener({
  engine,
  firstEngineWithLines,
  isGameOver,
  isCheck,
  finalFen,
  searchingFen,
  searchingMoves,
  fen,
  moves,
  threat,
}: {
  engine: Engine;
  firstEngineWithLines: string | null;
  isGameOver: boolean;
  isCheck: boolean;
  finalFen: string;
  searchingFen: string;
  searchingMoves: string[];
  fen: string;
  moves: string[];
  threat: boolean;
}) {
  const store = useContext(TreeStateContext)!;
  const setScore = useStore(store, (s) => s.setScore);
  const activeTab = useAtomValue(activeTabAtom);

  const [, setProgress] = useAtom(engineProgressFamily({ engine: engine.id, tab: activeTab! }));

  const [, setEngineVariation] = useAtom(engineMovesFamily({ engine: engine.id, tab: activeTab! }));
  const [settings] = useAtom(
    tabEngineSettingsFamily({
      engineId: engine.id,
      defaultSettings: engine.settings ?? undefined,
      defaultGo: engine.go ?? undefined,
      tab: activeTab!,
    }),
  );

  // The correlation id of this engine's current search (R-30): bumped in an
  // effect keyed by the search inputs — it runs with the same commit as any
  // change, so a payload from a superseded search is ignored even before the
  // new request is in flight. The fen+moves equality it replaces missed
  // re-searches of the same position: a stale search's lines could still
  // decorate it.
  const searchIdRef = useRef(0);
  const settingsKey = JSON.stringify(settings.settings);
  const searchingMovesKey = JSON.stringify(searchingMoves);
  useEffect(() => {
    searchIdRef.current = ++nextSearchId;
  }, [
    settings.enabled,
    settingsKey,
    settings.go,
    searchingFen,
    searchingMovesKey,
    isGameOver,
    activeTab,
    engine,
  ]);

  useEffect(() => {
    if (!settings.enabled) return;
    const unlisten = events.bestMovesPayload.listen(({ payload }) => {
      const ev = payload.bestLines;
      if (
        payload.engine === engine.id &&
        payload.tab === activeTab &&
        payload.searchId === searchIdRef.current &&
        settings.enabled &&
        !isGameOver
      ) {
        startTransition(() => {
          setProgress(payload.progress);
          if (ev.length === 0) {
            return;
          }
          setEngineVariation((prev) => {
            const newMap = new Map(prev);
            newMap.set(`${searchingFen}:${searchingMoves.join(",")}`, ev);
            if (threat) {
              newMap.delete(`${fen}:${moves.join(",")}`);
            } else if (finalFen && !isCheck) {
              newMap.delete(`${swapMove(finalFen)}:`);
            }
            return newMap;
          });
          const shouldSetScore =
            firstEngineWithLines === engine.id || firstEngineWithLines === null;
          if (shouldSetScore) {
            setScore(ev[0].score);
          }
        });
      }
    });
    return () => {
      unlisten.then((f) => f());
    };
  }, [
    activeTab,
    setScore,
    settings.enabled,
    isGameOver,
    isCheck,
    searchingFen,
    JSON.stringify(searchingMoves),
    engine.id,
    setEngineVariation,
    firstEngineWithLines,
    threat,
    fen,
    JSON.stringify(moves),
    finalFen,
  ]);

  const getBestMoves = useMemo(
    () =>
      match(engine.type)
        .with(
          "local",
          () => (tab: string, goMode: GoMode, options: EngineOptions, searchId: number) =>
            localGetBestMoves(engine as LocalEngine, tab, goMode, options, searchId),
        )
        .with(
          "chessdb",
          () => (tab: string, goMode: GoMode, options: EngineOptions, _searchId: number) =>
            chessdbGetBestMoves(tab, goMode, options),
        )
        .with(
          "lichess",
          () => (tab: string, goMode: GoMode, options: EngineOptions, _searchId: number) =>
            lichessGetBestMoves(tab, goMode, options),
        )
        .exhaustive(),
    [engine.type, engine],
  );

  useThrottledEffect(
    () => {
      if (settings.enabled) {
        if (isGameOver) {
          if (engine.type === "local") {
            stopEngine(engine, activeTab!);
          }
        } else {
          const options =
            settings.settings?.map((s) => ({
              name: s.name,
              value: s.value?.toString() || "",
            })) ?? [];
          getBestMoves(
            activeTab!,
            settings.go,
            {
              moves: searchingMoves,
              fen: searchingFen,
              extraOptions: options,
            },
            searchIdRef.current,
          ).then((moves) => {
            if (moves) {
              const [progress, bestMoves] = moves;
              setEngineVariation((prev) => {
                const newMap = new Map(prev);
                newMap.set(`${searchingFen}:${searchingMoves.join(",")}`, bestMoves);
                return newMap;
              });
              setProgress(progress);
            }
          });
        }
      } else {
        if (engine.type === "local") {
          stopEngine(engine, activeTab!);
        }
      }
    },
    50,
    [
      settings.enabled,
      JSON.stringify(settings.settings),
      settings.go,
      searchingFen,
      JSON.stringify(searchingMoves),
      isGameOver,
      activeTab,
      getBestMoves,
      setEngineVariation,
      engine,
    ],
  );
  return null;
}

export default EvalListener;
