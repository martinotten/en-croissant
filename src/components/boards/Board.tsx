import type { DrawBrushes, DrawShape } from "@lichess-org/chessground/draw";
import { ActionIcon, Box, Center, Group, Text, useMantineTheme } from "@mantine/core";
import { useElementSize } from "@mantine/hooks";
import { notifications } from "@mantine/notifications";
import { IconChevronRight } from "@tabler/icons-react";
import {
  makeSquare,
  makeUci,
  type Chess,
  type NormalMove,
  type Piece,
  parseSquare,
  type Square,
  type Role,
  type SquareName,
} from "chessops";
import { chessgroundDests, chessgroundMove } from "chessops/compat";
import { makeFen, parseFen } from "chessops/fen";
import { makeSan } from "chessops/san";
import { useAtom, useAtomValue } from "jotai";
import {
  memo,
  useCallback,
  useContext,
  useMemo,
  useState,
  type Dispatch,
  type SetStateAction,
} from "react";
import { useHotkeys } from "react-hotkeys-hook";
import { useTranslation } from "react-i18next";
import { match } from "ts-pattern";
import { useStore } from "zustand";
import { useShallow } from "zustand/react/shallow";
import { toChessgroundShapes } from "@/adapters/chessground/shapes";
import type { Position } from "@/components/files/opening";
import { Chessground, type ChessgroundRef } from "@/chessground/Chessground";
import type { Annotation } from "@/domain/annotation/annotation";
import type { GameHeaders } from "@/domain/game/headers";
import type { Score } from "@/domain/score/types";
import type { Milliseconds } from "@/domain/time/timeControl";
import type { TreeNode } from "@/domain/tree/node";
import {
  autoPromoteAtom,
  enableBoardScrollAtom,
  eraseDrawablesOnClickAtom,
  forcedEnPassantAtom,
  is3dAtom,
  materialDisplayAtom,
  moveHighlightAtom,
  moveInputAtom,
  showArrowsAtom,
  showConsecutiveArrowsAtom,
  showCoordinatesAtom,
  showDestsAtom,
  showVariationArrowsAtom,
  snapArrowsAtom,
} from "@/state/atoms/preferences/board";
import {
  deckAtomFamily,
  practiceCardStartTimeAtom,
  practiceSessionStatsAtom,
  practiceStateAtom,
  type PracticeData,
  type PracticeSessionStats,
  type PracticeState,
} from "@/state/atoms/practice";
import { currentEvalOpenAtom } from "@/state/atoms/boardView";
import { bestMovesFamily } from "@/state/atoms/engineAnalysis";
import { currentShowCommentsAtom } from "@/state/atoms/notationView";
import { currentTabAtom } from "@/state/atoms/tabs";
import { keyMapAtom } from "@/state/keybinds";
import classes from "@/styles/Chessboard.module.css";
import { isBasicAnnotation } from "@/domain/annotation/annotation";
import { ANNOTATION_INFO } from "@/presentation/annotation";
import { getVariationLine } from "@/domain/tree/line";
import { forceEnPassant, getMoveDestination } from "./boardMoves";
import { positionFromFen } from "@/domain/chess/position";
import { chessopsError } from "@/utils/chessops";
import { getTabFile, getTabGameNumber } from "@/utils/tabs";
import ShowMaterial from "../common/ShowMaterial";
import { TreeStateContext } from "../common/TreeStateContext";
import type { TreeStoreState } from "@/state/store/tree";
import FideInfo from "../databases/FideInfo";
import { updateCardPerformance } from "../files/opening";
import AnnotationHint from "./AnnotationHint";
import { BoardBar } from "./BoardBar";
import Clock from "./Clock";
import EvalBar from "./EvalBar";
import MoveInput from "./MoveInput";
import PromotionModal from "./PromotionModal";
import { buildEvalArrows } from "./evalArrows";

const VARIATION_BRUSH_WIDTH = 7.5;
const BAR_HEIGHT = "1.9rem";

interface ChessboardProps {
  editingMode: boolean;
  viewOnly?: boolean;
  disableVariations?: boolean;
  movable?: "both" | "white" | "black" | "turn" | "none";
  boardRef: React.MutableRefObject<HTMLDivElement | null>;
  whiteTime?: Milliseconds;
  blackTime?: Milliseconds;
  practicing?: boolean;
  selectedPiece?: Piece | null;
  onMove?: (uci: string) => void;
  cgRef?: React.Ref<ChessgroundRef>;
  enablePremoves?: boolean;
}

type Orientation = "white" | "black";

function toggledOrientation(orientation: Orientation): Orientation {
  return orientation === "black" ? "white" : "black";
}

function computeDests(pos: Chess | null, forcedEP: boolean): Map<SquareName, SquareName[]> {
  let dests: Map<SquareName, SquareName[]> = pos ? chessgroundDests(pos) : new Map();
  if (forcedEP && pos) {
    dests = forceEnPassant(dests, pos);
  }
  return dests;
}

function hasClock(
  headers: GameHeaders,
  whiteTime: number | undefined,
  blackTime: number | undefined,
): boolean {
  return (
    whiteTime !== undefined ||
    blackTime !== undefined ||
    !!headers.time_control ||
    !!headers.white_time_control ||
    !!headers.black_time_control
  );
}

function hasPracticeCardAt(positions: Position[], fen: string): boolean {
  return positions.find((c) => c.fen === fen) !== undefined;
}

function computeMovableColor(args: {
  practiceLock: boolean;
  editingMode: boolean;
  movable: "both" | "white" | "black" | "turn" | "none";
  turn: Orientation;
}): "white" | "black" | "both" | undefined {
  const { practiceLock, editingMode, movable, turn } = args;
  return practiceLock
    ? undefined
    : editingMode
      ? "both"
      : match(movable)
          .with("white", () => "white" as const)
          .with("black", () => "black" as const)
          .with("turn", () => turn)
          .with("both", () => "both" as const)
          .with("none", () => undefined)
          .exhaustive();
}

function evalArrowsShapes(args: {
  showArrows: boolean;
  evalOpen: boolean;
  arrows: Parameters<typeof buildEvalArrows>[0];
  pos: Chess | null;
  showConsecutiveArrows: boolean;
}): DrawShape[] {
  const { showArrows, evalOpen, arrows, pos, showConsecutiveArrows } = args;
  if (!showArrows || !evalOpen || arrows.size === 0 || !pos) return [];
  return buildEvalArrows(arrows, showConsecutiveArrows);
}

export function variationArrowsShapes(
  currentNode: TreeNode,
  showVariationArrows: boolean,
  practicing: boolean | undefined,
  shapes: DrawShape[],
): DrawShape[] {
  if (!showVariationArrows || practicing || currentNode.children.length <= 1) return shapes;
  const arrows: DrawShape[] = [];
  for (const child of currentNode.children) {
    const shape = variationArrowShape(child, [...shapes, ...arrows]);
    if (shape) arrows.push(shape);
  }
  return arrows.length === 0 ? shapes : [...shapes, ...arrows];
}

function nodeShapes(
  awaitingMove: boolean | undefined,
  currentNode: TreeNode,
  shapes: DrawShape[],
): DrawShape[] {
  if (awaitingMove || currentNode.shapes.length === 0) return shapes;
  return shapes.concat(toChessgroundShapes(currentNode.shapes));
}

function buildBoardShapes(args: {
  showArrows: boolean;
  evalOpen: boolean;
  arrows: Parameters<typeof buildEvalArrows>[0];
  pos: Chess | null;
  showConsecutiveArrows: boolean;
  showVariationArrows: boolean;
  practicing: boolean | undefined;
  currentNode: TreeNode;
  awaitingMove: boolean | undefined;
}): DrawShape[] {
  let shapes = evalArrowsShapes(args);
  shapes = variationArrowsShapes(
    args.currentNode,
    args.showVariationArrows,
    args.practicing,
    shapes,
  );
  shapes = nodeShapes(args.awaitingMove, args.currentNode, shapes);
  return shapes;
}

function nextBoardFen(boardFen: string, currentFen: string): string | null {
  const newFen = `${boardFen} ${currentFen.split(" ").slice(1).join(" ")}`;
  return newFen === currentFen ? null : newFen;
}

function computeLastMove(
  currentNode: TreeNode,
  square: Square | undefined,
  moveHighlight: boolean,
  editingMode: boolean,
): [SquareName, SquareName] | undefined {
  if (!moveHighlight || editingMode) return undefined;
  return currentNode.move && square !== undefined
    ? [chessgroundMove(currentNode.move)[0], makeSquare(square)!]
    : undefined;
}

function playerInfo(
  headers: GameHeaders,
  orientation: Orientation,
): {
  top: string;
  bottom: string;
  topElo: number | null | undefined;
  bottomElo: number | null | undefined;
  materialColor: Orientation;
  topClockColor: Orientation;
} {
  return orientation === "white"
    ? {
        top: headers.black,
        bottom: headers.white,
        topElo: headers.black_elo,
        bottomElo: headers.white_elo,
        materialColor: "black",
        topClockColor: "black",
      }
    : {
        top: headers.white,
        bottom: headers.black,
        topElo: headers.white_elo,
        bottomElo: headers.black_elo,
        materialColor: "white",
        topClockColor: "white",
      };
}

const VARIATION_BRUSHES = {
  variation: {
    key: "v",
    color: "#9b59b6",
    opacity: 0.8,
    lineWidth: 10,
  },
  // SAFETY: chessground tolerates a partial brush set at runtime; the cast keeps the typed-only `variation` brush usable.
} as unknown as DrawBrushes;

function boardBoxStyle(
  lightColor: string,
  darkColor: string,
  visualAnnotation: Annotation,
): React.CSSProperties | undefined {
  if (!isBasicAnnotation(visualAnnotation)) return undefined;
  return {
    "--light-color": lightColor,
    "--dark-color": darkColor,
  } as React.CSSProperties;
}

function outerBoxStyle(containerHeight: number): React.CSSProperties {
  return {
    display: "flex",
    flexDirection: "column",
    width: "100%",
    height: "100%",
    gap: "0.5rem",
    flexWrap: "nowrap",
    overflow: "hidden",
    margin: "0 auto",
    maxWidth:
      containerHeight > 0
        ? `calc(${containerHeight}px - 2 * ${BAR_HEIGHT} - 1rem + 25px + var(--mantine-spacing-sm))`
        : undefined,
  };
}

function buildMovable(args: {
  editingMode: boolean;
  viewOnly: boolean | undefined;
  disableVariations: boolean | undefined;
  hasChildren: boolean;
  movableColor: "white" | "black" | "both" | undefined;
  dests: Map<SquareName, SquareName[]>;
  showDests: boolean;
  onAfter: (orig: string, dest: string, metadata: { ctrlKey?: boolean }) => void;
}) {
  const {
    editingMode,
    viewOnly,
    disableVariations,
    hasChildren,
    movableColor,
    dests,
    showDests,
    onAfter,
  } = args;
  return {
    free: editingMode,
    color: movableColor,
    dests:
      editingMode || viewOnly ? undefined : disableVariations && hasChildren ? undefined : dests,
    showDests,
    events: {
      after: onAfter,
    },
  };
}

function buildDrawable(args: {
  snapArrows: boolean;
  shapes: DrawShape[];
  setShapes: (shapes: DrawShape[]) => void;
}) {
  const { snapArrows, shapes, setShapes } = args;
  return {
    enabled: true,
    visible: true,
    defaultSnapToValidMove: snapArrows,
    autoShapes: shapes,
    brushes: VARIATION_BRUSHES,
    onChange: (shapes: DrawShape[]) => {
      setShapes(shapes);
    },
  };
}

function fenWithPieceAt(fen: string, square: Square, piece: Piece): string {
  const setup = parseFen(fen).unwrap();
  setup.board.set(square, piece);
  return makeFen(setup);
}

type BoardMovePlan =
  | { kind: "none" }
  | { kind: "move"; move: NormalMove }
  | { kind: "promote"; from: Square; to: Square };

function lastRankPromotion(dest: string, pos: Chess, from: Square, turn: Orientation): boolean {
  return (
    pos.board.get(from)?.role === "pawn" &&
    ((dest[1] === "8" && turn === "white") || (dest[1] === "1" && turn === "black"))
  );
}

function planBoardMove(
  orig: string,
  dest: string,
  metadata: { ctrlKey?: boolean },
  ctx: { pos: Chess | null; turn: Orientation; editingMode: boolean; autoPromote: boolean },
): BoardMovePlan {
  if (ctx.editingMode) return { kind: "none" };
  const from = parseSquare(orig)!;
  const to = parseSquare(dest)!;
  if (!ctx.pos) return { kind: "none" };
  const { pos, turn, autoPromote } = ctx;
  if (lastRankPromotion(dest, pos, from, turn)) {
    if (autoPromote && !metadata.ctrlKey) {
      return { kind: "move", move: { from, to, promotion: "queen" } };
    }
    return { kind: "promote", from, to };
  }
  return { kind: "move", move: { from, to } };
}

async function handleIncorrectPracticeMove(args: {
  c: Position;
  i: number;
  timeTaken: number;
  san: string;
  sessionStats: PracticeSessionStats;
  setDeck: Dispatch<SetStateAction<PracticeData>>;
  setPracticeState: Dispatch<SetStateAction<PracticeState>>;
  setSessionStats: Dispatch<SetStateAction<PracticeSessionStats>>;
  t: ReturnType<typeof useTranslation>["t"];
  goToNext: () => void;
}): Promise<void> {
  const {
    c,
    i,
    timeTaken,
    san,
    sessionStats,
    setDeck,
    setPracticeState,
    setSessionStats,
    t,
    goToNext,
  } = args;
  if (sessionStats.mode !== "full") {
    updateCardPerformance(setDeck, i, c.card, 1);
  }
  setPracticeState({
    phase: "incorrect",
    currentFen: c.fen,
    answer: c.answer,
    playedMove: san,
    positionIndex: i,
    timeTaken,
  });
  setSessionStats((prev) => ({
    ...prev,
    incorrect: prev.incorrect + 1,
    streak: 0,
  }));
  notifications.show({
    title: t("Common.Incorrect"),
    message: t("Board.Practice.CorrectMoveWas", { move: c.answer }),
    color: "red",
  });
  await new Promise((resolve) => setTimeout(resolve, 500));
  goToNext();
}

function variationArrowShape(child: TreeNode, shapes: DrawShape[]): DrawShape | null {
  if (!child.move) return null;
  const m = child.move as NormalMove;
  const from = makeSquare(m.from);
  const to = makeSquare(m.to);
  if (!from || !to) return null;
  if (shapes.find((s) => s.orig === from && s.dest === to)) return null;
  return {
    orig: from,
    dest: to,
    brush: "variation",
    modifiers: {
      lineWidth: VARIATION_BRUSH_WIDTH,
    },
  };
}

function boardWheel(
  e: React.WheelEvent,
  args: { enableBoardScroll: boolean; goToNext: () => void; goToPrevious: () => void },
): void {
  if (!args.enableBoardScroll) return;
  if (e.deltaY > 0) {
    args.goToNext();
  } else {
    args.goToPrevious();
  }
}

function executeBoardMovePlan(
  plan: BoardMovePlan,
  makeMove: (move: NormalMove) => Promise<void>,
  setPendingMove: (move: NormalMove | null) => void,
): void {
  if (plan.kind === "move") {
    makeMove(plan.move);
    return;
  }
  if (plan.kind === "promote") {
    setPendingMove({ from: plan.from, to: plan.to });
  }
}

function placeSelectedPiece(
  key: string,
  currentNodeFen: string,
  piece: Piece,
  setFen: (fen: string) => void,
): void {
  const selected = parseSquare(key);
  if (!selected) return;
  setFen(fenWithPieceAt(currentNodeFen, selected, piece));
}

function annotationHintSquare(
  showComments: boolean,
  currentNode: TreeNode,
  square: Square | undefined,
): Square | undefined {
  if (
    !showComments ||
    currentNode.annotations.length === 0 ||
    !currentNode.move ||
    square === undefined
  ) {
    return undefined;
  }
  return square;
}

function createMakeMove(args: {
  pos: Chess | null;
  practicing: boolean | undefined;
  deck: PracticeData;
  cardStartTime: number;
  currentNodeFen: string;
  sessionStats: PracticeSessionStats;
  setDeck: Dispatch<SetStateAction<PracticeData>>;
  setPracticeState: Dispatch<SetStateAction<PracticeState>>;
  setSessionStats: Dispatch<SetStateAction<PracticeSessionStats>>;
  t: ReturnType<typeof useTranslation>["t"];
  goToNext: () => void;
  storeMakeMove: TreeStoreState["makeMove"];
  setPendingMove: (move: NormalMove | null) => void;
  whiteTime?: Milliseconds;
  blackTime?: Milliseconds;
  onMove?: (uci: string) => void;
}): (move: NormalMove) => Promise<void> {
  const {
    pos,
    practicing,
    deck,
    cardStartTime,
    currentNodeFen,
    sessionStats,
    setDeck,
    setPracticeState,
    setSessionStats,
    t,
    goToNext,
    storeMakeMove,
    setPendingMove,
    whiteTime,
    blackTime,
    onMove,
  } = args;

  return async (move: NormalMove) => {
    if (!pos) return;
    const san = makeSan(pos, move);
    if (practicing) {
      const c = deck.positions.find((c) => c.fen === currentNodeFen);
      if (!c) {
        return;
      }
      const i = deck.positions.indexOf(c);
      const timeTaken = Date.now() - cardStartTime;
      if (san !== c.answer) {
        await handleIncorrectPracticeMove({
          c,
          i,
          timeTaken,
          san,
          sessionStats,
          setDeck,
          setPracticeState,
          setSessionStats,
          t,
          goToNext,
        });
        return;
      }
      storeMakeMove({
        payload: move,
      });
      setPendingMove(null);
      setPracticeState({
        phase: "correct",
        currentFen: c.fen,
        answer: c.answer,
        positionIndex: i,
        timeTaken,
      });
      return;
    }
    storeMakeMove({
      payload: move,
      clock: pos.turn === "white" ? whiteTime : blackTime,
    });
    setPendingMove(null);

    if (onMove) {
      onMove(makeUci(move));
    }
  };
}

function EvalBarColumn({
  evalOpen,
  onOpen,
  score,
  orientation,
}: {
  evalOpen: boolean;
  onOpen: () => void;
  score: Score | null;
  orientation: Orientation;
}) {
  return (
    <Box
      h="100%"
      style={{
        width: 25,
      }}
    >
      {!evalOpen && (
        <Center h="100%" w="100%">
          <ActionIcon
            size="1rem"
            onClick={onOpen}
            onContextMenu={(e) => {
              onOpen();
              e.preventDefault();
            }}
          >
            <IconChevronRight />
          </ActionIcon>
        </Center>
      )}
      {evalOpen && <EvalBar score={score} orientation={orientation} />}
    </Box>
  );
}

function AnnotationHintOverlay({
  orientation,
  square,
  annotation,
}: {
  orientation: Orientation;
  square: Square;
  annotation: Annotation;
}) {
  return (
    <Box pl="2.5rem" w="100%" h="100%" pos="absolute">
      <Box pos="relative" w="100%" h="100%">
        <AnnotationHint orientation={orientation} square={square} annotation={annotation} />
      </Box>
    </Box>
  );
}

function Board({
  editingMode,
  viewOnly,
  disableVariations,
  movable = "turn",
  boardRef,
  whiteTime,
  blackTime,
  practicing,
  selectedPiece,
  onMove,
  cgRef,
  enablePremoves = false,
}: ChessboardProps) {
  const { t } = useTranslation();

  const is3d = useAtomValue(is3dAtom);

  const store = useContext(TreeStateContext)!;

  const root = useStore(store, (s) => s.root);
  const rootFen = useStore(store, (s) => s.root.fen);
  const moves = useStore(
    store,
    useShallow((s) => getVariationLine(s.root, s.position)),
  );
  const headers = useStore(store, (s) => s.headers);
  const currentNode = useStore(store, (s) => s.currentNode());

  const arrows = useAtomValue(
    bestMovesFamily({
      fen: rootFen,
      gameMoves: moves,
    }),
  );

  const goToNext = useStore(store, (s) => s.goToNext);
  const goToPrevious = useStore(store, (s) => s.goToPrevious);
  const storeMakeMove = useStore(store, (s) => s.makeMove);
  const setHeaders = useStore(store, (s) => s.setHeaders);
  const clearShapes = useStore(store, (s) => s.clearShapes);
  const setShapes = useStore(store, (s) => s.setShapes);
  const setFen = useStore(store, (s) => s.setFen);

  const [pos, error] = positionFromFen(currentNode.fen);
  const [whiteFideOpen, setWhiteFideOpen] = useState(false);
  const [blackFideOpen, setBlackFideOpen] = useState(false);

  const moveInput = useAtomValue(moveInputAtom);
  const showDests = useAtomValue(showDestsAtom);
  const moveHighlight = useAtomValue(moveHighlightAtom);
  const showArrows = useAtomValue(showArrowsAtom);
  const showVariationArrows = useAtomValue(showVariationArrowsAtom);
  const showConsecutiveArrows = useAtomValue(showConsecutiveArrowsAtom);
  const eraseDrawablesOnClick = useAtomValue(eraseDrawablesOnClickAtom);
  const autoPromote = useAtomValue(autoPromoteAtom);
  const forcedEP = useAtomValue(forcedEnPassantAtom);
  const showCoordinates = useAtomValue(showCoordinatesAtom);
  const materialDisplay = useAtomValue(materialDisplayAtom);

  const dests = computeDests(pos, forcedEP);

  const [pendingMove, setPendingMove] = useState<NormalMove | null>(null);

  const turn: Orientation = pos?.turn || "white";
  const orientation: Orientation = headers.orientation || "white";
  const toggleOrientation = () =>
    setHeaders({
      ...headers,
      fen: root.fen,
      orientation: toggledOrientation(orientation),
    });

  const keyMap = useAtomValue(keyMapAtom);
  useHotkeys(keyMap.SWAP_ORIENTATION.keys, () => toggleOrientation());
  const currentTab = useAtomValue(currentTabAtom);
  const tabFile = getTabFile(currentTab);
  const [evalOpen, setEvalOpen] = useAtom(currentEvalOpenAtom);

  const [deck, setDeck] = useAtom(
    deckAtomFamily({
      file: tabFile?.path || "",
      game: getTabGameNumber(currentTab),
    }),
  );

  const [practiceState, setPracticeState] = useAtom(practiceStateAtom);
  const [sessionStats, setSessionStats] = useAtom(practiceSessionStatsAtom);
  const cardStartTime = useAtomValue(practiceCardStartTimeAtom);

  const makeMove = createMakeMove({
    pos,
    practicing,
    deck,
    cardStartTime,
    currentNodeFen: currentNode.fen,
    sessionStats,
    setDeck,
    setPracticeState,
    setSessionStats,
    t,
    goToNext,
    storeMakeMove,
    setPendingMove,
    whiteTime,
    blackTime,
    onMove,
  });

  const awaitingMove = practicing && practiceState.phase === "waiting";
  const shapes = buildBoardShapes({
    showArrows,
    evalOpen,
    arrows,
    pos,
    showConsecutiveArrows,
    showVariationArrows,
    practicing,
    currentNode,
    awaitingMove,
  });

  const clockVisible = hasClock(headers, whiteTime, blackTime);

  const practiceLock = !!practicing && !hasPracticeCardAt(deck.positions, currentNode.fen);

  const movableColor = useMemo(
    () => computeMovableColor({ practiceLock, editingMode, movable, turn }),
    [practiceLock, editingMode, movable, turn],
  );

  const theme = useMantineTheme();
  const color = ANNOTATION_INFO[currentNode.annotations[0]]?.color || "gray";
  const lightColor = theme.colors[color][6];
  const darkColor = theme.colors[color][8];

  const [enableBoardScroll] = useAtom(enableBoardScrollAtom);
  const [snapArrows] = useAtom(snapArrowsAtom);
  const showComments = useAtomValue(currentShowCommentsAtom);
  const visualAnnotation = showComments ? currentNode.annotations[0] : "";

  const setBoardFen = useCallback(
    (fen: string) => {
      if (!fen || !editingMode) {
        return;
      }
      const newFen = nextBoardFen(fen, currentNode.fen);
      if (newFen) {
        setFen(newFen);
      }
    },
    [editingMode, currentNode, setFen],
  );

  useHotkeys(keyMap.TOGGLE_EVAL_BAR.keys, () => setEvalOpen((e) => !e));

  const square = getMoveDestination(currentNode);

  const lastMove = computeLastMove(currentNode, square, moveHighlight, editingMode);

  const { top, bottom, topElo, bottomElo, materialColor, topClockColor } = playerInfo(
    headers,
    orientation,
  );
  const { ref: containerRef, height: containerHeight } = useElementSize();

  const handleAfter = (orig: string, dest: string, metadata: { ctrlKey?: boolean }) => {
    executeBoardMovePlan(
      planBoardMove(orig, dest, metadata, { pos, turn, editingMode, autoPromote }),
      makeMove,
      setPendingMove,
    );
  };

  const handleSelect = (key: string) => {
    if (editingMode && selectedPiece) {
      placeSelectedPiece(key, currentNode.fen, selectedPiece, setFen);
    }
  };

  const handleBoardClick = () => {
    if (eraseDrawablesOnClick) clearShapes();
  };

  const handleBoardWheel = (e: React.WheelEvent) =>
    boardWheel(e, { enableBoardScroll, goToNext, goToPrevious });

  const handlePromotionConfirm = (p: Role) => {
    if (pendingMove) {
      makeMove({
        from: pendingMove.from,
        to: pendingMove.to,
        promotion: p,
      });
    }
  };

  const handleOpenTopFide = () => {
    if (orientation === "white") setBlackFideOpen(true);
    else setWhiteFideOpen(true);
  };

  const handleOpenBottomFide = () => {
    if (orientation === "white") setWhiteFideOpen(true);
    else setBlackFideOpen(true);
  };

  const hintSquare = annotationHintSquare(showComments, currentNode, square);

  return (
    <>
      <Box w="100%" h="100%" ref={containerRef}>
        <Box style={outerBoxStyle(containerHeight)}>
          <BoardBar name={top} rating={topElo} onNameClick={handleOpenTopFide} height={BAR_HEIGHT}>
            <ShowMaterial fen={currentNode.fen} color={materialColor} mode={materialDisplay} />
            {clockVisible && (
              <Clock
                color={topClockColor}
                turn={turn}
                whiteTime={whiteTime}
                blackTime={blackTime}
              />
            )}
          </BoardBar>
          <Group
            style={{
              position: "relative",
              flexWrap: "nowrap",
              flex: 1,
              minHeight: 0,
            }}
            gap="sm"
          >
            {hintSquare !== undefined && (
              <AnnotationHintOverlay
                orientation={orientation}
                square={hintSquare}
                annotation={currentNode.annotations[0]}
              />
            )}
            <EvalBarColumn
              evalOpen={evalOpen}
              onOpen={() => setEvalOpen(true)}
              score={currentNode.score || null}
              orientation={orientation}
            />
            <Box
              style={boardBoxStyle(lightColor, darkColor, visualAnnotation)}
              className={`${classes.chessboard} ${is3d ? "is3d" : ""}`}
              ref={boardRef}
              onClick={handleBoardClick}
              onWheel={handleBoardWheel}
            >
              <PromotionModal
                pendingMove={pendingMove}
                cancelMove={() => setPendingMove(null)}
                confirmMove={handlePromotionConfirm}
                turn={turn}
                orientation={orientation}
              />

              <Chessground
                ref={cgRef}
                setBoardFen={setBoardFen}
                orientation={orientation}
                fen={currentNode.fen}
                animation={{ enabled: !editingMode }}
                coordinates={showCoordinates !== "no"}
                coordinatesOnSquares={showCoordinates === "all"}
                movable={buildMovable({
                  editingMode,
                  viewOnly,
                  disableVariations,
                  hasChildren: currentNode.children.length > 0,
                  movableColor,
                  dests,
                  showDests,
                  onAfter: handleAfter,
                })}
                events={{
                  select: handleSelect,
                }}
                turnColor={turn}
                check={moveHighlight && pos?.isCheck()}
                lastMove={lastMove}
                premovable={{
                  enabled: enablePremoves && !editingMode && !viewOnly,
                }}
                draggable={{
                  enabled: true,
                  deleteOnDropOff: editingMode,
                }}
                drawable={buildDrawable({ snapArrows, shapes, setShapes })}
              />
            </Box>
          </Group>
          <BoardBar
            name={bottom}
            rating={bottomElo}
            onNameClick={handleOpenBottomFide}
            height={BAR_HEIGHT}
          >
            {error && (
              <Text ta="center" c="red">
                {t(chessopsError(error))}
              </Text>
            )}

            {moveInput && <MoveInput currentNode={currentNode} />}

            <ShowMaterial fen={currentNode.fen} color={orientation} mode={materialDisplay} />
            {clockVisible && (
              <Clock color={orientation} turn={turn} whiteTime={whiteTime} blackTime={blackTime} />
            )}
          </BoardBar>
        </Box>
      </Box>
      <FideInfo opened={whiteFideOpen} setOpened={setWhiteFideOpen} name={headers.white} />
      <FideInfo opened={blackFideOpen} setOpened={setBlackFideOpen} name={headers.black} />
    </>
  );
}

export default memo(Board);
