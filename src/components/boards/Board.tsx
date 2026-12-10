import type { DrawBrushes, DrawShape } from "@lichess-org/chessground/draw";
import type { Key } from "@lichess-org/chessground/types";
import {
  ActionIcon,
  Box,
  Center,
  Group,
  Text,
  type MantineTheme,
  useMantineTheme,
} from "@mantine/core";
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
  whiteTime: Milliseconds | undefined,
  blackTime: Milliseconds | undefined,
): boolean {
  return (
    whiteTime !== undefined ||
    blackTime !== undefined ||
    !!headers.time_control ||
    !!headers.white_time_control ||
    !!headers.black_time_control
  );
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

type EvalArrowsArgs = {
  showArrows: boolean;
  evalOpen: boolean;
  arrows: Parameters<typeof buildEvalArrows>[0];
  pos: Chess | null;
  showConsecutiveArrows: boolean;
};

// The user wants engine arrows: the preference is on and the eval panel is open.
function evalArrowsWanted({ showArrows, evalOpen }: EvalArrowsArgs): boolean {
  return showArrows && evalOpen;
}

// There is something to draw on a legal position.
function evalArrowsDrawable({ arrows, pos }: EvalArrowsArgs): boolean {
  return arrows.size > 0 && pos !== null;
}

function evalArrowsShapes(args: EvalArrowsArgs): DrawShape[] {
  if (!evalArrowsWanted(args) || !evalArrowsDrawable(args)) return [];
  return buildEvalArrows(args.arrows, args.showConsecutiveArrows);
}

// Variation arrows are a study aid; practice hides them because they would give the answer away.
function variationArrowsWanted(showVariationArrows: boolean, practicing: boolean | undefined) {
  return showVariationArrows && !practicing;
}

export function variationArrowsShapes(
  currentNode: TreeNode,
  showVariationArrows: boolean,
  practicing: boolean | undefined,
  shapes: DrawShape[],
): DrawShape[] {
  if (!variationArrowsWanted(showVariationArrows, practicing)) return shapes;
  if (currentNode.children.length <= 1) return shapes;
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
} {
  return orientation === "white"
    ? {
        top: headers.black,
        bottom: headers.white,
        topElo: headers.black_elo,
        bottomElo: headers.white_elo,
        materialColor: "black",
      }
    : {
        top: headers.white,
        bottom: headers.black,
        topElo: headers.white_elo,
        bottomElo: headers.black_elo,
        materialColor: "white",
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

// The square tint for the current move's annotation, as the board's light/dark CSS colours.
type BoardColors = { light: string; dark: string };

function annotationColors(theme: MantineTheme, annotation: Annotation): BoardColors {
  // A node without annotations indexes `undefined` at runtime; that falls back to gray.
  const color = ANNOTATION_INFO[annotation]?.color || "gray";
  return { light: theme.colors[color][6], dark: theme.colors[color][8] };
}

function boardBoxStyle(
  colors: BoardColors,
  visualAnnotation: Annotation,
): React.CSSProperties | undefined {
  if (!isBasicAnnotation(visualAnnotation)) return undefined;
  return {
    "--light-color": colors.light,
    "--dark-color": colors.dark,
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
  onAfter: (orig: Key, dest: Key, metadata: { ctrlKey?: boolean }) => void;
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

function lastRankPromotion(dest: Key, pos: Chess, from: Square, turn: Orientation): boolean {
  return (
    pos.board.get(from)?.role === "pawn" &&
    ((dest[1] === "8" && turn === "white") || (dest[1] === "1" && turn === "black"))
  );
}

function planBoardMove(
  orig: Key,
  dest: Key,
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
  key: Key,
  currentNodeFen: string,
  piece: Piece,
  setFen: (fen: string) => void,
): void {
  const selected = parseSquare(key);
  if (!selected) return;
  setFen(fenWithPieceAt(currentNodeFen, selected, piece));
}

// Only a node reached by a move can carry a move-annotation glyph on the board.
function isAnnotatedMove(node: TreeNode): boolean {
  return node.annotations.length > 0 && !!node.move;
}

function annotationHintSquare(
  showComments: boolean,
  currentNode: TreeNode,
  square: Square | undefined,
): Square | undefined {
  return showComments && isAnnotatedMove(currentNode) ? square : undefined;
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

function isPracticeLocked(
  practicing: boolean | undefined,
  positions: Position[],
  fen: string,
): boolean {
  return !!practicing && !positions.some((c) => c.fen === fen);
}

function premovesEnabled(
  enablePremoves: boolean,
  editingMode: boolean,
  viewOnly: boolean | undefined,
): boolean {
  return enablePremoves && !editingMode && !viewOnly;
}

// Tree state and actions the board reads from the surrounding TreeStateContext.
function useBoardTree() {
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

  return {
    root,
    headers,
    currentNode,
    arrows,
    goToNext: useStore(store, (s) => s.goToNext),
    goToPrevious: useStore(store, (s) => s.goToPrevious),
    storeMakeMove: useStore(store, (s) => s.makeMove),
    setHeaders: useStore(store, (s) => s.setHeaders),
    clearShapes: useStore(store, (s) => s.clearShapes),
    setShapes: useStore(store, (s) => s.setShapes),
    setFen: useStore(store, (s) => s.setFen),
  };
}

function useBoardPreferences() {
  return {
    is3d: useAtomValue(is3dAtom),
    moveInput: useAtomValue(moveInputAtom),
    showDests: useAtomValue(showDestsAtom),
    moveHighlight: useAtomValue(moveHighlightAtom),
    showArrows: useAtomValue(showArrowsAtom),
    showVariationArrows: useAtomValue(showVariationArrowsAtom),
    showConsecutiveArrows: useAtomValue(showConsecutiveArrowsAtom),
    eraseDrawablesOnClick: useAtomValue(eraseDrawablesOnClickAtom),
    autoPromote: useAtomValue(autoPromoteAtom),
    forcedEP: useAtomValue(forcedEnPassantAtom),
    showCoordinates: useAtomValue(showCoordinatesAtom),
    materialDisplay: useAtomValue(materialDisplayAtom),
    enableBoardScroll: useAtomValue(enableBoardScrollAtom),
    snapArrows: useAtomValue(snapArrowsAtom),
    showComments: useAtomValue(currentShowCommentsAtom),
  };
}

// The practice deck of the current tab and the session state of the running drill.
function usePracticeSession() {
  const currentTab = useAtomValue(currentTabAtom);
  const [deck, setDeck] = useAtom(
    deckAtomFamily({
      file: getTabFile(currentTab)?.path || "",
      game: getTabGameNumber(currentTab),
    }),
  );
  const [practiceState, setPracticeState] = useAtom(practiceStateAtom);
  const [sessionStats, setSessionStats] = useAtom(practiceSessionStatsAtom);
  const cardStartTime = useAtomValue(practiceCardStartTimeAtom);
  return {
    deck,
    setDeck,
    practiceState,
    setPracticeState,
    sessionStats,
    setSessionStats,
    cardStartTime,
  };
}

// Which player's FIDE card is open; the top and bottom bars map to colours by orientation.
function useFideDialogs(orientation: Orientation) {
  const [whiteFideOpen, setWhiteFideOpen] = useState(false);
  const [blackFideOpen, setBlackFideOpen] = useState(false);
  const open = (color: Orientation) =>
    color === "white" ? setWhiteFideOpen(true) : setBlackFideOpen(true);
  return {
    whiteFideOpen,
    setWhiteFideOpen,
    blackFideOpen,
    setBlackFideOpen,
    openTop: () => open(toggledOrientation(orientation)),
    openBottom: () => open(orientation),
  };
}

// Writes a board edit back as a full FEN, keeping the side to move, castling and clocks.
function useSetBoardFen(
  editingMode: boolean,
  currentNode: TreeNode,
  setFen: (fen: string) => void,
) {
  return useCallback(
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
}

function createBoardHandlers(args: {
  plan: { pos: Chess | null; turn: Orientation; editingMode: boolean; autoPromote: boolean };
  makeMove: (move: NormalMove) => Promise<void>;
  pendingMove: NormalMove | null;
  setPendingMove: (move: NormalMove | null) => void;
  selectedPiece: Piece | null | undefined;
  currentNodeFen: string;
  setFen: (fen: string) => void;
  eraseDrawablesOnClick: boolean;
  clearShapes: () => void;
  enableBoardScroll: boolean;
  goToNext: () => void;
  goToPrevious: () => void;
}) {
  const { plan, makeMove, pendingMove, setPendingMove, selectedPiece } = args;
  return {
    after: (orig: Key, dest: Key, metadata: { ctrlKey?: boolean }) => {
      executeBoardMovePlan(planBoardMove(orig, dest, metadata, plan), makeMove, setPendingMove);
    },
    select: (key: Key) => {
      if (plan.editingMode && selectedPiece) {
        placeSelectedPiece(key, args.currentNodeFen, selectedPiece, args.setFen);
      }
    },
    click: () => {
      if (args.eraseDrawablesOnClick) args.clearShapes();
    },
    wheel: (e: React.WheelEvent) => boardWheel(e, args),
    confirmPromotion: (role: Role) => {
      if (pendingMove) {
        makeMove({ from: pendingMove.from, to: pendingMove.to, promotion: role });
      }
    },
  };
}

// One player's bar: name and rating, then any extra content, material and the clock.
function PlayerBar({
  name,
  rating,
  onNameClick,
  color,
  fen,
  materialDisplay,
  clockVisible,
  turn,
  whiteTime,
  blackTime,
  children,
}: {
  name: string;
  rating: number | null | undefined;
  onNameClick: () => void;
  color: Orientation;
  fen: string;
  materialDisplay: "diff" | "all" | "none";
  clockVisible: boolean;
  turn: Orientation;
  whiteTime?: Milliseconds;
  blackTime?: Milliseconds;
  children?: React.ReactNode;
}) {
  return (
    <BoardBar name={name} rating={rating} onNameClick={onNameClick} height={BAR_HEIGHT}>
      {children}
      <ShowMaterial fen={fen} color={color} mode={materialDisplay} />
      {clockVisible && (
        <Clock color={color} turn={turn} whiteTime={whiteTime} blackTime={blackTime} />
      )}
    </BoardBar>
  );
}

// The bottom bar's extras: the position error, if any, and the typed-move input.
function BottomBarExtras({
  error,
  moveInput,
  currentNode,
}: {
  error: ReturnType<typeof positionFromFen>[1];
  moveInput: boolean;
  currentNode: TreeNode;
}) {
  const { t } = useTranslation();
  return (
    <>
      {error && (
        <Text ta="center" c="red">
          {t(chessopsError(error))}
        </Text>
      )}

      {moveInput && <MoveInput currentNode={currentNode} />}
    </>
  );
}

// Everything the native board needs except its ref and the FEN write-back.
function chessgroundConfig(args: {
  editingMode: boolean;
  viewOnly: boolean | undefined;
  disableVariations: boolean | undefined;
  enablePremoves: boolean;
  currentNode: TreeNode;
  pos: Chess | null;
  turn: Orientation;
  orientation: Orientation;
  prefs: ReturnType<typeof useBoardPreferences>;
  movableColor: "white" | "black" | "both" | undefined;
  square: Square | undefined;
  shapes: DrawShape[];
  setShapes: (shapes: DrawShape[]) => void;
  handlers: ReturnType<typeof createBoardHandlers>;
}) {
  const { editingMode, viewOnly, currentNode, pos, prefs } = args;
  return {
    orientation: args.orientation,
    fen: currentNode.fen,
    animation: { enabled: !editingMode },
    coordinates: prefs.showCoordinates !== "no",
    coordinatesOnSquares: prefs.showCoordinates === "all",
    movable: buildMovable({
      editingMode,
      viewOnly,
      disableVariations: args.disableVariations,
      hasChildren: currentNode.children.length > 0,
      movableColor: args.movableColor,
      dests: computeDests(pos, prefs.forcedEP),
      showDests: prefs.showDests,
      onAfter: args.handlers.after,
    }),
    events: {
      select: args.handlers.select,
    },
    turnColor: args.turn,
    check: prefs.moveHighlight && pos?.isCheck(),
    lastMove: computeLastMove(currentNode, args.square, prefs.moveHighlight, editingMode),
    premovable: {
      enabled: premovesEnabled(args.enablePremoves, editingMode, viewOnly),
    },
    draggable: {
      enabled: true,
      deleteOnDropOff: editingMode,
    },
    drawable: buildDrawable({
      snapArrows: prefs.snapArrows,
      shapes: args.shapes,
      setShapes: args.setShapes,
    }),
  };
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
  const tree = useBoardTree();
  const { root, headers, currentNode, setFen } = tree;
  const prefs = useBoardPreferences();
  const practice = usePracticeSession();
  const keyMap = useAtomValue(keyMapAtom);
  const [evalOpen, setEvalOpen] = useAtom(currentEvalOpenAtom);
  const [pendingMove, setPendingMove] = useState<NormalMove | null>(null);
  const theme = useMantineTheme();
  const { ref: containerRef, height: containerHeight } = useElementSize();

  const [pos, error] = positionFromFen(currentNode.fen);
  const turn: Orientation = pos?.turn || "white";
  const orientation: Orientation = headers.orientation || "white";
  const fide = useFideDialogs(orientation);

  useHotkeys(keyMap.SWAP_ORIENTATION.keys, () =>
    tree.setHeaders({ ...headers, fen: root.fen, orientation: toggledOrientation(orientation) }),
  );
  useHotkeys(keyMap.TOGGLE_EVAL_BAR.keys, () => setEvalOpen((e) => !e));

  const practiceLock = isPracticeLocked(practicing, practice.deck.positions, currentNode.fen);
  const movableColor = useMemo(
    () => computeMovableColor({ practiceLock, editingMode, movable, turn }),
    [practiceLock, editingMode, movable, turn],
  );
  const setBoardFen = useSetBoardFen(editingMode, currentNode, setFen);

  const makeMove = createMakeMove({
    ...practice,
    pos,
    practicing,
    currentNodeFen: currentNode.fen,
    t,
    goToNext: tree.goToNext,
    storeMakeMove: tree.storeMakeMove,
    setPendingMove,
    whiteTime,
    blackTime,
    onMove,
  });
  const handlers = createBoardHandlers({
    ...tree,
    ...prefs,
    plan: { pos, turn, editingMode, autoPromote: prefs.autoPromote },
    makeMove,
    pendingMove,
    setPendingMove,
    selectedPiece,
    currentNodeFen: currentNode.fen,
  });

  const shapes = buildBoardShapes({
    ...prefs,
    evalOpen,
    arrows: tree.arrows,
    pos,
    practicing,
    currentNode,
    awaitingMove: practicing && practice.practiceState.phase === "waiting",
  });
  const colors = annotationColors(theme, currentNode.annotations[0]);
  const visualAnnotation = prefs.showComments ? currentNode.annotations[0] : "";
  const square = getMoveDestination(currentNode);
  const hintSquare = annotationHintSquare(prefs.showComments, currentNode, square);
  const players = playerInfo(headers, orientation);
  const bar = {
    fen: currentNode.fen,
    materialDisplay: prefs.materialDisplay,
    clockVisible: hasClock(headers, whiteTime, blackTime),
    turn,
    whiteTime,
    blackTime,
  };

  return (
    <>
      <Box w="100%" h="100%" ref={containerRef}>
        <Box style={outerBoxStyle(containerHeight)}>
          <PlayerBar
            {...bar}
            name={players.top}
            rating={players.topElo}
            onNameClick={fide.openTop}
            color={players.materialColor}
          />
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
              style={boardBoxStyle(colors, visualAnnotation)}
              className={`${classes.chessboard} ${prefs.is3d ? "is3d" : ""}`}
              ref={boardRef}
              onClick={handlers.click}
              onWheel={handlers.wheel}
            >
              <PromotionModal
                pendingMove={pendingMove}
                cancelMove={() => setPendingMove(null)}
                confirmMove={handlers.confirmPromotion}
                turn={turn}
                orientation={orientation}
              />

              <Chessground
                ref={cgRef}
                setBoardFen={setBoardFen}
                {...chessgroundConfig({
                  editingMode,
                  viewOnly,
                  disableVariations,
                  enablePremoves,
                  currentNode,
                  pos,
                  turn,
                  orientation,
                  prefs,
                  movableColor,
                  square,
                  shapes,
                  setShapes: tree.setShapes,
                  handlers,
                })}
              />
            </Box>
          </Group>
          <PlayerBar
            {...bar}
            name={players.bottom}
            rating={players.bottomElo}
            onNameClick={fide.openBottom}
            color={orientation}
          >
            <BottomBarExtras error={error} moveInput={prefs.moveInput} currentNode={currentNode} />
          </PlayerBar>
        </Box>
      </Box>
      <FideInfo
        opened={fide.whiteFideOpen}
        setOpened={fide.setWhiteFideOpen}
        name={headers.white}
      />
      <FideInfo
        opened={fide.blackFideOpen}
        setOpened={fide.setBlackFideOpen}
        name={headers.black}
      />
    </>
  );
}

export default memo(Board);
