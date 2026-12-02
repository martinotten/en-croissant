import { atomWithStorage } from "jotai/utils";
import type { Session } from "@/utils/session";

export const sessionsAtom = atomWithStorage<Session[]>("sessions", []);
