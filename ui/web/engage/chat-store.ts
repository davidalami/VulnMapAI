// Chat threads for the inspector's Chat tab, one per node and acting identity.
//
// The thread lives in memory only, and is sent back with each question so a follow-up is read in
// the context of what was already discussed. Nothing here is persisted: the model's reply is a
// reading aid, and a reload starts a fresh discussion from the committed record.
//
// Threads are keyed by identity as well as node, because an answer may quote evidence the acting
// role was allowed to read. Switching identity must not hand that answer to a role the server
// would refuse, so the previous identity's thread stays behind its own key.

import { create } from "zustand";

export interface ChatTurn {
  question: string;
  answer: string;
  /** The context sections the server used for this answer. */
  context: string[];
  model: string;
  at: string;
}

interface ChatStore {
  threads: Record<string, ChatTurn[]>;
  turns: (key: string) => ChatTurn[];
  append: (key: string, turn: ChatTurn) => void;
  clear: (key: string) => void;
}

/** A bounded thread: the server replays at most this many turns anyway. */
const MAX_TURNS = 12;

/** The store key for one identity's discussion of one node. */
export function chatKey(userId: string | null | undefined, nodeId: string): string {
  return `${userId ?? "anonymous"}|${nodeId}`;
}

export const useChat = create<ChatStore>((set, get) => ({
  threads: {},
  turns: (key) => get().threads[key] ?? [],
  append: (key, turn) => set((s) => ({
    threads: { ...s.threads, [key]: [...(s.threads[key] ?? []), turn].slice(-MAX_TURNS) },
  })),
  clear: (key) => set((s) => {
    const threads = { ...s.threads };
    delete threads[key];
    return { threads };
  }),
}));
