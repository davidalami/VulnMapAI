// Chat threads for the inspector's Chat tab, one per node.
//
// The thread lives in memory only, and is sent back with each question so a follow-up is read in
// the context of what was already discussed. Nothing here is persisted: the model's reply is a
// reading aid, and a reload starts a fresh discussion from the committed record.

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
  turns: (nodeId: string) => ChatTurn[];
  append: (nodeId: string, turn: ChatTurn) => void;
  clear: (nodeId: string) => void;
}

/** A bounded thread: the server replays at most this many turns anyway. */
const MAX_TURNS = 12;

export const useChat = create<ChatStore>((set, get) => ({
  threads: {},
  turns: (nodeId) => get().threads[nodeId] ?? [],
  append: (nodeId, turn) => set((s) => ({
    threads: { ...s.threads, [nodeId]: [...(s.threads[nodeId] ?? []), turn].slice(-MAX_TURNS) },
  })),
  clear: (nodeId) => set((s) => {
    const threads = { ...s.threads };
    delete threads[nodeId];
    return { threads };
  }),
}));
