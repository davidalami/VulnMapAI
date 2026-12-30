// Application-level state: session, reference catalogs, theme and layout preferences.

import { create } from "zustand";
import type { Engagement, FixtureInfo, ImporterInfo, Permission, ReportTemplate, Session, User } from "../shared/contracts.ts";
import { api, type Capabilities, type HealthReport, type ScanRunInfo } from "./api.ts";

// ---------------------------------------------------------------- theme

export type ThemePreference = "light" | "dark" | "system";

export function readThemePreference(): ThemePreference {
  try {
    const v = localStorage.getItem("kit-theme");
    return v === "light" || v === "dark" ? v : "system";
  } catch { return "system"; }
}

export function resolveTheme(pref: ThemePreference): "light" | "dark" {
  if (pref !== "system") return pref;
  return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

/** data-theme and data-sds-mode always agree. */
export function applyTheme(mode: "light" | "dark"): void {
  const el = document.documentElement;
  el.setAttribute("data-theme", mode);
  el.setAttribute("data-sds-mode", mode);
}

// ---------------------------------------------------------------- layout preferences

const LAYOUT_KEY = "vulnmapai-chat-layout";

export interface EngagePrefs { lastEngagementId?: string; inspectorWidth?: number; inspectorOpen?: boolean; minimap?: boolean }

/**
 * The existing workspace stores its layout under this key. Engage only adds an
 * `engage` property and leaves every other property as it found it.
 */
function readLayout(): Record<string, unknown> {
  try {
    const raw = localStorage.getItem(LAYOUT_KEY);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, unknown>;
    return { preset: parsed };
  } catch {
    const raw = (() => { try { return localStorage.getItem(LAYOUT_KEY); } catch { return null; } })();
    return raw ? { preset: raw } : {};
  }
}

export function readEngagePrefs(): EngagePrefs {
  const engage = readLayout().engage;
  return engage && typeof engage === "object" ? (engage as EngagePrefs) : {};
}

export function writeEngagePrefs(patch: EngagePrefs): void {
  try {
    const layout = readLayout();
    layout.engage = { ...readEngagePrefs(), ...patch };
    localStorage.setItem(LAYOUT_KEY, JSON.stringify(layout));
  } catch { /* storage unavailable: preferences are simply not kept */ }
}

// ---------------------------------------------------------------- store

interface AppStore {
  ready: boolean;
  bootError: unknown;
  user: User | null;
  users: User[];
  permissions: Permission[];
  capabilities: Capabilities | null;
  health: HealthReport | null;
  importers: ImporterInfo[];
  fixtures: FixtureInfo[];
  templates: ReportTemplate[];
  /** Scan runs the service can import from, newest first. */
  scanRuns: ScanRunInfo[];
  engagements: Engagement[];
  themePreference: ThemePreference;
  theme: "light" | "dark";
  boot: () => Promise<void>;
  refreshHealth: () => Promise<void>;
  refreshCapabilities: () => Promise<void>;
  refreshScanRuns: () => Promise<void>;
  refreshEngagements: () => Promise<Engagement[]>;
  switchUser: (userId: string) => Promise<void>;
  setTheme: (pref: ThemePreference) => void;
  can: (permission: Permission) => boolean;
}

function applySession(session: Session) {
  return { user: session.user, users: session.users, permissions: session.permissions };
}

export const useApp = create<AppStore>((set, get) => ({
  ready: false, bootError: null, user: null, users: [], permissions: [], capabilities: null, health: null,
  importers: [], fixtures: [], templates: [], scanRuns: [], engagements: [],
  themePreference: readThemePreference(), theme: resolveTheme(readThemePreference()),

  boot: async () => {
    set({ bootError: null });
    try {
      const [session, capabilities, health, importers, fixtures, templates, scanRuns, engagements] = await Promise.all([
        api.session(), api.capabilities(), api.health().catch(() => null), api.importers(), api.fixtures(), api.templates(), api.scanRuns(), api.engagements(),
      ]);
      set({ ...applySession(session), capabilities, health, importers, fixtures, templates, scanRuns, engagements, ready: true });
    } catch (err) {
      set({ bootError: err });
    }
  },

  refreshHealth: async () => {
    try { set({ health: await api.health() }); } catch { /* health is advisory; ignore */ }
  },

  refreshCapabilities: async () => {
    try { set({ capabilities: await api.capabilities() }); } catch { /* re-reads on next boot */ }
  },

  refreshScanRuns: async () => {
    try { set({ scanRuns: await api.scanRuns() }); } catch { /* catalog re-reads on next boot */ }
  },

  refreshEngagements: async () => {
    const engagements = await api.engagements();
    set({ engagements });
    return engagements;
  },

  switchUser: async (userId) => {
    const session = await api.switchUser(userId);
    const engagements = await api.engagements();
    set({ ...applySession(session), engagements });
  },

  setTheme: (pref) => {
    try {
      if (pref === "system") localStorage.removeItem("kit-theme");
      else localStorage.setItem("kit-theme", pref);
    } catch { /* ignore */ }
    const theme = resolveTheme(pref);
    applyTheme(theme);
    set({ themePreference: pref, theme });
  },

  can: (permission) => get().permissions.includes(permission),
}));
