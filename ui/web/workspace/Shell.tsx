// Workspace shell: top navigation, workspace modes, engagement selector, theme and the
// mock identity switcher. Engage is the default mode.

import { useEffect, useState } from "react";
import { readEngagePrefs, useApp, type ThemePreference } from "../app-store.ts";
import { formatDate, titleCase } from "../format.ts";
import { Icon } from "../icons.tsx";
import { Chip, cx, EmptyState, ErrorBanner, IconButton, Loading, Popover, toast, Toasts } from "../ui.tsx";
import { AdoptRunDialog, NewEngagementDialog } from "../engage/Dialogs.tsx";
import { EngageWorkspace, NoEngagement } from "../engage/EngageWorkspace.tsx";
import { ReportPage } from "../report/findings-report-page.tsx";

type Route =
  | { mode: "engage"; engagementId: string | null }
  | { mode: "chat" | "split" | "canvas" }
  | { mode: "report"; engagementId: string; reportId: string };

function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, "").split("/").filter(Boolean).map(decodeURIComponent);
  if (parts[0] === "report" && parts[1] && parts[2]) return { mode: "report", engagementId: parts[1], reportId: parts[2] };
  if (parts[0] === "chat" || parts[0] === "split" || parts[0] === "canvas") return { mode: parts[0] };
  // Engage is the default entry when the URL does not name another mode.
  return { mode: "engage", engagementId: parts[0] === "engage" ? parts[1] ?? null : null };
}

function useRoute(): Route {
  const [route, setRoute] = useState(() => parseRoute(location.hash));
  useEffect(() => {
    const on = () => setRoute(parseRoute(location.hash));
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return route;
}

const MODES = [["engage", "Engage"], ["chat", "Chat"], ["split", "Split"], ["canvas", "Canvas"]] as const;
const THEME_NEXT: Record<ThemePreference, ThemePreference> = { system: "light", light: "dark", dark: "system" };

function ExistingMode({ mode, engagementId }: { mode: string; engagementId: string | null }) {
  return (
    <div className="eg-state">
      <EmptyState icon="info" title={`${titleCase(mode)} is an existing workspace mode`}
        action={<a className="kit-btn kit-btn--primary" href={engagementId ? `#/engage/${engagementId}` : "#/engage"}>Back to Engage</a>}>
        Chat, Split and Canvas belong to the existing VulnMapAI workspace and are not part of this standalone Engage build. The navigation is kept so switching modes does not lose the engagement: its data and your graph layout are stored by the service.
      </EmptyState>
    </div>
  );
}

export function Shell() {
  const route = useRoute();
  const app = useApp();
  const runs = useApp((s) => s.scanRuns);
  const [creating, setCreating] = useState(false);
  const [adopting, setAdopting] = useState(false);

  useEffect(() => { void useApp.getState().boot(); }, []);
  // Follow the system theme while the preference is "system".
  useEffect(() => {
    const mq = matchMedia("(prefers-color-scheme: dark)");
    const on = () => { if (useApp.getState().themePreference === "system") useApp.getState().setTheme("system"); };
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);

  if (app.bootError) return <div className="eg-state"><div style={{ maxWidth: 520 }}><ErrorBanner error={app.bootError} onRetry={() => { void app.boot(); }} /></div></div>;
  if (!app.ready || !app.user) return <div className="eg-state"><Loading label="Starting workspace…" /></div>;

  const known = (id: string | null | undefined) => (id && app.engagements.some((e) => e.id === id) ? id : null);
  const currentId = route.mode === "engage"
    ? route.engagementId ?? known(readEngagePrefs().lastEngagementId) ?? app.engagements[0]?.id ?? null
    : route.mode === "report" ? route.engagementId : known(readEngagePrefs().lastEngagementId) ?? app.engagements[0]?.id ?? null;
  const current = app.engagements.find((e) => e.id === currentId) ?? null;
  const canCreate = app.permissions.includes("engagement.create");

  if (route.mode === "report") {
    return <><ReportPage engagementId={route.engagementId} reportId={route.reportId} /><Toasts /></>;
  }

  return (
    <div className="ws">
      <header className="ws-top">
        <a className="ws-brand" href="#/engage" aria-label="VulnMapAI home"><span className="ws-brand__mark" aria-hidden="true"><Icon name="graph" size={16} /></span>VulnMapAI</a>
        <nav className="ws-modes" aria-label="Workspace mode">
          {MODES.map(([id, label]) => (
            <a key={id} href={id === "engage" ? (currentId ? `#/engage/${currentId}` : "#/engage") : `#/${id}`} className={cx("ws-mode", route.mode === id && "is-active")} aria-current={route.mode === id ? "page" : undefined}>{label}</a>
          ))}
        </nav>
        <Popover label="Engagements" trigger={(p) => (
          <button type="button" className="ws-engsel" {...p}>
            <span className="kit-ellipsis">{current?.name ?? "Select engagement"}</span><Icon name="chevron-down" size={14} />
          </button>
        )}>
          {(closeMenu) => (
            <div className="ws-menu">
              <div className="ws-menu__title">Engagements</div>
              {app.engagements.length === 0 ? <div className="ws-menu__empty">None available to you</div> : null}
              {app.engagements.map((e) => (
                <a key={e.id} role="menuitem" className={cx("ws-menu__item", e.id === currentId && "is-active")} href={`#/engage/${e.id}`} onClick={closeMenu}>
                  <span className="kit-grow" style={{ minWidth: 0 }}>
                    <span className="kit-ellipsis" style={{ display: "block", fontWeight: 500 }}>{e.name}</span>
                    <span className="kit-small kit-muted">{e.ownerName} · {e.counts?.assets ?? 0} targets · {e.counts?.findings ?? 0} findings · updated {formatDate(e.updatedAt)}</span>
                  </span>
                  {e.id === currentId ? <Icon name="check" size={14} /> : null}
                </a>
              ))}
              <div className="ws-menu__sep" />
              <button type="button" role="menuitem" className="ws-menu__item" disabled={!canCreate} title={canCreate ? undefined : "Your role is not permitted to create engagements"} onClick={() => { closeMenu(); setCreating(true); }}>
                <Icon name="plus" size={15} />New engagement…
              </button>
              <button type="button" role="menuitem" className="ws-menu__item" disabled={!canCreate || !runs.length} title={runs.length ? "Create an engagement from a finished scan run" : "No scan run has been written yet"} onClick={() => { closeMenu(); setAdopting(true); }}>
                <Icon name="upload" size={15} />From scan run…
              </button>
            </div>
          )}
        </Popover>
        {current?.synthetic ? <Chip icon="info" title="This engagement contains synthetic demonstration data for reserved documentation addresses">Synthetic data</Chip> : null}
        <span className="kit-grow" />
        <Popover label="Acting as" align="end" trigger={(p) => (
          <button type="button" className="ws-user" {...p} title="Switch role">
            <Icon name="user" size={15} /><span className="ws-user__name">{app.user!.name}</span><span className="ws-user__role">{titleCase(app.user!.role)}</span><Icon name="chevron-down" size={14} />
          </button>
        )}>
          {(closeMenu) => (
            <div className="ws-menu">
              <div className="ws-menu__title">Acting role</div>
              {app.users.map((u) => (
                <button key={u.id} type="button" role="menuitemradio" aria-checked={u.id === app.user!.id} className={cx("ws-menu__item", u.id === app.user!.id && "is-active")}
                  onClick={() => { closeMenu(); app.switchUser(u.id).then(() => toast.info(`Now acting as ${u.name} (${titleCase(u.role)})`), toast.error); }}>
                  <span className="kit-grow"><span style={{ display: "block", fontWeight: 500 }}>{u.name}</span><span className="kit-small kit-muted">{titleCase(u.role)}</span></span>
                  {u.id === app.user!.id ? <Icon name="check" size={14} /> : null}
                </button>
              ))}
            </div>
          )}
        </Popover>
        <IconButton icon={app.themePreference === "system" ? "panel" : app.theme === "dark" ? "moon" : "sun"}
          label={`Theme: ${app.themePreference}. Switch to ${THEME_NEXT[app.themePreference]}`} onClick={() => app.setTheme(THEME_NEXT[app.themePreference])} />
      </header>
      <div className="ws-body">
        {route.mode !== "engage" ? <ExistingMode mode={route.mode} engagementId={currentId} />
          : currentId ? <EngageWorkspace key={currentId} engagementId={currentId} />
          : <NoEngagement onCreate={() => setCreating(true)} canCreate={canCreate} />}
      </div>
      {creating ? <NewEngagementDialog onClose={() => setCreating(false)} onCreated={(id) => { setCreating(false); location.hash = `#/engage/${id}`; }} /> : null}
      {adopting ? <AdoptRunDialog onClose={() => setAdopting(false)} onCreated={(id) => { setAdopting(false); location.hash = `#/engage/${id}`; }} /> : null}
      <Toasts />
    </div>
  );
}

