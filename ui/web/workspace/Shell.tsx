// Workspace shell: top navigation, engagement selector, theme and the
// mock identity switcher. Engage is the only workspace mode exposed here.

import { useEffect, useState } from "react";
import { api } from "../api.ts";
import { readEngagePrefs, useApp, type ThemePreference } from "../app-store.ts";
import { parseRoute, type Route } from "../../shared/route.ts";
import { formatDate, titleCase } from "../format.ts";
import { Icon } from "../icons.tsx";
import { Button, Chip, cx, ErrorBanner, IconButton, Loading, Popover, toast, Toasts } from "../ui.tsx";
import { AdoptRunDialog, NewEngagementDialog } from "../engage/Dialogs.tsx";
import { EngageWorkspace, NoEngagement } from "../engage/EngageWorkspace.tsx";
import { ReportPage } from "../report/findings-report-page.tsx";
import { HealthPill, SettingsDialog } from "./SettingsDialog.tsx";
import { NewScanDialog } from "./NewScanDialog.tsx";
import { CompareDialog } from "./CompareDialog.tsx";

function useRoute(): Route {
  const [route, setRoute] = useState(() => parseRoute(location));
  useEffect(() => {
    const on = () => setRoute(parseRoute(location));
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return route;
}

const THEME_NEXT: Record<ThemePreference, ThemePreference> = { system: "light", light: "dark", dark: "system" };

export function Shell() {
  const route = useRoute();
  const app = useApp();
  const runs = useApp((s) => s.scanRuns);
  const [creating, setCreating] = useState(false);
  const [adopting, setAdopting] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [comparing, setComparing] = useState(false);
  const [noticeHidden, setNoticeHidden] = useState(false);

  useEffect(() => { void useApp.getState().boot(); }, []);
  useEffect(() => {
    const mq = matchMedia("(prefers-color-scheme: dark)");
    const on = () => { if (useApp.getState().themePreference === "system") useApp.getState().setTheme("system"); };
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);

  const known = (id: string | null | undefined) => (id && app.engagements.some((e) => e.id === id) ? id : null);
  const currentId = route.mode === "engage"
    ? route.engagementId ?? known(readEngagePrefs().lastEngagementId) ?? app.engagements[0]?.id ?? null
    : route.mode === "report" ? route.engagementId : known(readEngagePrefs().lastEngagementId) ?? app.engagements[0]?.id ?? null;

  useEffect(() => {
    if (route.mode === "chat" || route.mode === "split" || route.mode === "canvas") {
      location.replace(currentId ? `#/engage/${currentId}` : "#/engage");
    }
  }, [route.mode, currentId]);

  if (app.bootError) return <div className="eg-state"><div style={{ maxWidth: 520 }}><ErrorBanner error={app.bootError} onRetry={() => { void app.boot(); }} /></div></div>;
  if (!app.ready || !app.user) return <div className="eg-state"><Loading label="Starting workspace…" /></div>;

  const current = app.engagements.find((e) => e.id === currentId) ?? null;
  const canCreate = app.permissions.includes("engagement.create");
  const canScan = app.permissions.includes("import.run");
  const singleUser = !!app.capabilities?.singleUser;
  const finishedRuns = runs.filter((r) => r.status === "completed" || r.status === "failed");

  if (route.mode === "report") {
    return <><ReportPage engagementId={route.engagementId} reportId={route.reportId} /><Toasts /></>;
  }

  const notice = noticeHidden ? "" : app.capabilities?.storageNotice ?? "";
  return (
    <div className={cx("ws", notice && "ws--notice")}>
      <header className="ws-top">
        <a className="ws-brand" href="#/engage" aria-label="VulnMapAI home"><span className="ws-brand__mark" aria-hidden="true"><Icon name="graph" size={16} /></span>VulnMapAI</a>
        <nav className="ws-header-actions" aria-label="Create engagement">
          <Button small variant="primary" icon="crosshair" onClick={() => setScanning(true)} disabledReason={canScan ? null : "Your role is not permitted to start scans"}>New scan</Button>
          <Button small icon="plus" onClick={() => setCreating(true)} disabledReason={canCreate ? null : "Your role is not permitted to create engagements"}>Blank engagement</Button>
          <Button small icon="upload" onClick={() => setAdopting(true)} disabledReason={canCreate && finishedRuns.length > 0 ? null : canCreate ? "No finished scan run has been written yet." : "Your role is not permitted to create engagements"}>From scan run…</Button>
          <Button small icon="layers" onClick={() => setComparing(true)} disabledReason={finishedRuns.length > 1 ? null : "Two finished runs are needed to compare."}>Compare runs</Button>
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
            </div>
          )}
        </Popover>
        {current?.synthetic ? <Chip icon="info" title="This engagement contains synthetic demonstration data for reserved documentation addresses">Synthetic data</Chip> : null}
        <span className="kit-grow" />
        <HealthPill onOpen={() => setSettingsOpen(true)} />
        <IconButton icon="wrench" label="Settings and health" onClick={() => setSettingsOpen(true)} />
        {singleUser ? null : (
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
        )}
        {app.capabilities?.authMode && app.capabilities.authMode !== "off" ? <IconButton icon="external" label="Sign out" onClick={() => { void api.logout().then(() => location.reload()); }} /> : null}
        <IconButton icon={app.themePreference === "system" ? "panel" : app.theme === "dark" ? "moon" : "sun"}
          label={`Theme: ${app.themePreference}. Switch to ${THEME_NEXT[app.themePreference]}`} onClick={() => app.setTheme(THEME_NEXT[app.themePreference])} />
      </header>
      {notice ? (
        <div className="kit-banner kit-banner--error ws-notice" role="alert">
          <Icon name="alert" /><span className="kit-grow kit-break">{notice}</span>
          <Button small onClick={() => setNoticeHidden(true)}>Dismiss</Button>
        </div>
      ) : null}
      <div className="ws-body">
        {route.mode !== "engage" ? <Loading label="Opening Engage…" />
          : currentId ? <EngageWorkspace key={currentId} engagementId={currentId} />
          : <NoEngagement
            onScan={() => setScanning(true)}
            onCreate={() => setCreating(true)}
            onAdopt={() => setAdopting(true)}
            canScan={canScan}
            canCreate={canCreate}
            canAdopt={finishedRuns.length > 0}
          />}
      </div>
      {creating ? <NewEngagementDialog onClose={() => setCreating(false)} onCreated={(id) => { setCreating(false); location.hash = `#/engage/${id}`; }} /> : null}
      {adopting ? <AdoptRunDialog onClose={() => setAdopting(false)} onCreated={(id) => { setAdopting(false); location.hash = `#/engage/${id}`; }} /> : null}
      {scanning ? <NewScanDialog onClose={() => setScanning(false)} onStarted={(id) => { setScanning(false); location.hash = `#/engage/${id}`; }} /> : null}
      {settingsOpen ? <SettingsDialog onClose={() => setSettingsOpen(false)} /> : null}
      {comparing ? <CompareDialog onClose={() => setComparing(false)} /> : null}
      <Toasts />
    </div>
  );
}