// Shared UI primitives for the trusted workspace. Plain React + kit classes.

import {
  useEffect, useId, useLayoutEffect, useRef, useState,
  type ButtonHTMLAttributes, type KeyboardEvent, type ReactNode,
} from "react";
import { create } from "zustand";
import type {
  Disposition, EvidenceReviewState, RedactionState, RemediationState, Severity, ValidationState, VerificationState,
} from "../shared/contracts.ts";
import { ApiFailure, recoveryHint } from "./api.ts";
import { Icon, SEVERITY_ICON, type IconName } from "./icons.tsx";
import { titleCase } from "./format.ts";

export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

// ---------------------------------------------------------------- buttons

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "default" | "primary" | "ghost" | "danger";
  small?: boolean;
  icon?: IconName;
  busy?: boolean;
  /** When set, the button is disabled and the reason is exposed as tooltip and description. */
  disabledReason?: string | null;
};

export function Button({ variant = "default", small, icon, busy, disabledReason, children, className, disabled, title, ...rest }: ButtonProps) {
  const off = disabled || busy || !!disabledReason;
  return (
    <button
      type="button"
      className={cx("kit-btn", variant !== "default" && `kit-btn--${variant}`, small && "kit-btn--sm", className)}
      disabled={off}
      title={disabledReason ?? title}
      {...rest}
    >
      {busy ? <span className="kit-spinner" aria-hidden="true" /> : icon ? <Icon name={icon} size={small ? 13 : 15} /> : null}
      {children}
    </button>
  );
}

export function IconButton({ icon, label, size = 16, className, ...rest }: { icon: IconName; label: string; size?: number } & ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button type="button" className={cx("kit-iconbtn", className)} aria-label={label} title={rest.title ?? label} {...rest}>
      <Icon name={icon} size={size} />
    </button>
  );
}

// ---------------------------------------------------------------- dialog

export function Dialog({ title, subtitle, onClose, children, footer, width = 560, busy = false }: {
  title: string; subtitle?: ReactNode; onClose: () => void; children: ReactNode; footer?: ReactNode; width?: number; busy?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useLayoutEffect(() => {
    const el = ref.current;
    if (el && !el.open) el.showModal();
    return () => { if (el?.open) el.close(); };
  }, []);
  return (
    <dialog
      ref={ref}
      className="ws-dialog"
      aria-labelledby={titleId}
      style={{ width: `min(${width}px, calc(100vw - 24px))` }}
      onCancel={(e) => { e.preventDefault(); if (!busy) onClose(); }}
      onMouseDown={(e) => { if (e.target === ref.current && !busy) onClose(); }}
    >
      <div className="ws-dialog__inner">
        <header className="ws-dialog__head">
          <div className="kit-grow">
            <h2 id={titleId}>{title}</h2>
            {subtitle ? <p className="kit-muted kit-small" style={{ marginTop: 2 }}>{subtitle}</p> : null}
          </div>
          <IconButton icon="x" label="Close dialog" onClick={onClose} disabled={busy} />
        </header>
        <div className="ws-dialog__body">{children}</div>
        {footer ? <footer className="ws-dialog__foot">{footer}</footer> : null}
      </div>
    </dialog>
  );
}

// ---------------------------------------------------------------- tabs

export function Tabs<T extends string>({ tabs, value, onChange, label, idBase }: {
  tabs: Array<{ id: T; label: string; count?: number }>; value: T; onChange: (id: T) => void; label: string; idBase: string;
}) {
  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const i = tabs.findIndex((t) => t.id === value);
    let next = i;
    if (e.key === "ArrowRight") next = (i + 1) % tabs.length;
    else if (e.key === "ArrowLeft") next = (i - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = tabs.length - 1;
    else return;
    e.preventDefault();
    onChange(tabs[next].id);
    requestAnimationFrame(() => document.getElementById(`${idBase}-tab-${tabs[next].id}`)?.focus());
  };
  useEffect(() => { document.getElementById(`${idBase}-tab-${value}`)?.scrollIntoView({ block: "nearest", inline: "nearest" }); }, [idBase, value]);
  return (
    <div className="ws-tabs" role="tablist" aria-label={label} onKeyDown={onKey}>
      {tabs.map((t) => (
        <button
          key={t.id} type="button" role="tab" id={`${idBase}-tab-${t.id}`} aria-controls={`${idBase}-panel`}
          aria-selected={t.id === value} tabIndex={t.id === value ? 0 : -1} className="ws-tab" onClick={() => onChange(t.id)}
        >
          {t.label}{t.count ? <span className="ws-tab__count">{t.count}</span> : null}
        </button>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------- fields

export function Field({ label, error, hint, children, optional }: {
  label: string; error?: string | null; hint?: ReactNode; optional?: boolean;
  children: (props: { id: string; "aria-invalid": boolean | undefined; "aria-describedby": string | undefined }) => ReactNode;
}) {
  const id = useId();
  const describedBy = [error ? `${id}-err` : null, hint ? `${id}-hint` : null].filter(Boolean).join(" ") || undefined;
  return (
    <div className="kit-field">
      <label htmlFor={id}>{label}{optional ? <span className="kit-muted"> (optional)</span> : null}</label>
      {children({ id, "aria-invalid": error ? true : undefined, "aria-describedby": describedBy })}
      {hint ? <span className="kit-field-hint" id={`${id}-hint`}>{hint}</span> : null}
      {error ? <span className="kit-field-error" id={`${id}-err`} role="alert">{error}</span> : null}
    </div>
  );
}

export function CheckGroup<T extends string>({ legend, options, value, onChange, render }: {
  legend: string; options: readonly T[]; value: readonly T[]; onChange: (next: T[]) => void; render?: (option: T) => ReactNode;
}) {
  return (
    <fieldset className="kit-fieldset">
      <legend>{legend}</legend>
      <div className="kit-row-wrap" style={{ gap: "4px 14px" }}>
        {options.map((o) => (
          <label key={o} className="kit-check">
            <input type="checkbox" checked={value.includes(o)}
              onChange={(e) => onChange(e.target.checked ? options.filter((x) => x === o || value.includes(x)) : value.filter((x) => x !== o))} />
            {render ? render(o) : titleCase(o)}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

// ---------------------------------------------------------------- state chips

export function Chip({ tone, icon, children, title }: { tone?: string; icon?: IconName; children: ReactNode; title?: string }) {
  return <span className={cx("kit-chip", tone && `kit-chip--${tone}`)} title={title}>{icon ? <Icon name={icon} size={12} /> : null}{children}</span>;
}

export function SeverityChip({ severity }: { severity: Severity }) {
  return <Chip tone={severity} icon={SEVERITY_ICON[severity]} title={`Severity: ${severity}`}>{titleCase(severity)}</Chip>;
}

export const VALIDATION_META: Record<ValidationState, { label: string; icon: IconName; tone?: string }> = {
  "unreviewed": { label: "Unreviewed", icon: "state-dot" },
  "potential": { label: "Potential", icon: "state-question", tone: "warn" },
  "confirmed": { label: "Confirmed", icon: "state-confirmed", tone: "accent" },
  "not-supported": { label: "Not supported", icon: "state-no" },
  "inconclusive": { label: "Inconclusive", icon: "state-question" },
};

export function ValidationChip({ state }: { state: ValidationState }) {
  const m = VALIDATION_META[state];
  return <Chip tone={m.tone} icon={m.icon} title={`Validation: ${m.label}`}>{m.label}</Chip>;
}

export const REMEDIATION_META: Record<RemediationState, { label: string; icon: IconName; tone?: string }> = {
  "open": { label: "Open", icon: "state-dot" },
  "assigned": { label: "Assigned", icon: "user" },
  "in-progress": { label: "In progress", icon: "clock" },
  "pending-verification": { label: "Pending verification", icon: "eye" },
  "resolved": { label: "Resolved", icon: "state-resolved", tone: "resolved" },
};

export function RemediationChip({ state }: { state: RemediationState }) {
  const m = REMEDIATION_META[state];
  return <Chip tone={m.tone} icon={m.icon} title={`Remediation: ${m.label}`}>{m.label}</Chip>;
}

export function DispositionChip({ state }: { state: Disposition }) {
  if (state === "active") return null;
  return state === "false-positive"
    ? <Chip icon="state-no" title="Disposition: false positive">False positive</Chip>
    : <Chip icon="shield" tone="warn" title="Disposition: accepted risk">Accepted risk</Chip>;
}

export function VerificationChip({ state }: { state: VerificationState }) {
  return state === "verified-retest" ? <Chip tone="resolved" icon="state-confirmed">Verified by retest</Chip>
    : state === "claimed" ? <Chip icon="state-question" tone="warn">Fix claimed, not verified</Chip>
    : <Chip icon="state-dot">Unverified</Chip>;
}

export function EvidenceStateChips({ review, redaction, available }: { review: EvidenceReviewState; redaction: RedactionState; available: boolean }) {
  return (
    <>
      {review === "approved" ? <Chip tone="resolved" icon="check">Approved</Chip>
        : review === "restricted" ? <Chip tone="danger" icon="lock">Restricted</Chip>
        : <Chip icon="state-dot">Unreviewed</Chip>}
      {redaction === "required" ? <Chip tone="warn" icon="alert">Redaction required</Chip>
        : redaction === "redacted" ? <Chip tone="accent" icon="shield">Redacted derivative</Chip> : null}
      {!available ? <Chip tone="danger" icon="alert">Bytes unavailable</Chip> : null}
    </>
  );
}

// ---------------------------------------------------------------- feedback

export function ErrorBanner({ error, onRetry, action }: { error: unknown; onRetry?: () => void; action?: ReactNode }) {
  const kind = error instanceof ApiFailure ? error.kind : "internal";
  const heading = {
    network: "Connection problem", forbidden: "Not permitted", not_found: "Not found", conflict: "Changed elsewhere",
    invalid: "Check the details", unavailable: "Artifact unavailable", too_large: "File too large", internal: "Something went wrong",
  }[kind];
  return (
    <div className={cx("kit-banner", kind === "conflict" || kind === "unavailable" ? "kit-banner--warn" : "kit-banner--error")} role="alert">
      <Icon name="alert" />
      <div className="kit-grow">
        <strong>{heading}.</strong> {recoveryHint(error)}
      </div>
      {action}
      {onRetry ? <Button small onClick={onRetry} icon="refresh">Retry</Button> : null}
    </div>
  );
}

export function EmptyState({ icon = "info", title, children, action }: { icon?: IconName; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="ws-empty">
      <span className="ws-empty__icon"><Icon name={icon} size={22} /></span>
      <h3>{title}</h3>
      {children ? <p className="kit-secondary">{children}</p> : null}
      {action}
    </div>
  );
}

export function Loading({ label = "Loading…" }: { label?: string }) {
  return <div className="kit-row kit-muted" role="status" style={{ padding: 16 }}><span className="kit-spinner" aria-hidden="true" />{label}</div>;
}

// ---------------------------------------------------------------- popover

export function Popover({ trigger, children, align = "start", label }: {
  trigger: (props: { onClick: () => void; "aria-expanded": boolean; "aria-haspopup": "menu" }) => ReactNode;
  children: (close: () => void) => ReactNode; align?: "start" | "end"; label: string;
}) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const onKey = (e: globalThis.KeyboardEvent) => { if (e.key === "Escape") { setOpen(false); (ref.current?.querySelector("button") as HTMLElement | null)?.focus(); } };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => { document.removeEventListener("mousedown", onDown); document.removeEventListener("keydown", onKey); };
  }, [open]);
  return (
    <div className="ws-popover" ref={ref}>
      {trigger({ onClick: () => setOpen((o) => !o), "aria-expanded": open, "aria-haspopup": "menu" })}
      {open ? <div className={cx("ws-popover__panel kit-panel", align === "end" && "ws-popover__panel--end")} role="menu" aria-label={label}>{children(() => setOpen(false))}</div> : null}
    </div>
  );
}

// ---------------------------------------------------------------- toasts

interface Toast { id: number; tone: "ok" | "error" | "info"; text: string }
let toastId = 0;
export const useToasts = create<{ toasts: Toast[]; push: (tone: Toast["tone"], text: string) => void; dismiss: (id: number) => void }>((set) => ({
  toasts: [],
  push: (tone, text) => {
    const id = ++toastId;
    set((s) => ({ toasts: [...s.toasts.slice(-3), { id, tone, text }] }));
    setTimeout(() => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })), tone === "error" ? 9000 : 4500);
  },
  dismiss: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
}));

export const toast = {
  ok: (text: string) => useToasts.getState().push("ok", text),
  info: (text: string) => useToasts.getState().push("info", text),
  error: (err: unknown) => useToasts.getState().push("error", typeof err === "string" ? err : recoveryHint(err)),
};

export function Toasts() {
  const { toasts, dismiss } = useToasts();
  const ref = useRef<HTMLDivElement>(null);
  // Re-enter the top layer whenever a toast arrives, so it is drawn above any modal dialog.
  useEffect(() => {
    const el = ref.current as (HTMLDivElement & { showPopover?: () => void; hidePopover?: () => void }) | null;
    if (!el?.showPopover) return;
    try { el.hidePopover?.(); } catch { /* not shown */ }
    if (toasts.length) { try { el.showPopover(); } catch { /* unsupported state */ } }
  }, [toasts.length]);
  return (
    <div ref={ref} className="ws-toasts" aria-live="polite" popover="manual">
      {toasts.map((t) => (
        <div key={t.id} className={cx("ws-toast kit-panel", `ws-toast--${t.tone}`)} role={t.tone === "error" ? "alert" : "status"}>
          <Icon name={t.tone === "ok" ? "check" : t.tone === "error" ? "alert" : "info"} />
          <span className="kit-grow">{t.text}</span>
          <IconButton icon="x" label="Dismiss" size={13} onClick={() => dismiss(t.id)} />
        </div>
      ))}
    </div>
  );
}

/** Run an async request with busy/error state for a form. */
export function useSubmit() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);
  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try { await fn(); } catch (err) { if (alive.current) setError(err); } finally { if (alive.current) setBusy(false); }
  };
  const fields = error instanceof ApiFailure ? error.fields : {};
  return { busy, error, fields, run, clear: () => setError(null) };
}
