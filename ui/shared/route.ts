// URL route parsing for the workspace shell.
//
// The hash is the canonical route, but a link may also arrive as a path under /engage, so a
// pasted URL or a page refresh opens the engagement it names instead of the first one.
// Accepted shapes, in both the hash and the path:
//   /engage                     the default engagement
//   /engage/<id>                one engagement
//   /engage/report/<id>/<rid>   one report
//   /engage/<id>/report/<rid>   one report, engagement first
// Pure and dependency-free, so it runs under node --test.

export type Route =
  | { mode: "engage"; engagementId: string | null }
  | { mode: "chat" | "split" | "canvas" }
  | { mode: "report"; engagementId: string; reportId: string };

export function parseRoute(location: { hash: string; pathname: string }): Route {
  const hash = location.hash.replace(/^#\/?/, "");
  const path = location.pathname.replace(/^\/engage\/?/, "");
  const parts = (hash || path).split("/").filter(Boolean).map(decodeURIComponent);
  // In the hash the mode name is always the first segment; in a path it may be, or the first
  // segment may be the engagement id itself.
  const rest = hash && parts[0] === "engage" ? parts.slice(1) : parts;
  // A report is named either as `report/<id>/<rid>` or as `<id>/report/<rid>`.
  if (rest[0] === "report" && rest[1] && rest[2]) {
    return { mode: "report", engagementId: rest[1], reportId: rest[2] };
  }
  if (rest[1] === "report" && rest[0] && rest[2]) {
    return { mode: "report", engagementId: rest[0], reportId: rest[2] };
  }
  if (rest[0] === "chat" || rest[0] === "split" || rest[0] === "canvas") return { mode: rest[0] };
  // Engage is the default entry when the URL does not name another mode.
  return { mode: "engage", engagementId: rest[0] ?? null };
}
