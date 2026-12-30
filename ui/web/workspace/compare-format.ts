// Pure formatting for one row of a scan-run comparison (CompareDialog). Kept React-free and in its
// own module so it can be unit-tested: the comparison API's field names and this renderer must agree.

// A "product version" label from a versions_changed row, omitting whichever part is blank.
export function identity(product: unknown, version: unknown): string {
  return [product, version].map((v) => (v == null ? "" : String(v))).filter(Boolean).join(" ");
}

// One line describing a diff row, across every section (ports, versions, advisories, modules).
export function compareRowLine(item: Record<string, unknown>): string {
  const host = item.host as string | undefined;
  const port = item.port as number | undefined;
  const proto = (item.protocol as string) ?? "tcp";
  const where = host && port !== undefined ? `${host}:${port}/${proto}` : host ?? "";
  const bits = [where];
  if (item.service) bits.push(String(item.service));
  if (item.id) bits.push(String(item.id));
  if (item.module) bits.push(String(item.module));
  if (item.path) bits.push(String(item.path));
  if (item.from || item.to) bits.push(`${item.from ?? "?"} → ${item.to ?? "?"}`);
  const earlier = identity(item.earlier_product, item.earlier_version);
  const later = identity(item.later_product, item.later_version);
  if (earlier || later) bits.push(`${earlier || "?"} → ${later || "?"}`);
  return bits.filter(Boolean).join(" · ");
}
