// Asset identifier validation, canonical form and scope matching.
// Used by the browser for immediate feedback and by the mock service as the
// authoritative check. Pure functions, no I/O.

export type IdentifierType = "ipv4" | "ipv6" | "hostname";

export interface ParsedIdentifier {
  ok: true;
  type: IdentifierType;
  canonical: string;
}
export interface IdentifierError {
  ok: false;
  reason: string;
}

function parseIpv4(text: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (!m) return null;
  let value = 0;
  for (let i = 1; i <= 4; i++) {
    const part = m[i];
    if (part.length > 1 && part.startsWith("0")) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = value * 256 + n;
  }
  return value;
}

function parseIpv6(text: string): bigint | null {
  if (!/^[0-9a-f:.]+$/i.test(text) || !text.includes(":")) return null;
  let head = text;
  let tail: string | null = null;
  const dbl = text.indexOf("::");
  if (dbl !== -1) {
    if (text.indexOf("::", dbl + 1) !== -1) return null;
    head = text.slice(0, dbl);
    tail = text.slice(dbl + 2);
  }
  const toGroups = (s: string): number[] | null => {
    if (s === "") return [];
    const parts = s.split(":");
    const out: number[] = [];
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (p.includes(".")) {
        if (i !== parts.length - 1) return null;
        const v4 = parseIpv4(p);
        if (v4 === null) return null;
        out.push(Math.floor(v4 / 65536), v4 % 65536);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(p)) return null;
        out.push(parseInt(p, 16));
      }
    }
    return out;
  };
  const h = toGroups(head);
  const t = tail === null ? [] : toGroups(tail);
  if (!h || !t) return null;
  let groups: number[];
  if (tail === null) {
    if (h.length !== 8) return null;
    groups = h;
  } else {
    const missing = 8 - h.length - t.length;
    if (missing < 1) return null;
    groups = [...h, ...new Array<number>(missing).fill(0), ...t];
  }
  let value = 0n;
  for (const g of groups) value = (value << 16n) | BigInt(g);
  return value;
}

function formatIpv6(value: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) groups.push(Number((value >> BigInt(i * 16)) & 0xffffn));
  // Compress the longest run of zero groups (length >= 2).
  let bestStart = -1, bestLen = 0, curStart = -1, curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) { curStart = i; curLen = 0; }
      curLen++;
      if (curLen > bestLen) { bestStart = curStart; bestLen = curLen; }
    } else curStart = -1;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestLen < 2) return hex.join(":");
  return `${hex.slice(0, bestStart).join(":")}::${hex.slice(bestStart + bestLen).join(":")}`;
}

function parseHostname(text: string): string | null {
  let host = text.toLowerCase();
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (host.length === 0 || host.length > 253) return null;
  const labels = host.split(".");
  for (const label of labels) {
    if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return null;
  }
  // A purely numeric name is a malformed address, not a hostname.
  if (/^[0-9.]+$/.test(host)) return null;
  return host;
}

/** Validate and normalize an operator-supplied asset identifier. */
export function parseIdentifier(input: string): ParsedIdentifier | IdentifierError {
  const text = String(input ?? "").trim();
  if (!text) return { ok: false, reason: "Enter an IP address or hostname." };
  if (text.length > 255) return { ok: false, reason: "Identifier is too long." };
  if (/[\s/\\@?#]|:\/\//.test(text)) {
    return { ok: false, reason: "Enter a bare IP address or hostname, without a scheme, path, port or range." };
  }
  const v4 = parseIpv4(text);
  if (v4 !== null) return { ok: true, type: "ipv4", canonical: text };
  if (text.includes(":")) {
    const v6 = parseIpv6(text);
    if (v6 === null) return { ok: false, reason: "Not a valid IPv6 address." };
    return { ok: true, type: "ipv6", canonical: formatIpv6(v6) };
  }
  const host = parseHostname(text);
  if (host === null) return { ok: false, reason: "Not a valid IPv4 address, IPv6 address or hostname." };
  return { ok: true, type: "hostname", canonical: host };
}

export interface ScopeEntry {
  ok: true;
  canonical: string;
  kind: "ipv4" | "ipv4-cidr" | "ipv6" | "ipv6-cidr" | "hostname" | "wildcard";
}

/** Validate one permitted-asset entry: address, CIDR block, hostname or *.domain wildcard. */
export function parseScopeEntry(input: string): ScopeEntry | IdentifierError {
  const text = String(input ?? "").trim();
  if (!text) return { ok: false, reason: "Empty scope entry." };
  if (text.startsWith("*.")) {
    const host = parseHostname(text.slice(2));
    if (!host) return { ok: false, reason: `"${text}" is not a valid wildcard hostname.` };
    return { ok: true, canonical: `*.${host}`, kind: "wildcard" };
  }
  const slash = text.indexOf("/");
  if (slash !== -1) {
    const addr = text.slice(0, slash);
    const bitsText = text.slice(slash + 1);
    if (!/^\d{1,3}$/.test(bitsText)) return { ok: false, reason: `"${text}" has an invalid prefix length.` };
    const bits = Number(bitsText);
    if (parseIpv4(addr) !== null) {
      if (bits > 32) return { ok: false, reason: `"${text}" has an invalid prefix length.` };
      return { ok: true, canonical: `${addr}/${bits}`, kind: "ipv4-cidr" };
    }
    const v6 = parseIpv6(addr);
    if (v6 !== null) {
      if (bits > 128) return { ok: false, reason: `"${text}" has an invalid prefix length.` };
      return { ok: true, canonical: `${formatIpv6(v6)}/${bits}`, kind: "ipv6-cidr" };
    }
    return { ok: false, reason: `"${text}" is not a valid CIDR block.` };
  }
  const parsed = parseIdentifier(text);
  if (!parsed.ok) return { ok: false, reason: `"${text}" is not a valid address, CIDR block or hostname.` };
  return { ok: true, canonical: parsed.canonical, kind: parsed.type };
}

/** Return the permitted-asset entry that covers the identifier, or null when out of scope. */
export function matchScope(identifier: string, scope: readonly string[]): string | null {
  const parsed = parseIdentifier(identifier);
  if (!parsed.ok) return null;
  for (const raw of scope) {
    const entry = parseScopeEntry(raw);
    if (!entry.ok) continue;
    if (entry.kind === "wildcard") {
      if (parsed.type === "hostname" && parsed.canonical.endsWith(entry.canonical.slice(1))) return raw;
    } else if (entry.kind === "ipv4-cidr") {
      if (parsed.type !== "ipv4") continue;
      const [addr, bitsText] = entry.canonical.split("/");
      const bits = Number(bitsText);
      const base = parseIpv4(addr) as number;
      const value = parseIpv4(parsed.canonical) as number;
      const size = 2 ** (32 - bits);
      if (Math.floor(base / size) === Math.floor(value / size)) return raw;
    } else if (entry.kind === "ipv6-cidr") {
      if (parsed.type !== "ipv6") continue;
      const [addr, bitsText] = entry.canonical.split("/");
      const shift = BigInt(128 - Number(bitsText));
      const base = parseIpv6(addr) as bigint;
      const value = parseIpv6(parsed.canonical) as bigint;
      if (base >> shift === value >> shift) return raw;
    } else if (entry.canonical === parsed.canonical) {
      return raw;
    }
  }
  return null;
}

/** Split free text (commas, whitespace, new lines) into candidate identifiers. */
export function splitIdentifiers(text: string): string[] {
  return String(text ?? "").split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
}
