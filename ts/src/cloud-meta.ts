import type { CloudOptions, PrivacyMode } from "./types";

export const DEFAULT_CLOUD_ENDPOINT = "https://underhook.dev";
export const SDK_NAME = "underhook-ts";
export const SDK_VERSION = "0.1.0";
export const CORE_VERSION = "0.1.0";
export const PROTOCOL_VERSION = 1;

export interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
  canonical: string;
}

export interface DeprecationWarnState {
  warnedMinSdk?: boolean;
  warnedDeprecated?: boolean;
}

interface NarrowGlobal {
  navigator?: { userAgent?: string };
  WebSocketPair?: unknown;
  caches?: unknown;
  Deno?: { env?: { get?: (name: string) => string | undefined } };
  process?: { versions?: { bun?: string; node?: string }; env?: Record<string, string | undefined> };
}

export function detectRuntime(): string {
  try {
    const g = globalThis as unknown as NarrowGlobal;
    if (
      g.navigator?.userAgent === "Cloudflare-Workers" ||
      (typeof g.WebSocketPair === "function" && typeof g.caches !== "undefined")
    ) {
      return "cloudflare-workers";
    }
    if ("Bun" in (globalThis as object) || g.process?.versions?.bun) return "bun";
    if ("Deno" in (globalThis as object)) return "deno";
    if ("EdgeRuntime" in (globalThis as object)) return "edge";
    if (g.process?.versions?.node) return "node";
  } catch {
    /* restricted globals */
  }
  return "edge";
}

export function readEnv(name: string): string | undefined {
  try {
    const g = globalThis as unknown as NarrowGlobal;
    const v = g.process?.env?.[name] ?? g.Deno?.env?.get?.(name);
    if (typeof v === "string") return v;
  } catch {
    /* restricted env */
  }
  return undefined;
}

export function trimNonEmpty(v: string | undefined): string | undefined {
  if (typeof v !== "string") return undefined;
  const t = v.trim();
  return t.length > 0 ? t : undefined;
}

export function resolveTelemetryEnabled(apiKey: string | undefined, explicit: boolean | undefined): boolean {
  if (!trimNonEmpty(apiKey)) return false;
  if (typeof explicit === "boolean") return explicit;
  const v = readEnv("UNDERHOOK_TELEMETRY")?.trim().toLowerCase();
  return !(v === "0" || v === "false" || v === "off" || v === "no");
}

function resolveEndpoint(explicit: string | undefined, ep: string | undefined, envKey: string, suffix: string): string {
  const a = trimNonEmpty(explicit);
  if (a) return a;
  const b = trimNonEmpty(ep);
  if (b) return `${b.replace(/\/+$/, "")}${suffix}`;
  const c = trimNonEmpty(readEnv(envKey));
  if (c) return c;
  const d = trimNonEmpty(readEnv("UNDERHOOK_ENDPOINT"));
  return `${(d ?? DEFAULT_CLOUD_ENDPOINT).replace(/\/+$/, "")}${suffix}`;
}

export const resolveFeedEndpoint = (c: CloudOptions): string =>
  resolveEndpoint(c.feedEndpoint, c.endpoint, "UNDERHOOK_FEED_URL", "/v1/feeds/bundle");

export const resolveIngestEndpoint = (c: CloudOptions): string =>
  resolveEndpoint(c.ingestEndpoint, c.endpoint, "UNDERHOOK_INGEST_URL", "/v1/events");

export function clonePublicKeys(keys: Record<string, string> | undefined): Record<string, string> | undefined {
  if (!keys || typeof keys !== "object" || Array.isArray(keys)) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(keys)) if (typeof v === "string") out[k] = v;
  return out;
}

export const hasConfiguredFeedKey = (c: CloudOptions): boolean =>
  Boolean((c.publicKeys && Object.keys(c.publicKeys).length > 0) || trimNonEmpty(c.publicKeyB64));

export function canonicalKeyMaterial(c: CloudOptions): string {
  if (c.publicKeys && Object.keys(c.publicKeys).length > 0) {
    const keys = c.publicKeys;
    return `ring:${Object.keys(keys)
      .sort()
      .map((k) => `${k}=${keys[k] ?? ""}`)
      .join(",")}`;
  }
  const single = trimNonEmpty(c.publicKeyB64);
  return single ? `single:${single}` : "";
}

export function feedIdentityKey(c: CloudOptions): string {
  const key = trimNonEmpty(c.apiKey);
  const km = canonicalKeyMaterial(c);
  return key && km ? `${resolveFeedEndpoint(c)}|${key}|${km}` : "";
}

export const canonicalPrivacyMode = (mode: string | undefined): PrivacyMode =>
  mode?.trim().toLowerCase() === "prefix_only" ? "prefix_only" : "standard";

export function buildCloudHeaders(apiKey: string, extra?: Record<string, string>): Record<string, string> {
  return {
    Authorization: `Bearer ${apiKey}`,
    "User-Agent": `${SDK_NAME}/${SDK_VERSION} (${detectRuntime()}; core/${CORE_VERSION})`,
    "X-Underhook-Protocol": String(PROTOCOL_VERSION),
    "X-Underhook-Sdk": `${SDK_NAME}/${SDK_VERSION}`,
    ...(extra ?? {}),
  };
}

export interface ReconciledSdkState {
  policyRevision?: number;
  intelVersion?: number;
  mode?: string;
}

export function buildSdkMetadata(
  privacyMode: string | undefined,
  reconciled?: ReconciledSdkState,
): {
  name: string;
  version: string;
  core_version: string;
  runtime: string;
  protocol_version: number;
  privacy_mode: PrivacyMode;
  policy_revision?: number;
  intel_version?: number;
  mode?: string;
} {
  return {
    name: SDK_NAME,
    version: SDK_VERSION,
    core_version: CORE_VERSION,
    runtime: detectRuntime(),
    protocol_version: PROTOCOL_VERSION,
    privacy_mode: canonicalPrivacyMode(privacyMode),
    ...(typeof reconciled?.policyRevision === "number" && reconciled.policyRevision > 0
      ? { policy_revision: reconciled.policyRevision }
      : {}),
    ...(typeof reconciled?.intelVersion === "number" && reconciled.intelVersion > 0
      ? { intel_version: reconciled.intelVersion }
      : {}),
    ...(reconciled?.mode ? { mode: reconciled.mode } : {}),
  };
}

const DIGITS = /^[0-9]+$/;
const IDENT = /^[0-9A-Za-z-]+$/;

export function parseSemver(raw: string | null | undefined): ParsedSemver | null {
  if (typeof raw !== "string" || raw.includes("\r") || raw.includes("\n")) return null;
  let s = raw.trim();
  if (!s) return null;
  if (s[0] === "v" || s[0] === "V") s = s.slice(1);
  const plus = s.indexOf("+");
  if (plus !== -1) {
    const b = s.slice(plus + 1);
    if (!b || b.split(".").some((p) => !IDENT.test(p))) return null;
    s = s.slice(0, plus);
  }
  const dash = s.indexOf("-");
  let preRaw = "";
  let prerelease: string[] = [];
  if (dash !== -1) {
    preRaw = s.slice(dash + 1);
    if (!preRaw) return null;
    prerelease = preRaw.split(".");
    if (prerelease.some((p) => !IDENT.test(p))) return null;
    s = s.slice(0, dash);
  }
  const parts = s.split(".");
  if (parts.length !== 3 || parts.some((p) => !DIGITS.test(p))) return null;
  const [major, minor, patch] = parts.map(Number) as [number, number, number];
  if (major > 999_999 || minor > 999_999 || patch > 999_999) return null;
  return { major, minor, patch, prerelease, canonical: `${major}.${minor}.${patch}${preRaw ? `-${preRaw}` : ""}` };
}

function cmpNumStr(a: string, b: string): number {
  const na = a.replace(/^0+/, "") || "0";
  const nb = b.replace(/^0+/, "") || "0";
  return na.length !== nb.length ? (na.length < nb.length ? -1 : 1) : na < nb ? -1 : na > nb ? 1 : 0;
}

export function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  const diff = a.major - b.major || a.minor - b.minor || a.patch - b.patch;
  if (diff !== 0) return Math.sign(diff);
  const al = a.prerelease.length;
  const bl = b.prerelease.length;
  if (al === 0 || bl === 0) return al === bl ? 0 : al === 0 ? 1 : -1;
  for (let i = 0; i < Math.min(al, bl); i += 1) {
    const ai = a.prerelease[i] as string;
    const bi = b.prerelease[i] as string;
    if (ai === bi) continue;
    const an = DIGITS.test(ai);
    const bn = DIGITS.test(bi);
    if (an && bn) return cmpNumStr(ai, bi);
    return an !== bn ? (an ? -1 : 1) : ai < bi ? -1 : 1;
  }
  return Math.sign(al - bl);
}

function warnOnce(msg: string): void {
  try {
    if (typeof console !== "undefined" && typeof console.warn === "function") console.warn(msg);
  } catch {
    /* ignore */
  }
}

export function inspectCloudDeprecationHeaders(
  headers: { get?(name: string): string | null } | undefined,
  state: DeprecationWarnState,
): void {
  if (!headers || typeof headers.get !== "function") return;
  if (!state.warnedMinSdk) {
    const min = parseSemver(headers.get("x-underhook-min-sdk"));
    const cur = parseSemver(SDK_VERSION);
    if (min && cur && compareSemver(cur, min) < 0) {
      state.warnedMinSdk = true;
      warnOnce(`[underhook] SDK ${SDK_NAME}/${SDK_VERSION} is below server minimum ${min.canonical}; please upgrade.`);
    }
  }
  if (!state.warnedDeprecated) {
    const dep = headers.get("deprecation")?.trim().toLowerCase();
    if (dep && dep !== "false" && dep !== "0") {
      state.warnedDeprecated = true;
      warnOnce("[underhook] Cloud endpoint returned Deprecation header; check SDK upgrade notes.");
    }
  }
}
