import { trimNonEmpty } from "../cloud-meta";
import type { CloudOptions, SignedFeedEnvelope } from "../types";
import { canonicalizePathname, safeDecodePathname } from "../underhook";

const STATIC_BYPASS_METHODS = new Set(["GET", "HEAD"]);
const MAX_ENVELOPE_PREVERIFY_BYTES = 1_500_000;
const MAX_KEYRING_KEYS = 16;
const KEY_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const FEED_MAX_FUTURE_SKEW_MS = 300_000;

interface HTMLRewriterElementLike {
  append(content: string, options?: { html?: boolean }): void;
}
interface HTMLRewriterLike {
  on(selector: string, handlers: { element?: (el: HTMLRewriterElementLike) => void }): HTMLRewriterLike;
  transform(response: Response): Response;
}
type HTMLRewriterCtor = new () => HTMLRewriterLike;

function decodeStrictStandardBase64Bytes(raw: string): Uint8Array | null {
  if (!raw || /\s/.test(raw) || raw.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) {
    return null;
  }
  try {
    const bin = atob(raw);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/** Matches Rust `parse_public_key_b64`: supports standard or URL-safe base64, padded or unpadded. */
function decodePubkeyBase64Bytes(raw: string): Uint8Array | null {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return null;
  const std = trimmed.replace(/-/g, "+").replace(/_/g, "/");
  const rem = std.length % 4;
  if (rem === 1) return null;
  const padded = rem === 0 ? std : `${std}${"=".repeat(4 - rem)}`;
  return decodeStrictStandardBase64Bytes(padded);
}

function normalizeStaticPrefix(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("/") || trimmed.includes("..") || trimmed.includes("\\") || trimmed.includes("\0")) {
    return null;
  }
  return trimmed;
}

function extractRawPathname(rawUrl: string): string | null {
  const sep = rawUrl.indexOf("://");
  const authStart = sep !== -1 ? sep + 3 : 0;
  const qIdx = rawUrl.indexOf("?", authStart);
  const hIdx = rawUrl.indexOf("#", authStart);
  const limit = qIdx === -1 ? (hIdx === -1 ? rawUrl.length : hIdx) : hIdx === -1 ? qIdx : Math.min(qIdx, hIdx);
  const pStart = sep !== -1 ? rawUrl.indexOf("/", authStart) : 0;
  if (pStart === -1 || pStart >= limit) return null;
  return rawUrl.slice(pStart, limit);
}

/**
 * Strip client-forged `X-Underhook-*` headers before forwarding requests on bypass fast-paths.
 * Zero-allocation fast path when no `x-underhook-*` header is present.
 */
export function scrubUnderhookRequestHeaders<T extends Request>(request: T): T {
  let hasInternal = false;
  for (const key of request.headers.keys()) {
    if (key.toLowerCase().startsWith("x-underhook-")) {
      hasInternal = true;
      break;
    }
  }
  if (!hasInternal) return request;
  const headers = new Headers(request.headers);
  for (const key of Array.from(headers.keys())) {
    if (key.toLowerCase().startsWith("x-underhook-")) headers.delete(key);
  }
  const cloned = new Request(request, { headers }) as T;
  const cf = (request as { cf?: unknown }).cf;
  if (cf !== undefined) {
    try {
      Object.defineProperty(cloned, "cf", { value: cf, enumerable: true, configurable: true });
    } catch {
      /* ignore immutable runtime objects */
    }
  }
  return cloned;
}

/**
 * Boundary-safe, canonicalized URL path prefix check (e.g., `/api` matches `/api` and `/api/v1`,
 * never `/api-docs`; `/public/../api/v1` canonicalizes to `/api/v1` so traversal cannot evade it).
 */
export function matchesPathPrefix(rawUrl: string, prefixes?: readonly string[]): boolean {
  if (!prefixes || prefixes.length === 0) return false;
  const rawPathname = extractRawPathname(rawUrl);
  if (!rawPathname) return false;
  let decoded: string;
  try {
    decoded = decodeURIComponent(rawPathname);
  } catch {
    return false;
  }
  if (decoded.includes("\0") || decoded.includes("\\")) return false;
  return matchesPrefix(canonicalizePathname(decoded), prefixes, true);
}

function matchesPrefix(path: string, prefixes: readonly string[], allowRoot: boolean): boolean {
  for (const value of prefixes) {
    const prefix = normalizeStaticPrefix(value);
    if (!prefix || (!allowRoot && prefix === "/")) continue;
    if (prefix.endsWith("/") ? path.startsWith(prefix) : path === prefix || path.startsWith(`${prefix}/`)) {
      return true;
    }
  }
  return false;
}

/**
 * Fail-closed prefix-only static fast-path check (`GET`/`HEAD` only, never file-extension based).
 * Rejects authority-only URLs, encoded slashes/NULs, double-encoding (`%25`), `;` path params,
 * malformed percent-encoding, backslashes, and `.` / `..` segments before skipping WASM.
 */
export function matchesStaticBypassPrefix(request: Request, prefixes?: readonly string[]): boolean {
  if (!prefixes || prefixes.length === 0) return false;
  if (!STATIC_BYPASS_METHODS.has(request.method.toUpperCase())) return false;
  const rawPathname = extractRawPathname(request.url);
  if (!rawPathname) return false;
  if (/(?:%2f|%5c|%00|%25|;)/i.test(rawPathname)) return false;
  const decoded = safeDecodePathname(rawPathname);
  if (!decoded) return false;
  if (decoded.split("/").some((seg) => seg === "." || seg === "..")) return false;
  return matchesPrefix(decoded, prefixes, false);
}

/** Compute a jittered cache/sync interval in ms (`±25%` around `ttlSeconds`, floor `15s`). */
export function computeJitteredTtlMs(ttlSeconds: number, rand: () => number = Math.random): number {
  const baseMs = Math.max(15, ttlSeconds) * 1000;
  const factor = 0.75 + Math.min(1, Math.max(0, rand())) * 0.5;
  return Math.max(15_000, Math.round(baseMs * factor));
}

function buildCanonicalSigningString(env: SignedFeedEnvelope): string | null {
  const schema = env.schema_version === undefined ? 1 : env.schema_version;
  if (schema === 1) {
    if (env.key_id !== undefined && env.key_id !== null) {
      if (typeof env.key_id !== "string" || !KEY_ID_RE.test(env.key_id)) return null;
    }
    return `uh-feed:v${env.version}\n${env.issued_at_ms}\n${env.expires_at_ms}\n${env.payload_json}`;
  }
  if (schema === 2) {
    const kid = typeof env.key_id === "string" ? env.key_id : "";
    if (!KEY_ID_RE.test(kid)) return null;
    return `uh-feed:s2\n${kid}\nv${env.version}\n${env.issued_at_ms}\n${env.expires_at_ms}\n${env.payload_json}`;
  }
  return null;
}

function selectCandidateKeys(env: SignedFeedEnvelope, cloud: CloudOptions): string[] | null {
  const ring = cloud.publicKeys;
  if (ring && Object.keys(ring).length > 0) {
    const keys = Object.keys(ring);
    if (keys.length > MAX_KEYRING_KEYS || !keys.every((k) => KEY_ID_RE.test(k))) return null;
    if (env.key_id !== undefined && env.key_id !== null) {
      if (typeof env.key_id !== "string" || !KEY_ID_RE.test(env.key_id) || !Object.hasOwn(ring, env.key_id)) {
        return null;
      }
      const found = ring[env.key_id];
      return typeof found === "string" ? [found] : null;
    }
    return keys.map((k) => ring[k]).filter((v): v is string => typeof v === "string");
  }
  const single = trimNonEmpty(cloud.publicKeyB64);
  return single ? [single] : null;
}

function parseAndValidateEnvelope(
  rawText: string,
  nowMs: number,
): { env: SignedFeedEnvelope; canonical: string } | null {
  let env: SignedFeedEnvelope;
  try {
    env = JSON.parse(rawText) as SignedFeedEnvelope;
  } catch {
    return null;
  }
  if (!env || typeof env !== "object") return null;
  const validVersion =
    typeof env.version === "number" &&
    Number.isSafeInteger(env.version) &&
    env.version >= 0 &&
    env.version <= 0xffff_ffff;
  const validTimes =
    typeof env.issued_at_ms === "number" &&
    Number.isSafeInteger(env.issued_at_ms) &&
    typeof env.expires_at_ms === "number" &&
    Number.isSafeInteger(env.expires_at_ms);
  if (!validVersion || !validTimes || typeof env.payload_json !== "string" || typeof env.signature_b64 !== "string") {
    return null;
  }
  if (
    env.issued_at_ms > env.expires_at_ms ||
    env.issued_at_ms > nowMs + FEED_MAX_FUTURE_SKEW_MS ||
    nowMs > env.expires_at_ms
  ) {
    return null;
  }
  const canonical = buildCanonicalSigningString(env);
  return canonical ? { env, canonical } : null;
}

/**
 * Off-WASM WebCrypto Ed25519 pre-filter for Cloudflare Workers (drops invalid/expired/tampered
 * bundles in `<0.2 ms` before allocating WASM memory; WASM retains authoritative verification on
 * valid bundles). Returns `"unsupported"` when the runtime lacks native WebCrypto Ed25519.
 */
export async function preVerifySignedFeedWebCrypto(
  rawText: string,
  cloud: CloudOptions,
  nowMs: number = Date.now(),
): Promise<"verified" | "invalid" | "unsupported"> {
  if (!rawText || rawText.length > MAX_ENVELOPE_PREVERIFY_BYTES) return "invalid";
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || typeof subtle.importKey !== "function" || typeof subtle.verify !== "function") {
    return "unsupported";
  }

  const parsed = parseAndValidateEnvelope(rawText, nowMs);
  if (!parsed) return "invalid";
  const sigBytes = decodeStrictStandardBase64Bytes(parsed.env.signature_b64);
  if (!sigBytes || sigBytes.byteLength !== 64) return "invalid";

  const candidatePubs = selectCandidateKeys(parsed.env, cloud);
  if (!candidatePubs || candidatePubs.length === 0) return "invalid";

  const msgBytes = new TextEncoder().encode(parsed.canonical);
  let sawUnsupported = false;
  for (const pubB64 of candidatePubs) {
    const pubBytes = decodePubkeyBase64Bytes(pubB64);
    if (!pubBytes || pubBytes.byteLength !== 32) continue;
    try {
      const key = await subtle.importKey("raw", pubBytes as BufferSource, { name: "Ed25519" }, false, ["verify"]);
      const ok = await subtle.verify("Ed25519", key, sigBytes as BufferSource, msgBytes as BufferSource);
      if (ok) return "verified";
    } catch {
      sawUnsupported = true;
    }
  }
  return sawUnsupported ? "unsupported" : "invalid";
}

function escapeHtmlAttr(raw: string): string {
  return raw.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function intersectSets(a: Set<string>, b: Set<string>): Set<string> {
  const out = new Set<string>();
  for (const item of a) {
    if (b.has(item)) out.add(item);
  }
  return out;
}

function parseSingleCspPolicy(policy: string): { allow: boolean; allowsWithoutNonce: boolean; nonces: Set<string> } {
  const dirs = new Map<string, string[]>();
  for (const rawDir of policy.split(";")) {
    const parts = rawDir.trim().split(/\s+/).filter(Boolean);
    const first = parts[0];
    if (!first) continue;
    const name = first.toLowerCase();
    if (!dirs.has(name)) dirs.set(name, parts.slice(1));
  }
  const tokens = dirs.get("script-src-elem") ?? dirs.get("script-src") ?? dirs.get("default-src");
  if (!tokens) return { allow: true, allowsWithoutNonce: true, nonces: new Set() };
  const lower = tokens.map((t) => t.toLowerCase());
  if (lower.includes("'none'")) return { allow: false, allowsWithoutNonce: false, nonces: new Set() };
  const nonces = new Set<string>();
  for (const tok of tokens) {
    const m = tok.match(/^'nonce-([A-Za-z0-9+/=_-]+)'$/i);
    if (m?.[1]) nonces.add(m[1]);
  }
  const allowsWithoutNonce = !lower.includes("'strict-dynamic'") && (lower.includes("'self'") || lower.includes("*"));
  return { allow: allowsWithoutNonce || nonces.size > 0, allowsWithoutNonce, nonces };
}

function inspectScriptCsp(cspHeader: string | null): { allow: boolean; nonce?: string } {
  if (!cspHeader) return { allow: true };
  let requiredNonces: Set<string> | null = null;
  let optionalNonces: Set<string> | null = null;
  for (const policy of cspHeader.split(",")) {
    const res = parseSingleCspPolicy(policy);
    if (!res.allow) return { allow: false };
    if (!res.allowsWithoutNonce) {
      requiredNonces = requiredNonces ? intersectSets(requiredNonces, res.nonces) : res.nonces;
      if (requiredNonces.size === 0) return { allow: false };
    } else if (res.nonces.size > 0) {
      optionalNonces = optionalNonces ? intersectSets(optionalNonces, res.nonces) : res.nonces;
    }
  }
  if (requiredNonces && requiredNonces.size > 0) {
    if (optionalNonces && optionalNonces.size > 0) {
      for (const n of requiredNonces) {
        if (optionalNonces.has(n)) return { allow: true, nonce: n };
      }
    }
    const [nonce] = requiredNonces;
    return { allow: true, nonce };
  }
  if (optionalNonces && optionalNonces.size > 0) {
    const [nonce] = optionalNonces;
    return { allow: true, nonce };
  }
  return { allow: true };
}

function isSafeSensorScriptPath(normalizedPath: string): boolean {
  if (!normalizedPath.startsWith("/") || normalizedPath.startsWith("//") || normalizedPath.includes("://")) {
    return false;
  }
  for (let i = 0; i < normalizedPath.length; i += 1) {
    const code = normalizedPath.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) return false;
    const ch = normalizedPath[i];
    if (ch === '"' || ch === "'" || ch === "<" || ch === ">" || ch === "\\") return false;
  }
  return true;
}

/**
 * Opt-in Cloudflare `HTMLRewriter` injection of `<script src="/_uh/s.js" defer></script>` on
 * `200 OK` `text/html` origin responses for non-TS origins (Python, Go, Rails, PHP, WordPress).
 * Skips `HEAD` requests, `Content-Disposition: attachment`, unsafe paths, and incompatible CSPs.
 */
export function maybeInjectSensorScript(
  response: Response,
  sensorScriptPath = "/_uh/s.js",
  requestMethod?: string,
): Response {
  if (requestMethod && requestMethod.toUpperCase() === "HEAD") return response;
  if (response.status !== 200) return response;
  const ct = response.headers.get("content-type")?.toLowerCase() ?? "";
  if (!ct.includes("text/html")) return response;
  const cd = response.headers.get("content-disposition") ?? "";
  if (/\battachment\b/i.test(cd)) return response;
  const cleanPath = sensorScriptPath.trim();
  const normalizedPath = cleanPath.startsWith("/") ? cleanPath : `/${cleanPath}`;
  if (!cleanPath || !isSafeSensorScriptPath(normalizedPath)) return response;
  const cspCheck = inspectScriptCsp(response.headers.get("content-security-policy"));
  if (!cspCheck.allow) return response;
  const Rewriter = (globalThis as unknown as { HTMLRewriter?: HTMLRewriterCtor }).HTMLRewriter;
  if (typeof Rewriter !== "function") return response;

  const safeSrc = escapeHtmlAttr(normalizedPath);
  const nonceAttr = cspCheck.nonce ? ` nonce="${escapeHtmlAttr(cspCheck.nonce)}"` : "";
  const tag = `<script src="${safeSrc}" defer${nonceAttr}></script>`;
  try {
    return new Rewriter()
      .on("head", {
        element(el) {
          el.append(tag, { html: true });
        },
      })
      .transform(response);
  } catch {
    return response;
  }
}

/** Normalize an incoming `Host` header or URL host to a lowercase DNS hostname (no port). */
export function normalizeEdgeHost(request: Request): string {
  const raw =
    (request.headers.get("host") || "").trim() ||
    (() => {
      try {
        return new URL(request.url).host;
      } catch {
        return "";
      }
    })();
  if (!raw || raw.startsWith("[")) return "";
  const colon = raw.indexOf(":");
  const host = (colon === -1 ? raw : raw.slice(0, colon)).replace(/\.+$/, "").toLowerCase();
  return host;
}
