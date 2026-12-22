/**
 * Self-hosted invisible SHA-256 Proof-of-Work browser solver.
 *
 * - Zero external URLs or dependencies.
 * - Pure-JS compact SHA-256 runs inside an inline Blob Web Worker with automatic
 *   chunked main-thread fallback for strict CSP (`worker-src 'none'`) and plain HTTP.
 * - Reads `{ c, s, d, v, r }` from `<script id="uh-pow-cfg" type="application/json">`.
 */

interface PowPageConfig {
  c: string;
  s: string;
  d: number;
  v: string;
  r: string;
}

const SHA256_K: number[] = [];
next: for (let p = 2; SHA256_K.length < 64; p++) {
  for (let d = 2; d * d <= p; d++) if (p % d === 0) continue next;
  SHA256_K.push(((Math.cbrt(p) % 1) * 4294967296) | 0);
}

function sha256LeadingZeroBits(msg: string, kTable: readonly number[]): number {
  const len = msg.length;
  const totalBytes = ((len + 9 + 63) >> 6) << 6;
  const words = new Int32Array(totalBytes >> 2);
  for (let i = 0; i < len; i++) {
    words[i >> 2] |= (msg.charCodeAt(i) & 0xff) << (24 - ((i & 3) << 3));
  }
  words[len >> 2] |= 0x80 << (24 - ((len & 3) << 3));
  words[(totalBytes >> 2) - 1] = len << 3;
  words[(totalBytes >> 2) - 2] = len >>> 29;

  let h0 = 0x6a09e667 | 0;
  let h1 = 0xbb67ae85 | 0;
  let h2 = 0x3c6ef372 | 0;
  let h3 = 0xa54ff53a | 0;
  let h4 = 0x510e527f | 0;
  let h5 = 0x9b05688c | 0;
  let h6 = 0x1f83d9ab | 0;
  let h7 = 0x5be0cd19 | 0;
  const w = new Int32Array(64);
  const r = (x: number, n: number) => (x >>> n) | (x << (32 - n));

  for (let off = 0; off < words.length; off += 16) {
    for (let i = 0; i < 16; i++) w[i] = words[off + i] ?? 0;
    for (let i = 16; i < 64; i++) {
      const s0 = r(w[i - 15], 7) ^ r(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = r(w[i - 2], 17) ^ r(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let i = 0; i < 64; i++) {
      const s1 = r(e, 6) ^ r(e, 11) ^ r(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + s1 + ch + (kTable[i] ?? 0) + w[i]) | 0;
      const s0 = r(a, 2) ^ r(a, 13) ^ r(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (s0 + maj) | 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) | 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) | 0;
    }
    h0 = (h0 + a) | 0;
    h1 = (h1 + b) | 0;
    h2 = (h2 + c) | 0;
    h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0;
    h5 = (h5 + f) | 0;
    h6 = (h6 + g) | 0;
    h7 = (h7 + h) | 0;
  }

  const digestWords = [h0, h1, h2, h3, h4, h5, h6, h7];
  let bits = 0;
  for (let i = 0; i < 8; i++) {
    const u = digestWords[i] >>> 0;
    if (u === 0) {
      bits += 32;
    } else {
      bits += Math.clz32(u);
      break;
    }
  }
  return bits;
}

function sanitizeSameOriginPath(raw: string): string {
  if (!raw || typeof raw !== "string" || !raw.startsWith("/") || raw.startsWith("//") || raw.startsWith("/\\")) {
    return "/";
  }
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c < 32 || c === 127) return "/";
  }
  return raw;
}

const MAX_POW_ITERATIONS = 50_000_000;

function solveChunkedMainThread(salt: string, target: number): Promise<number> {
  return new Promise((resolve, reject) => {
    let nonce = 0;
    const prefix = `${salt}:`;
    const step = () => {
      const end = Math.min(nonce + 2048, MAX_POW_ITERATIONS);
      while (nonce < end) {
        if (sha256LeadingZeroBits(prefix + nonce, SHA256_K) >= target) {
          resolve(nonce);
          return;
        }
        nonce++;
      }
      if (nonce >= MAX_POW_ITERATIONS) {
        reject(new Error("pow_limit"));
        return;
      }
      setTimeout(step, 0);
    };
    step();
  });
}

function solveInWorker(salt: string, target: number): Promise<number> {
  return new Promise((resolve, reject) => {
    let url = "";
    let worker: Worker | null = null;
    const clean = () => {
      try {
        if (url) URL.revokeObjectURL(url);
        worker?.terminate();
      } catch {}
    };
    try {
      const src = `var K=${JSON.stringify(SHA256_K)};var F=${sha256LeadingZeroBits.toString()};onmessage=function(e){var p=e.data[0]+":",d=e.data[1],m=e.data[2],n=0;while(n<m){if(F(p+n,K)>=d){postMessage(n);return;}n++;}postMessage(-1);};`;
      url = URL.createObjectURL(new Blob([src], { type: "application/javascript" }));
      worker = new Worker(url);
      worker.onmessage = (ev: MessageEvent<number>) => {
        clean();
        if (typeof ev.data === "number" && ev.data >= 0) resolve(ev.data);
        else reject(new Error("pow_limit"));
      };
      worker.onerror = (ev?: ErrorEvent) => {
        ev?.preventDefault?.();
        clean();
        reject(new Error("worker_failed"));
      };
      worker.postMessage([salt, target, MAX_POW_ITERATIONS]);
    } catch {
      clean();
      reject(new Error("worker_unavailable"));
    }
  });
}

async function runPow(): Promise<void> {
  const cfgEl = document.getElementById("uh-pow-cfg");
  const statusEl = document.getElementById("uh-pow-status");
  if (!cfgEl?.textContent) return;

  let cfg: PowPageConfig;
  try {
    cfg = JSON.parse(cfgEl.textContent) as PowPageConfig;
  } catch {
    return;
  }
  if (!cfg.c || !cfg.s || !cfg.d || !cfg.v) return;
  const isFin = Number.isFinite;
  const target = isFin(cfg.d) ? Math.min(28, Math.max(1, Math.round(cfg.d))) : 16;

  const verifyPath = sanitizeSameOriginPath(cfg.v);
  const returnPath = sanitizeSameOriginPath(cfg.r);
  const attemptsKey = "__uh_pow_attempts";
  const namePfx = `${attemptsKey}=`;
  const now = Date.now();
  let attempts = 0;
  let firstTs = now;
  const setStatus = (msg: string) => {
    if (statusEl) statusEl.textContent = msg;
  };
  let rawState: string | null = null;
  try {
    rawState = sessionStorage.getItem(attemptsKey);
  } catch {}
  try {
    if (!rawState && window.name.startsWith(namePfx)) rawState = window.name.slice(namePfx.length);
  } catch {}
  if (rawState) {
    try {
      const p = JSON.parse(rawState) as unknown;
      if (Array.isArray(p) && isFin(p[0]) && p[0] >= 0 && isFin(p[1]) && p[1] <= now && now - p[1] <= 30_000) {
        attempts = p[0];
        firstTs = p[1];
      }
    } catch {}
  }

  const persistErr = "Verification could not be persisted. Enable cookies and reload.";
  if (attempts >= 3) {
    setStatus(persistErr);
    return;
  }

  const recordAttempt = (): boolean => {
    const val = JSON.stringify([attempts + 1, firstTs]);
    try {
      sessionStorage.setItem(attemptsKey, val);
      return true;
    } catch {
      try {
        window.name = namePfx + val;
        return true;
      } catch {
        return false;
      }
    }
  };

  let nonce: number;
  try {
    try {
      nonce = await solveInWorker(cfg.s, target);
    } catch {
      nonce = await solveChunkedMainThread(cfg.s, target);
    }
  } catch {
    setStatus("Verification challenge could not be completed. Reload to retry.");
    return;
  }

  try {
    const res = await fetch(verifyPath, {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ challenge: cfg.c, nonce }),
    });
    if (res.ok) {
      if (!recordAttempt()) {
        setStatus(persistErr);
        return;
      }
      const loc = window.location;
      const hash = loc.hash || "";
      if (returnPath === loc.pathname + loc.search && hash) {
        loc.reload();
      } else {
        loc.replace(hash && !returnPath.includes("#") ? `${returnPath}${hash}` : returnPath);
      }
      return;
    }
  } catch {}

  if (recordAttempt()) {
    setStatus("Verification expired. Retrying automatically...");
    setTimeout(() => window.location.reload(), 600);
  } else {
    setStatus(persistErr);
  }
}

if (typeof window !== "undefined" && typeof document !== "undefined") {
  void runPow();
}
