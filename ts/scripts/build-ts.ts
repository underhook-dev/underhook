import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const PKG_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const DIST_DIR = join(PKG_ROOT, "ts", "dist");
const WASM_RELEASE = join(PKG_ROOT, "target", "wasm32-unknown-unknown", "release", "underhook_wasm.wasm");
const WASM_DIST = join(DIST_DIR, "underhook_wasm.wasm");

const DEFAULT_DESCRIPTION =
  "Block AI training crawlers, preview bot rules and rate limit requests locally in your app or Cloudflare Worker.";
const DEFAULT_HOMEPAGE = "https://underhook.dev";
const DEFAULT_REPO_URL = "https://github.com/underhook-dev/underhook";
const DEFAULT_KEYWORDS = [
  "bot-defense",
  "bot-detection",
  "rate-limiting",
  "waf",
  "cloudflare-workers",
  "nextjs",
  "hono",
  "wasm",
  "security",
];

// Entrypoints whose output path under `ts/dist/` matches `<key>.js`.
// Built in two isolated Bun.build passes so:
// 1. Node/Bun entrypoints share ONE single deduplicated embedded-WASM chunk (`chunks/`),
//    avoiding 5x duplication of the 321 KB base64 WASM payload.
// 2. Edge/Workers/Browser entrypoints NEVER reference or import the embedded-WASM chunk.
const NODE_ENTRYPOINTS: Record<string, string> = {
  index: "ts/src/index.ts",
  "adapters/next-node": "ts/src/adapters/next-node.ts",
  "adapters/hono-node": "ts/src/adapters/hono-node.ts",
  "adapters/express": "ts/src/adapters/express.ts",
  "adapters/fastify": "ts/src/adapters/fastify.ts",
};

const EDGE_AND_UTILITY_ENTRYPOINTS: Record<string, string> = {
  "index-edge": "ts/src/index-edge.ts",
  stores: "ts/src/stores.ts",
  "adapters/cloudflare": "ts/src/adapters/cloudflare.ts",
  "adapters/next-edge": "ts/src/adapters/next-edge.ts",
  "adapters/hono-edge": "ts/src/adapters/hono-edge.ts",
};

// Preserve an existing prebuilt `ts/dist/underhook_wasm.wasm` if `target/` was not built locally.
const preservedWasmBytes = !existsSync(WASM_RELEASE) && existsSync(WASM_DIST) ? readFileSync(WASM_DIST) : null;

rmSync(DIST_DIR, { recursive: true, force: true });
mkdirSync(DIST_DIR, { recursive: true });

// Pass 1: Node/Bun entrypoints with ESM code-splitting so embedded WASM is emitted once.
const nodeBuild = await Bun.build({
  entrypoints: Object.values(NODE_ENTRYPOINTS).map((rel) => join(PKG_ROOT, rel)),
  root: join(PKG_ROOT, "ts", "src"),
  outdir: DIST_DIR,
  target: "browser",
  format: "esm",
  splitting: true,
  minify: false,
  sourcemap: "none",
  naming: {
    entry: "[dir]/[name].[ext]",
    chunk: "chunks/[name]-[hash].[ext]",
  },
});
if (!nodeBuild.success) {
  const details = nodeBuild.logs.map((l) => l.message).join("\n");
  throw new Error(`Failed to build Node/Bun entrypoints:\n${details}`);
}

// Pass 2: Edge/Workers/Store/Browser entrypoints (zero embedded-WASM bytes by construction).
for (const [outName, relSrc] of Object.entries(EDGE_AND_UTILITY_ENTRYPOINTS)) {
  const srcPath = join(PKG_ROOT, relSrc);
  const outPath = join(DIST_DIR, `${outName}.js`);
  mkdirSync(dirname(outPath), { recursive: true });
  const result = await Bun.build({
    entrypoints: [srcPath],
    target: "browser",
    format: "esm",
    splitting: false,
    minify: false,
    sourcemap: "none",
  });
  if (!result.success) {
    const details = result.logs.map((l) => l.message).join("\n");
    throw new Error(`Failed to build ${relSrc}:\n${details}`);
  }
  const artifact = result.outputs[0];
  if (!artifact) {
    throw new Error(`Bun.build produced no output for ${relSrc}`);
  }
  const text = await artifact.text();
  if (text.includes("EMBEDDED_WASM_GZIP_BASE64") || text.includes("chunks/")) {
    throw new Error(`Edge/utility bundle ${outName}.js unexpectedly references embedded WASM`);
  }
  writeFileSync(outPath, text, "utf8");
}

if (existsSync(WASM_RELEASE)) {
  copyFileSync(WASM_RELEASE, WASM_DIST);
} else if (preservedWasmBytes) {
  writeFileSync(WASM_DIST, preservedWasmBytes);
} else {
  throw new Error(
    `Missing compiled underhook_wasm.wasm at ${WASM_RELEASE}. Run \`bun run build:wasm\` before \`bun run build:ts\`.`,
  );
}
writeFileSync(
  join(DIST_DIR, "underhook_wasm.wasm.d.ts"),
  "declare const wasmModule: WebAssembly.Module;\nexport default wasmModule;\n",
  "utf8",
);

const tsc = Bun.spawnSync(["bunx", "tsc", "-p", join(PKG_ROOT, "tsconfig.build.json")], {
  cwd: PKG_ROOT,
  stdout: "pipe",
  stderr: "pipe",
});
if (tsc.exitCode !== 0) {
  throw new Error(
    `TypeScript declaration emit failed:\n${tsc.stdout.toString("utf8")}\n${tsc.stderr.toString("utf8")}`,
  );
}

// Source consumers such as Turbopack resolve extensionless TypeScript imports.
// NodeNext needs explicit .js specifiers in the published ESM declarations.
const typesDir = join(DIST_DIR, "types");
for (const file of new Bun.Glob("**/*.d.ts").scanSync({ cwd: typesDir, absolute: true })) {
  const declaration = readFileSync(file, "utf8");
  const withExtensions = declaration.replace(
    /\b(from\s+|import\(\s*)["'](\.{1,2}\/[^"']+)["']/g,
    (original, prefix, specifier) =>
      existsSync(join(dirname(file), `${specifier}.d.ts`)) ? `${prefix}"${specifier}.js"` : original,
  );
  if (declaration !== withExtensions) writeFileSync(file, withExtensions);
}

for (const docFile of ["README.md", "CRAWLERS.md", "LICENSE", "LICENSE-MIT", "LICENSE-APACHE"]) {
  const src = join(PKG_ROOT, docFile);
  if (existsSync(src)) {
    copyFileSync(src, join(DIST_DIR, docFile));
  }
}

const rootPkg = JSON.parse(readFileSync(join(PKG_ROOT, "package.json"), "utf8")) as {
  name?: string;
  version?: string;
  description?: string;
  license?: string;
  homepage?: string;
  repository?: unknown;
  bugs?: unknown;
  keywords?: string[];
};

const publishPkg = {
  name: rootPkg.name ?? "@underhook/sdk",
  version: rootPkg.version ?? "0.1.0",
  description: rootPkg.description ?? DEFAULT_DESCRIPTION,
  license: rootPkg.license ?? "MIT OR Apache-2.0",
  homepage: rootPkg.homepage ?? DEFAULT_HOMEPAGE,
  repository: rootPkg.repository ?? { type: "git", url: `${DEFAULT_REPO_URL}.git` },
  bugs: rootPkg.bugs ?? { url: `${DEFAULT_REPO_URL}/issues` },
  keywords: rootPkg.keywords ?? DEFAULT_KEYWORDS,
  type: "module",
  sideEffects: false,
  publishConfig: {
    access: "public",
  },
  files: [
    "*.js",
    "*.d.ts",
    "adapters/",
    "chunks/",
    "types/",
    "underhook_wasm.wasm",
    "README.md",
    "CRAWLERS.md",
    "LICENSE*",
  ],
  exports: {
    ".": {
      "edge-light": { types: "./types/ts/src/index-edge.d.ts", default: "./index-edge.js" },
      workerd: { types: "./types/ts/src/index-edge.d.ts", default: "./index-edge.js" },
      types: "./types/ts/src/index.d.ts",
      default: "./index.js",
    },
    "./stores": { types: "./types/ts/src/stores.d.ts", import: "./stores.js" },
    "./underhook_wasm.wasm": {
      types: "./underhook_wasm.wasm.d.ts",
      default: "./underhook_wasm.wasm",
    },
    "./cloudflare": { types: "./types/ts/src/adapters/cloudflare.d.ts", import: "./adapters/cloudflare.js" },
    "./next": {
      "edge-light": { types: "./types/ts/src/adapters/next-edge.d.ts", default: "./adapters/next-edge.js" },
      workerd: { types: "./types/ts/src/adapters/next-edge.d.ts", default: "./adapters/next-edge.js" },
      types: "./types/ts/src/adapters/next-node.d.ts",
      default: "./adapters/next-node.js",
    },
    "./hono": {
      "edge-light": { types: "./types/ts/src/adapters/hono-edge.d.ts", default: "./adapters/hono-edge.js" },
      workerd: { types: "./types/ts/src/adapters/hono-edge.d.ts", default: "./adapters/hono-edge.js" },
      types: "./types/ts/src/adapters/hono-node.d.ts",
      default: "./adapters/hono-node.js",
    },
    "./express": { types: "./types/ts/src/adapters/express.d.ts", import: "./adapters/express.js" },
    "./fastify": { types: "./types/ts/src/adapters/fastify.d.ts", import: "./adapters/fastify.js" },
  },
};
writeFileSync(join(DIST_DIR, "package.json"), `${JSON.stringify(publishPkg, null, 2)}\n`, "utf8");
console.log(`Built @underhook/sdk ESM + .d.ts + WASM publishable dist -> ${DIST_DIR}`);
