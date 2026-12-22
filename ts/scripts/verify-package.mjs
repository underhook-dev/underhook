// Test the tarball from outside the workspace, with no paths back into SDK source.
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "underhook-consumer-"));
const run = (bin, args) => execFileSync(bin, args, { cwd: dir, stdio: "inherit" });
try {
  const [pack] = JSON.parse(
    execFileSync("npm", ["pack", "--ignore-scripts", "--json", "--pack-destination", dir], {
      cwd: join(root, "ts/dist"),
      encoding: "utf8",
    }),
  );
  console.log(pack.id, pack.size, "bytes packed", pack.unpackedSize, "bytes installed");
  for (const path of ["LICENSE-MIT", "LICENSE-APACHE"]) {
    if (!pack.files.some((file) => file.path === path)) throw new Error(`Missing ${path} in SDK`);
  }
  const tarball = join(dir, pack.filename);
  writeFileSync(join(dir, "package.json"), '{"private":true,"type":"module"}');
  run("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts", "--offline", tarball]);
  const manifest = JSON.parse(readFileSync(join(dir, "node_modules/@underhook/sdk/package.json"), "utf8"));
  if (manifest.version !== JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version) {
    throw new Error("Package version mismatch");
  }
  writeFileSync(
    join(dir, "consumer.mts"),
    `
    import { createUnderhook, crawlerIds } from "@underhook/sdk";
    import { underhook as express } from "@underhook/sdk/express";
    import { underhook as next } from "@underhook/sdk/next";
    import { underhook as hono } from "@underhook/sdk/hono";
    import { underhook as fastify } from "@underhook/sdk/fastify";
    import { underhook as worker } from "@underhook/sdk/cloudflare";
    import wasm from "@underhook/sdk/underhook_wasm.wasm";
    import * as stores from "@underhook/sdk/stores";
    const options = { block: ["ai-training"] };
    const sdk = await createUnderhook(options);
    express(options);
    next(options);
    hono(options);
    fastify(options);
    worker({ ...options, wasm });
    sdk.dispose();
  `,
  );
  for (const mode of ["NodeNext", "Preserve"]) {
    run(process.execPath, [
      join(root, "node_modules/typescript/bin/tsc"),
      "--strict",
      "--noEmit",
      "--target",
      "es2022",
      "--module",
      mode,
      "consumer.mts",
    ]);
  }
  for (const file of ["preview.mjs", "crawler-rules.json"]) {
    copyFileSync(join(root, "examples", file), join(dir, file));
  }
  run(process.execPath, ["preview.mjs"]);
  run(process.execPath, [
    "--input-type=module",
    "-e",
    `
    import { strict as assert } from "node:assert";
    import { readFileSync } from "node:fs";
    import { underhook } from "@underhook/sdk/cloudflare";
    import { underhook as express } from "@underhook/sdk/express";
    import { createUnderhook, crawlerIds } from "@underhook/sdk";
    assert(crawlerIds.includes("amazonbot"));
    assert.equal(typeof express({block:["amazonbot"]}), "function");
    const guard = await createUnderhook({block:["ai-training"]});
    const result = guard.handleRequest({
      method:"GET", raw_path_and_query:"/", headers:[["user-agent","ClaudeBot/1.0"]],
      now_ms:Date.now(), entropy_hex:"ab".repeat(16)
    });
    assert.equal(result.status, 403);
    guard.dispose();
    const wasm = new WebAssembly.Module(readFileSync(new URL(import.meta.resolve("@underhook/sdk/underhook_wasm.wasm"))));
    const handle = underhook({wasm, block:["amazonbot"], forwardToOrigin:()=>new Response("ok")});
    for (const [ua,status] of [["Amazonbot/0.1",403],["Amzn-SearchBot/0.1",200]]) {
      const req = new Request("https://example.org/", {headers:{"user-agent":ua}});
      assert.equal((await handle(req,{}, {waitUntil(){}})).status, status);
    }
  `,
  ]);
  if (process.argv[2]) copyFileSync(tarball, process.argv[2]);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
