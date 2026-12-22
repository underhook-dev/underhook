// Run with Node after installing @underhook/sdk. All requests are synthetic.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createUnderhook } from "@underhook/sdk";

const { requests, rules } = JSON.parse(readFileSync(new URL("./crawler-rules.json", import.meta.url), "utf8"));
for (const { label, block, matches } of rules) {
  for (const shadow of [true, false]) {
    const guard = await createUnderhook({ block, ...(shadow ? { mode: "shadow" } : {}) });
    try {
      for (const name of requests) {
        const result = guard.handleRequest({
          method: "GET",
          raw_path_and_query: "/",
          headers: [["user-agent", name + "/1.0"]],
          now_ms: Date.now(),
          entropy_hex: crypto.randomUUID().replaceAll("-", ""),
        });
        const match = matches.includes(name);
        const deny = match && !shadow;
        const d = result.decision;
        assert.equal(d.conclusion, match ? "deny" : "allow", name);
        assert.equal(d.enforced_conclusion, deny ? "deny" : "allow", name);
        assert.equal(result.action, deny ? "respond" : "forward", name);
        if (deny) assert.equal(result.status, 403, name);
        console.log(label, shadow ? "shadow" : "selected", name, d.conclusion, d.enforced_conclusion);
      }
    } finally {
      guard.dispose();
    }
  }
}
