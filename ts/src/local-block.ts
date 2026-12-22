import { crawlerIds } from "./crawlers";
import type { CreateUnderhookOptions } from "./types";

const knownTargets = new Set<string>(["ai-training", ...crawlerIds]);

// Validate before installing middleware. A typo must not turn into a fail-open
// runtime error on every request.
export function validatePolicyOptions({ block, mode }: CreateUnderhookOptions): void {
  if (mode !== undefined && mode !== "live" && mode !== "shadow" && mode !== "enforce") {
    throw new TypeError("Expected mode shadow or live");
  }
  if (block === undefined) return;
  if (!Array.isArray(block)) throw new TypeError("Expected block to be a list of crawler IDs");
  for (const target of block) {
    if (typeof target !== "string" || !knownTargets.has(target.trim().toLowerCase())) {
      throw new TypeError(`Unknown block target '${String(target)}'. Use a crawler ID or ai-training.`);
    }
  }
}
