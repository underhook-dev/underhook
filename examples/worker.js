import { underhook } from "@underhook/sdk/cloudflare";
import wasm from "@underhook/sdk/underhook_wasm.wasm";

export default {
  fetch: underhook({ wasm, block: ["elevenlabscrawler", "amazonbot"] }),
};
