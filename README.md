<a href="https://underhook.dev/#crawler-preview"><img width="100%" src="https://raw.githubusercontent.com/underhook-dev/underhook/main/assets/underhook.gif" alt="Underhook blocks ClaudeBot and GPTBot while Claude-SearchBot and OAI-SearchBot pass through. Try a crawler rule."></a>

<p align="center">
  <a href="https://github.com/underhook-dev/underhook/actions/workflows/ci.yml"><img alt="Rust and TypeScript checks" src="https://github.com/underhook-dev/underhook/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="#license"><img alt="MIT or Apache 2.0" src="https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-001DFF"></a>
  <a href="https://github.com/underhook-dev/underhook/blob/main/CRAWLERS.md"><img alt="Browse crawler IDs" src="https://img.shields.io/badge/crawlers-directory-001DFF"></a>
</p>

<p align="center">
  <strong><a href="https://underhook.dev/#crawler-preview">Try a rule</a></strong> ·
  <a href="https://underhook.dev/docs/guides/quick-start/">Quick start</a> ·
  <a href="https://underhook.dev/docs/guides/core-vs-cloud/">Core vs Cloud</a> ·
  <a href="https://github.com/underhook-dev/underhook/blob/main/CONTRIBUTING.md">Add a crawler</a>
</p>

**Underhook** lets you block AI training crawlers without blocking the same company’s search bot. The Rust engine runs locally in your app or Cloudflare Worker. No API key or firewall changes required.

## Block training crawlers in Express

[Build from source](#build-from-source) or install a published version from npm.

```sh
npm install @underhook/sdk
```

Add one middleware call before your routes.

```js
import { underhook } from "@underhook/sdk/express";

app.use(underhook({ block: ["ai-training"] }));
```

| Sample user agent | Result with the training rule |
| --- | --- |
| ClaudeBot, GPTBot | HTTP 403 |
| Claude-User, Claude-SearchBot | Forward to your app |
| OAI-SearchBot, Googlebot | Forward to your app |

[Try the examples](https://underhook.dev/#crawler-preview) or [build from source](#build-from-source) to replay the same synthetic requests against the SDK.

Want to block just ClaudeBot? Use `block: ["claudebot"]`. Claude-User and Claude-SearchBot can still reach your app.

Choose from the [crawler directory](https://github.com/underhook-dev/underhook/blob/main/CRAWLERS.md) or import `crawlerIds` from `@underhook/sdk`. A crawler can claim a name without proving its identity. A scraper that hides its identity may evade a name-based rule.

## Try it in shadow first

```js
app.use(underhook({
  block: ["ai-training"],
  mode: "shadow",
  onDecision(d) {
    console.log(d.bot_name, d.bot_verification, d.conclusion, d.enforced_conclusion);
  },
}));
```

For a matching request, `deny allow` means it passed through in shadow. Remove the `mode` line to block those crawlers. A live block reports `deny deny`.

| Configuration | What happens |
| --- | --- |
| `underhook()` | Observe traffic. |
| `underhook({ block: ["amazonbot"] })` | Block Amazonbot and keep the rest of the preset in shadow. |
| `underhook({ block: ["amazonbot"], mode: "shadow" })` | Preview the block and the preset. |
| `underhook({ block: ["amazonbot"], mode: "live" })` | Enforce both the block and the preset, including rate limits. |

Registered route exemptions, authenticated exemptions and verified search protection apply before local crawler blocks. Upstream firewalls may stop requests before Underhook sees them. Use `onError` to monitor runtime failures. Middleware passes requests through if the engine fails.

## Cloudflare Workers

```ts
import { underhook } from "@underhook/sdk/cloudflare";
import wasm from "@underhook/sdk/underhook_wasm.wasm";

export default {
  fetch: underhook({ wasm, block: ["elevenlabscrawler", "amazonbot"] }),
};
```

Deploy the Worker on a route in front of your origin. The Worker makes the decision locally. It needs no firewall API token.

## Python

```sh
pip install underhook
```

```python
from underhook import Underhook, UnderhookMiddleware

guard = Underhook(block=["ai-training"])
app.add_middleware(UnderhookMiddleware, engine=guard)
```

This works in FastAPI, Starlette and other ASGI apps. See the [Python README](https://github.com/underhook-dev/underhook/blob/main/python/README.md).

## Other runtimes

- Import `underhook` from `@underhook/sdk/hono`, `@underhook/sdk/next` or `@underhook/sdk/fastify` for the corresponding middleware. Edge runtimes need the compiled WASM module.
- Use `createUnderhook` from `@underhook/sdk` to inspect decisions directly. See the [local preview](https://github.com/underhook-dev/underhook/blob/main/examples/preview.mjs).
- The Rust reverse proxy runs in front of any other origin. The SDKs and the proxy share the Rust engine.

## Underhook Core vs Cloud

| Capability | Open source Core | With Underhook Cloud |
| --- | --- | --- |
| Request decisions | Run locally in your app, Worker or proxy | Still run locally |
| Crawler rules | Select families in code and preview or block them | Distribute signed policies to connected runtimes |
| Network intelligence | Supply your own data | Receive signed updates from Underhook |
| Traffic history | Use your own logs and decision callbacks | Inspect reported events across sites |
| Browser verification | Check browser signals and tokens locally | Add the managed browser sensor |
| Cloudflare | Deploy a Worker on your own account | Connect read-only to inspect traffic and settings |

Local rules require no subscription. Cloud access is by invitation.

[Underhook Cloud](https://underhook.dev) provides event history, signed intelligence updates and managed browser verification. You can use local blocks without sending traffic data to Cloud. A signed policy cannot promote a locally configured shadow mode into live blocking.

## Build from source

Install Rust with the `wasm32-unknown-unknown` target, Bun, Node.js and npm.

```sh
cargo test --workspace --locked
bun install
bun run build
bun run typecheck
bun test
node ts/scripts/verify-package.mjs
```

The last command packs the SDK and tests it in an empty application. To install that build in your own app, run `node ts/scripts/verify-package.mjs "$PWD/underhook-sdk.tgz"` from this checkout. In your app, run `npm install /absolute/path/to/underhook-sdk.tgz`. The Node entry point embeds the compressed engine. Workers import the standalone WASM file.

## Contribute

Missing a crawler? [Add a family and a test case](https://github.com/underhook-dev/underhook/blob/main/CONTRIBUTING.md). For security reports, use [private disclosure](https://github.com/underhook-dev/underhook/security/advisories/new).

## License

Choose [MIT](https://github.com/underhook-dev/underhook/blob/main/LICENSE-MIT) or [Apache 2.0](https://github.com/underhook-dev/underhook/blob/main/LICENSE-APACHE).
