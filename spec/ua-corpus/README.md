# User-Agent Classification Benchmark Corpus

This directory holds pinned crawler and real-browser User-Agent fixtures used to verify Underhook's self-declared bot classifier against regressions in both directions: zero real browsers mislabelled as bots, and no newly missed declared crawlers.

## Files

| File | Purpose |
| --- | --- |
| `crawler-user-agents.txt` | Declared crawler User-Agents from `monperrus/crawler-user-agents` (`instances` entries). |
| `isbot-crawlers.txt` | Declared crawler User-Agents from `omrilotan/isbot` (`fixtures/crawlers.yml`). |
| `isbot-browsers.txt` | Real `Mozilla/5.0 (` browser User-Agents from `omrilotan/isbot` (`fixtures/browsers.yml`, excluding non-browser glitch/bot sections and entries listed in crawler corpora). |
| `live-bots.txt` | Additional declared crawler strings observed in production traffic. |
| `live-browsers.txt` | Additional real browser strings observed in production traffic (such as regional and in-app browsers). |
| `known-misses.txt` | Monotonic ratchet list of named-only monitoring/audit tools (for example `Chrome-Lighthouse`, `PTST`, `Catchpoint`) that carry no bot word, `compatible;` declaration, or contact URL. Corpus tests fail if a new miss appears or if an entry is now caught and not removed from this file. |

## Upstream Sources and Licenses

### `monperrus/crawler-user-agents` (MIT License)

- Repository: https://github.com/monperrus/crawler-user-agents
- Pinned commit: `c108755765865c723a00c167d3e1bc8ea748573c`
- License: MIT License, Copyright (c) 2017 Martin Monperrus (full license text preserved in `crawler-user-agents.txt` header).

### `omrilotan/isbot` (The Unlicense)

- Repository: https://github.com/omrilotan/isbot
- Pinned commit: `96e7952e08cb39d503080721ec8c150fe926d01e`
- License: The Unlicense (public domain dedication).
