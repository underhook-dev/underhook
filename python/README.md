# Underhook for Python

Block AI training crawlers in FastAPI, Starlette or any other ASGI app, without blocking the same company's search bot. The Rust engine runs inside your process, so blocking by name needs no API key and sends nothing anywhere.

```sh
pip install underhook
```

Add the middleware to your app:

```python
from fastapi import FastAPI
from underhook import Underhook, UnderhookMiddleware

guard = Underhook(block=["ai-training"])

app = FastAPI()
app.add_middleware(UnderhookMiddleware, engine=guard)
```

| Sample user agent | Result |
| --- | --- |
| ClaudeBot, GPTBot | HTTP 403 |
| Claude-User, Claude-SearchBot | Reaches your app |
| OAI-SearchBot, Googlebot | Reaches your app |

`ai-training` covers every crawler listed as AI Training in the [crawler directory](https://github.com/underhook-dev/underhook/blob/main/CRAWLERS.md). To block a single crawler, use its family ID, for example `block=["claudebot"]`. A misspelled ID raises an error on the `Underhook(...)` line, before the app serves anything.

A crawler can claim a name without proving its identity, and a scraper that hides its identity may evade a name-based rule.

## Try it in shadow first

```python
guard = Underhook(block=["ai-training"], mode="shadow")
```

In shadow every request reaches your app, and the decision is attached to it:

```python
from fastapi import Request
from underhook import get_underhook_decision


@app.get("/")
async def home(request: Request):
    decision = get_underhook_decision(request)
    print(decision.bot_name, decision.conclusion, decision.enforced_conclusion)
```

For a matching crawler that prints `deny` and then `allow`.

| Configuration | What happens |
| --- | --- |
| No options | Observe traffic. |
| `block=["amazonbot"]` | Block Amazonbot and keep the rest of the preset in shadow. |
| `block=["amazonbot"], mode="shadow"` | Preview the block and the preset. |
| `block=["amazonbot"], mode="live"` | Enforce both, including rate limits. |

If the engine fails, the middleware lets the request through.

## Behind a proxy

Rate limits and network checks need the visitor's address. List the proxies in front of your app, so that nobody else can set the forwarding headers:

```python
guard = Underhook(mode="live", trusted_proxies=["10.0.0.0/8"])
```

## Without a framework

```python
from underhook import Underhook

guard = Underhook(block=["ai-training"])
decision = guard.protect(headers={"user-agent": "GPTBot/1.2"}, client_ip="192.0.2.1")
print(decision.allowed)  # False
```

## Install notes

Python 3.11 or newer. Wheels cover Linux (glibc and musl) on x86-64 and ARM64, macOS on Intel and Apple silicon, and Windows on x86-64. Elsewhere pip builds from source and needs Rust. Sharing rate limits between processes through Valkey or Redis needs `pip install "underhook[valkey]"`.

Licensed under MIT or Apache 2.0. Source and issues: [underhook-dev/underhook](https://github.com/underhook-dev/underhook).
