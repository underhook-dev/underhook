"""`block` names the crawlers to refuse. It must never be accepted and then ignored."""

from __future__ import annotations

import httpx
import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from underhook import Conclusion, Mode, Underhook
from underhook.asgi import UnderhookMiddleware

PEER = "192.0.2.1"


def _enforced(engine: Underhook, ua: str) -> Conclusion:
    return engine.protect(headers={"user-agent": ua}, client_ip=PEER).enforced_conclusion


async def _hello(_request: Request) -> PlainTextResponse:
    return PlainTextResponse("hello")


def _client(app: UnderhookMiddleware) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://example.com")


def test_named_crawlers_are_blocked_while_the_preset_only_watches() -> None:
    engine = Underhook(block=["ai-training"])
    assert engine.mode is Mode.SHADOW
    for ua in ("ClaudeBot/1.0", "GPTBot/1.0", "Amazonbot/0.1", "ElevenlabsCrawler/1.0"):
        assert _enforced(engine, ua) is Conclusion.DENY, ua
    for ua in ("Googlebot/2.1", "Claude-User", "Claude-SearchBot", "Mozilla/5.0", "curl/8"):
        assert _enforced(engine, ua) is Conclusion.ALLOW, ua


def test_shadow_previews_the_block() -> None:
    engine = Underhook(block=["AMAZONBOT"], mode="shadow")
    decision = engine.protect(headers={"user-agent": "Amazonbot"}, client_ip=PEER)
    assert decision.conclusion is Conclusion.DENY
    assert decision.enforced_conclusion is Conclusion.ALLOW


def test_a_fork_keeps_or_replaces_the_list_and_the_chosen_mode() -> None:
    parent = Underhook(block=["gptbot"], mode="shadow")
    assert _enforced(parent.fork(), "GPTBot") is Conclusion.ALLOW
    assert _enforced(parent.fork(mode="live"), "GPTBot") is Conclusion.DENY
    child = parent.fork(block=["claudebot"], mode="live")
    assert _enforced(child, "ClaudeBot") is Conclusion.DENY
    assert _enforced(child.fork(block=[]), "ClaudeBot") is not Conclusion.DENY
    assert _enforced(parent, "ClaudeBot") is Conclusion.ALLOW


@pytest.mark.parametrize(
    ("options", "error"),
    [
        ({"block": ["gptbto"]}, ValueError),
        ({"block": "gptbot"}, TypeError),
        ({"blocks": ["gptbot"]}, TypeError),
    ],
)
def test_a_typo_fails_at_startup(options: dict[str, object], error: type[Exception]) -> None:
    with pytest.raises(error):
        Underhook(**options)  # type: ignore[arg-type]
    with pytest.raises(error):
        UnderhookMiddleware(Starlette(), **options)  # type: ignore[arg-type]


@pytest.mark.asyncio
@pytest.mark.parametrize("shared_engine", [False, True])
async def test_the_middleware_refuses_only_the_named_crawlers(shared_engine: bool) -> None:
    app = Starlette(routes=[Route("/", _hello)])
    engine = Underhook() if shared_engine else None
    async with _client(UnderhookMiddleware(app, engine, block=["ai-training"])) as client:
        blocked = await client.get("/", headers={"user-agent": "GPTBot/1.2"})
        assert blocked.status_code == 403
        search = await client.get("/", headers={"user-agent": "OAI-SearchBot/1.0"})
        assert (search.status_code, search.text) == (200, "hello")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "action",
    [
        {"action": "forward", "decision": {"conclusion": "from_a_newer_engine"}},
        {"action": "from_a_newer_engine"},
    ],
)
async def test_an_answer_python_cannot_read_lets_the_visitor_through(
    action: dict[str, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    middleware = UnderhookMiddleware(Starlette(routes=[Route("/", _hello)]), mode="live")
    monkeypatch.setattr(middleware.engine, "handle_request", lambda _raw: action)
    async with _client(middleware) as client:
        assert (await client.get("/")).text == "hello"


def test_config_accepts_the_same_flat_options_as_keywords() -> None:
    engine = Underhook(config={"trust_edge_headers": True, "debug_key": "a-debug-key"})
    assert engine.config["proxy"]["trust_edge_headers"] is True
    assert engine.config["response"]["debug_key"] == "a-debug-key"
