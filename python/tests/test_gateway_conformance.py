"""Unified gateway conformance suite (66 HTTP vectors) + first-party ASGI E2E tests."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

import pytest

from underhook import Underhook, hash_bucket_key

SPEC_PATH = Path(__file__).resolve().parents[2] / "spec" / "gateway-conformance.json"
CORPUS = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CORPUS["cases"]


def test_gateway_conformance_corpus_count() -> None:
    assert len(CASES) >= 60


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_gateway_conformance_vector(case: dict[str, Any]) -> None:
    gw = Underhook(config=case["config"])
    if case.get("intelligence") is not None:
        gw.load_intelligence(case["intelligence"])
    action = gw.handle_request(case["request"])
    exp = case["expect"]

    assert action["action"] == exp["action"], f"[{case['id']}] action mismatch: {action}"

    if exp["action"] == "exempt":
        strip = [h.lower() for h in action.get("strip_request_headers", ())]
        for need in exp.get("strip_contains", ()):
            assert need.lower() in strip
        return

    if exp["action"] == "read_body":
        if "max_bytes" in exp:
            assert action["max_bytes"] == exp["max_bytes"]
        return

    if exp["action"] == "respond":
        if "kind" in exp:
            assert action["kind"] == exp["kind"]
        if "status" in exp:
            assert action["status"] == exp["status"]
        if exp.get("body_empty"):
            assert action["body"] == ""
        if exp.get("body_not_contains"):
            body_lower = str(action.get("body", "")).lower()
            for forbidden in exp["body_not_contains"]:
                assert forbidden.lower() not in body_lower, (
                    f"[{case['id']}] response body leaked {forbidden!r}: {action.get('body')!r}"
                )
        if "debug_cache_guard" in exp:
            assert action["debug_cache_guard"] is exp["debug_cache_guard"]
        hdrs = [(k.lower(), v) for k, v in action.get("headers", ())]
        if "header_contains" in exp:
            k, sub = exp["header_contains"]
            assert any(hk == k.lower() and sub in hv for hk, hv in hdrs), (
                f"[{case['id']}] missing header {k} containing {sub!r} in {hdrs}"
            )
        for k, sub in exp.get("headers_contain", ()):
            assert any(hk == k.lower() and sub in hv for hk, hv in hdrs), (
                f"[{case['id']}] missing header {k} containing {sub!r} in {hdrs}"
            )
    elif exp["action"] == "forward":
        if "debug_cache_guard" in exp:
            assert action["debug_cache_guard"] is exp["debug_cache_guard"]
        strip = [h.lower() for h in action.get("strip_request_headers", ())]
        for need in exp.get("strip_contains", ()):
            assert need.lower() in strip
        rhdrs = [(k.lower(), v) for k, v in action.get("add_response_headers", ())]
        if "header_contains" in exp:
            k, sub = exp["header_contains"]
            assert any(hk == k.lower() and sub in hv for hk, hv in rhdrs), (
                f"[{case['id']}] missing response header {k} containing {sub!r} in {rhdrs}"
            )
        for k, sub in exp.get("headers_contain", ()):
            assert any(hk == k.lower() and sub in hv for hk, hv in rhdrs), (
                f"[{case['id']}] missing response header {k} containing {sub!r} in {rhdrs}"
            )
        req_hdrs = [(k.lower(), v) for k, v in action.get("add_request_headers", ())]
        if "request_header_contains" in exp:
            k, sub = exp["request_header_contains"]
            assert any(hk == k.lower() and sub in hv for hk, hv in req_hdrs), (
                f"[{case['id']}] missing request header {k} containing {sub!r} in {req_hdrs}"
            )
        if action.get("slot_token") is not None:
            gw.release_slot(int(action["slot_token"]))

    dec = action.get("decision")
    if "decision_conclusion" in exp:
        assert dec is not None and dec["conclusion"] == exp["decision_conclusion"]
    if "decision_enforced_conclusion" in exp:
        assert dec is not None and dec["enforced_conclusion"] == exp["decision_enforced_conclusion"]
    if "decision_client_kind" in exp:
        assert dec is not None and dec["client_kind"] == exp["decision_client_kind"]
    if "decision_bot_name" in exp:
        assert dec is not None and dec.get("bot_name") == exp["decision_bot_name"]
    if "decision_traffic_category" in exp:
        assert dec is not None and dec.get("traffic_category") == exp["decision_traffic_category"]
    if "decision_status_override" in exp:
        assert dec is not None and dec.get("status_override") == exp["decision_status_override"]
    if exp.get("decision_status_override_absent") is True:
        assert dec is not None and dec.get("status_override") is None

    ev = action.get("telemetry_event")
    if "telemetry_tier" in exp:
        assert ev is not None and ev["tier"] == exp["telemetry_tier"]
    if "telemetry_site" in exp:
        assert ev is not None and ev.get("site") == exp["telemetry_site"]
    if "telemetry_has_ip" in exp:
        assert ev is not None and (ev.get("client_ip") is not None) is exp["telemetry_has_ip"]
    if "telemetry_has_ua" in exp:
        assert ev is not None and (ev.get("user_agent") is not None) is exp["telemetry_has_ua"]
    if "telemetry_client_ip" in exp:
        assert ev is not None and ev.get("client_ip") == exp["telemetry_client_ip"]
    if "telemetry_reason" in exp:
        assert ev is not None and exp["telemetry_reason"] in ev.get("reasons", ())
    for need_reason in exp.get("telemetry_reasons", ()):
        assert ev is not None and need_reason in ev.get("reasons", ()), (
            f"[{case['id']}] missing telemetry reason {need_reason!r} in {ev}"
        )
    if "telemetry_conclusion" in exp:
        assert ev is not None and ev.get("conclusion") == exp["telemetry_conclusion"]
    if "telemetry_enforced_conclusion" in exp:
        assert (
            ev is not None and ev.get("enforced_conclusion") == exp["telemetry_enforced_conclusion"]
        )


def _count_leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def _seal_envelope(cid: str, nonce: int, plaintext: bytes) -> str:
    prefix = f"uh_env:v1\n{cid}\n{nonce}\n".encode()
    out = bytearray(len(plaintext))
    for blk, off in enumerate(range(0, len(plaintext), 32)):
        ks = hashlib.sha256(prefix + struct.pack(">I", blk)).digest()
        for i, b in enumerate(plaintext[off : off + 32]):
            out[off + i] = b ^ ks[i]
    return base64.urlsafe_b64encode(bytes(out)).rstrip(b"=").decode("ascii")


def test_hash_bucket_key_accepts_str_and_bytes() -> None:
    secret = "underhook-python-gateway-first-party-secret-32b"
    assert hash_bucket_key(secret, "ip", "198.51.100.1", "page") == hash_bucket_key(
        secret.encode("utf-8"), "ip", "198.51.100.1", "page"
    )
