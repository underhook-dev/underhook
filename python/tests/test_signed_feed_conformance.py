"""Cross-runtime Ed25519 signed feed versioning & key_id rotation conformance (PyO3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from underhook import Mode, Underhook

SPEC_PATH = Path(__file__).resolve().parents[2] / "spec" / "signed-feed-conformance.json"


def _load_cases() -> list[dict[str, Any]]:
    data = json.loads(SPEC_PATH.read_text(encoding="utf-8"))
    assert data["schema_version"] == 1
    assert len(data["cases"]) >= 17
    return data["cases"]


@pytest.mark.parametrize("case", _load_cases(), ids=lambda c: c["id"])
def test_signed_feed_conformance_vector(case: dict[str, Any]) -> None:
    engine = Underhook(mode=Mode.SHADOW)
    expected = case["expect"]
    envelope_json = json.dumps(case["envelope"])
    now_ms = int(case["now_ms"])

    if "public_keys" in case:
        if expected["ok"]:
            res = engine.load_signed_feed_with_keyring(
                envelope_json, case["public_keys"], now_ms=now_ms
            )
            assert res["ok"] is True
            assert res["version"] == expected["version"]
            assert res.get("key_id") == expected.get("key_id")
        else:
            with pytest.raises(ValueError) as exc_info:
                engine.load_signed_feed_with_keyring(
                    envelope_json, case["public_keys"], now_ms=now_ms
                )
            assert str(exc_info.value) == expected["error"]
    else:
        pub = str(case.get("public_key_b64") or "")
        if expected["ok"]:
            res = engine.load_signed_feed(envelope_json, pub, now_ms=now_ms)
            assert res["ok"] is True
            assert res["version"] == expected["version"]
            assert res.get("key_id") == expected.get("key_id")
        else:
            with pytest.raises(ValueError) as exc_info:
                engine.load_signed_feed(envelope_json, pub, now_ms=now_ms)
            assert str(exc_info.value) == expected["error"]
