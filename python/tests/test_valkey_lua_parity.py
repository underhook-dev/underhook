from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from typing import Any

import pytest

from underhook.valkey import (
    _EMBEDDED_DRY_RUN_LUA_SCRIPT,
    _EMBEDDED_LUA_SCRIPT,
    _EMBEDDED_MULTI_KEY_LUA_SCRIPT,
    BucketSpec,
    DualBucketSpec,
    ValkeyDualBucketStore,
    load_dual_token_bucket_dry_run_lua,
    load_dual_token_bucket_lua,
    load_dual_token_bucket_multi_lua,
)

LUA_DIR = Path(__file__).resolve().parents[2] / "lua"


def test_python_embedded_lua_matches_canonical_byte_for_byte_and_structural_invariants() -> None:
    single_disk = (LUA_DIR / "dual_token_bucket.lua").read_text(encoding="utf-8")
    multi_disk = (LUA_DIR / "dual_token_bucket_multi.lua").read_text(encoding="utf-8")
    dry_run_disk = (LUA_DIR / "dual_token_bucket_dry_run.lua").read_text(encoding="utf-8")

    # Strict byte-for-byte parity (including trailing LF newline, no .strip()).
    assert single_disk.endswith("\n")
    assert multi_disk.endswith("\n")
    assert dry_run_disk.endswith("\n")
    assert load_dual_token_bucket_lua() == single_disk
    assert single_disk == _EMBEDDED_LUA_SCRIPT
    assert load_dual_token_bucket_multi_lua() == multi_disk
    assert multi_disk == _EMBEDDED_MULTI_KEY_LUA_SCRIPT
    assert load_dual_token_bucket_dry_run_lua() == dry_run_disk
    assert dry_run_disk == _EMBEDDED_DRY_RUN_LUA_SCRIPT

    store = ValkeyDualBucketStore(object(), daily_secret="sha-parity-secret")
    assert store.script_sha == hashlib.sha1(single_disk.encode("utf-8")).hexdigest()
    assert store.multi_script_sha == hashlib.sha1(multi_disk.encode("utf-8")).hexdigest()
    assert store.dry_run_script_sha == hashlib.sha1(dry_run_disk.encode("utf-8")).hexdigest()

    # Common Lua 5.1 hardening invariants across all three scripts.
    for script in (single_disk, multi_disk, dry_run_disk):
        assert "Shared verbatim across Rust and TypeScript SDKs." in script
        assert "Go, and Rust" not in script
        assert "9007199254740991" in script
        assert "3600000" in script
        assert "> 60000" in script
        assert 'string.format("%.0f", now_ms)' in script
        assert "long_burst < 0" in script
        assert "short_burst < 0" in script
        assert "long_rate > 0 and elapsed_sec > 0" in script
        assert "short_rate > 0 and elapsed_sec > 0" in script
        assert "math.floor(now_ms) + 0" in script

    # Single-key: denied requests return early before full-state HSET / EXPIRE.
    deny_marker = "if retry_after_ms > 0 then"
    deny_return = "return { 0, 0, retry_after_ms }"
    full_expire = 'redis.call("EXPIRE", key, ttl_sec)'
    assert deny_marker in single_disk
    assert deny_return in single_disk
    assert full_expire in single_disk
    assert single_disk.index(deny_marker) < single_disk.index(deny_return)
    assert single_disk.index(deny_return) < single_disk.index(full_expire)
    assert "if had_existing_state and last_ms > now_ms and (last_ms - now_ms) > 60000 then" in (
        single_disk
    )
    assert "cost > long_burst" in single_disk
    assert "cost > short_burst" in single_disk

    # Multi-key: duplicate-key chaining, refill-rate inheritance, final-token TTL, and heal.
    for token in (
        "prior_by_key",
        "last_index_by_key",
        "max_ttl_by_key",
        "max_lt",
        "max_st",
        "refill_lr",
        "refill_sr",
        "final_lt",
        "final_st",
        "s.existing",
        "return { 0, 0, denied_retry_ms, denied_idx }",
    ):
        assert token in multi_disk

    # Dry-run: strictly never expires or subtracts tokens on disk (strip header comments).
    dry_run_code = "\n".join(
        line for line in dry_run_disk.splitlines() if not line.lstrip().startswith("--")
    )
    assert "EXPIRE" not in dry_run_code
    assert '"lt", string.format' not in dry_run_code
    assert "cost > long_burst" in dry_run_disk
    assert "cost > short_burst" in dry_run_disk


@pytest.mark.asyncio
async def test_python_valkey_crossslot_duplicate_keys_and_overflow_exact_recurrence() -> None:
    """Verify CROSSSLOT Phase 1 uses the exact recurrence across identical, tighter-first,
    tighter-second, slower-first, partial-token, and overflow duplicate-key cases.
    """
    spec_10 = DualBucketSpec(
        long=BucketSpec(burst=10.0, refill_per_sec=1.0),
        short=BucketSpec(burst=10.0, refill_per_sec=1.0),
    )
    spec_3 = DualBucketSpec(
        long=BucketSpec(burst=3.0, refill_per_sec=1.0),
        short=BucketSpec(burst=10.0, refill_per_sec=1.0),
    )
    spec_20_fast = DualBucketSpec(
        long=BucketSpec(burst=20.0, refill_per_sec=2.0),
        short=BucketSpec(burst=20.0, refill_per_sec=2.0),
    )
    spec_20_slow = DualBucketSpec(
        long=BucketSpec(burst=20.0, refill_per_sec=0.6),
        short=BucketSpec(burst=20.0, refill_per_sec=2.0),
    )

    class _SimClusterRedis:
        def __init__(self) -> None:
            self.hashes: dict[str, tuple[float, float, int]] = {}
            self.committed: list[str] = []
            self.dry_calls: list[tuple[str, float, float, float]] = []

        async def evalsha(self, sha: str, numkeys: int, *args: Any) -> Any:
            if numkeys > 1:
                raise RuntimeError("CROSSSLOT Keys in request don't hash to the same slot")
            key = str(args[0])
            now_ms, cost, lb, lr, sb, sr = (
                int(args[1]),
                float(args[2]),
                float(args[3]),
                float(args[4]),
                float(args[5]),
                float(args[6]),
            )
            if sha == store.dry_run_script_sha:
                self.dry_calls.append((key, cost, lb, lr))
                if key in self.hashes:
                    lt0, st0, ts0 = self.hashes[key]
                    elapsed = max(0.0, (now_ms - ts0) / 1000.0)
                    lt = min(lb, lt0 + elapsed * lr) if lr > 0 and elapsed > 0 else min(lb, lt0)
                    st = min(sb, st0 + elapsed * sr) if sr > 0 and elapsed > 0 else min(sb, st0)
                else:
                    lt, st = lb, sb
                wait_l = (
                    0
                    if lt >= cost
                    else (
                        60_000
                        if (lr <= 0 or cost > lb)
                        else min(3_600_000, max(1, int(-(-(cost - lt) / lr * 1000 // 1))))
                    )
                )
                wait_s = (
                    0
                    if st >= cost
                    else (
                        60_000
                        if (sr <= 0 or cost > sb)
                        else min(3_600_000, max(1, int(-(-(cost - st) / sr * 1000 // 1))))
                    )
                )
                retry = max(wait_l, wait_s)
                if retry > 0:
                    return [0, 0, retry]
                return [1, max(0, int(lt - cost)), 0]

            # Single-key commit
            self.committed.append(key)
            if key in self.hashes:
                lt0, st0, ts0 = self.hashes[key]
                elapsed = max(0.0, (now_ms - ts0) / 1000.0)
                lt = min(lb, lt0 + elapsed * lr) if lr > 0 and elapsed > 0 else min(lb, lt0)
                st = min(sb, st0 + elapsed * sr) if sr > 0 and elapsed > 0 else min(sb, st0)
            else:
                lt, st = lb, sb
            if lt < cost or st < cost:
                return [0, 0, 1000]
            self.hashes[key] = (lt - cost, st - cost, now_ms)
            return [1, max(0, int(lt - cost)), 0]

        async def eval(self, _script: str, numkeys: int, *_args: Any) -> Any:
            if numkeys > 1:
                raise RuntimeError("CROSSSLOT")
            return [1, 1, 0]

    redis = _SimClusterRedis()
    store = ValkeyDualBucketStore(redis, daily_secret="crossslot-secret")
    key_a = store.hash_key("ip", "198.51.100.1", "page")

    # 1. Identical duplicate [A, B, A] (burst=3, cost=2): 2*2=4 > 3 denies in Phase 1 (0 commits).
    res_ident = await store.check_many(
        [
            ("ip", "198.51.100.1", "page", spec_3),
            ("net", "198.51.100.0/24", "page", spec_10),
            ("ip", "198.51.100.1", "page", spec_3),
        ],
        cost=2.0,
        now_ms=1_000,
    )
    assert res_ident is not None
    assert res_ident[0].allowed is False
    assert res_ident[0].retry_after_ms == 60_000
    assert res_ident[1] == 2
    assert redis.committed == []

    # 2. Tighter-first duplicate [(A, 3), (B, 10), (A, 10)] cost=2: max_lt=1 < 2 denies (0 commits).
    res_tf = await store.check_many(
        [
            ("ip", "198.51.100.1", "page", spec_3),
            ("net", "198.51.100.0/24", "page", spec_10),
            ("ip", "198.51.100.1", "page", spec_10),
        ],
        cost=2.0,
        now_ms=1_000,
    )
    assert res_tf is not None and res_tf[0].allowed is False and res_tf[1] == 2
    assert res_tf[0].retry_after_ms == 60_000
    assert redis.committed == []

    # 3. Tighter-second duplicate [(A, 10), (B, 10), (A, 3)] cost=2: achievable (min(3, 8) >= 2).
    res_ts = await store.check_many(
        [
            ("ip", "198.51.100.1", "page", spec_10),
            ("net", "198.51.100.0/24", "page", spec_10),
            ("ip", "198.51.100.1", "page", spec_3),
        ],
        cost=2.0,
        now_ms=1_000,
    )
    assert res_ts is not None and res_ts[0].allowed is True and res_ts[1] == -1
    assert len(redis.committed) == 3

    # 4. Partial tokens + tighter-second: A has lt=3, cost=2 -> exact retry_after_ms=1000.
    redis.hashes[key_a] = (3.0, 10.0, 2_000)
    redis.committed.clear()
    res_partial = await store.check_many(
        [
            ("ip", "198.51.100.1", "page", spec_10),
            ("ip", "198.51.100.1", "page", spec_3),
        ],
        cost=2.0,
        now_ms=2_000,
    )
    assert res_partial is not None
    assert res_partial[0].allowed is False
    assert res_partial[0].retry_after_ms == 1_000
    assert res_partial[1] == 1
    assert redis.committed == []

    # 5. Slower-first rate duplicate: A has lt=0 at ts=0, now_ms=10_000 refills at 0.6 (=6 < 10).
    redis.hashes[key_a] = (0.0, 20.0, 0)
    redis.committed.clear()
    res_slow = await store.check_many(
        [
            ("ip", "198.51.100.1", "page", spec_20_slow),
            ("net", "198.51.100.0/24", "page", spec_10),
            ("ip", "198.51.100.1", "page", spec_20_fast),
        ],
        cost=5.0,
        now_ms=10_000,
    )
    assert res_slow is not None and res_slow[0].allowed is False and res_slow[1] == 2
    assert redis.committed == []

    # 6. Duplicate cost overflow (count * 1e308 = +inf) -> immediate 60000 denial, 0 commits.
    redis.hashes.clear()
    redis.committed.clear()
    huge_spec = DualBucketSpec(
        long=BucketSpec(burst=1e308, refill_per_sec=1.0),
        short=BucketSpec(burst=1e308, refill_per_sec=1.0),
    )
    res_ovf = await store.check_many(
        [
            ("ip", "198.51.100.1", "page", huge_spec),
            ("ip", "198.51.100.1", "page", huge_spec),
        ],
        cost=1e308,
        now_ms=1_000,
    )
    assert res_ovf is not None
    assert res_ovf[0].allowed is False
    assert res_ovf[0].retry_after_ms == 60_000
    assert res_ovf[1] == 1
    assert redis.committed == []


@pytest.mark.asyncio
async def test_python_valkey_orchestration_deadlines_cooldown_and_strict_replies() -> None:
    spec = DualBucketSpec(
        long=BucketSpec(burst=10.0, refill_per_sec=1.0),
        short=BucketSpec(burst=5.0, refill_per_sec=5.0),
    )

    # 1. Negative clock + unset cooldown sentinel (-inf) must NOT false-positive cooldown.
    neg_clock = -500.0
    ok_calls = 0

    class _OkRedis:
        async def evalsha(self, *_args: Any) -> Any:
            nonlocal ok_calls
            ok_calls += 1
            return [1, 9, 0]

        async def eval(self, *_args: Any) -> Any:
            return [1, 9, 0]

    neg_store = ValkeyDualBucketStore(
        _OkRedis(),
        daily_secret="sec",
        timeout_seconds=float("nan"),
        unavailable_cooldown_seconds=float("-5.0"),
        clock=lambda: neg_clock,
    )
    assert neg_store.timeout_seconds == 0.15
    assert neg_store.unavailable_cooldown_seconds == 30.0
    assert neg_store.is_in_cooldown is False

    # Non-finite injected clock falls back cleanly without disabling cooldown.
    nan_store = ValkeyDualBucketStore(_OkRedis(), daily_secret="sec", clock=lambda: float("nan"))
    assert nan_store.is_in_cooldown is False
    nan_store._trip_cooldown()
    assert nan_store.is_in_cooldown is True

    # 2. cost <= 0 short-circuits BEFORE cooldown check with 0 Redis calls (check & check_many).
    ok_calls = 0
    neg_store._trip_cooldown()
    assert neg_store.is_in_cooldown is True
    zero_single = await neg_store.check(
        namespace="ip", subject="198.51.100.1", tier="page", spec=spec, cost=0.0
    )
    assert zero_single is not None and zero_single.allowed is True and zero_single.remaining == 10
    zero_many = await neg_store.check_many(
        [
            ("ip", "198.51.100.1", "page", spec),
            (
                "net",
                "198.51.100.0/24",
                "page",
                DualBucketSpec(
                    long=BucketSpec(burst=4.0, refill_per_sec=1.0),
                    short=BucketSpec(burst=4.0, refill_per_sec=1.0),
                ),
            ),
        ],
        cost=-2.0,
    )
    assert zero_many is not None and zero_many[0].allowed is True and zero_many[0].remaining == 4
    assert zero_many[1] == -1
    assert ok_calls == 0

    # 3. Huge int & non-finite float now_ms and non-finite/negative spec args never raise.
    seen_args: list[tuple[Any, ...]] = []

    class _RecordingRedis:
        async def evalsha(self, _sha: str, _n: int, *args: Any) -> Any:
            seen_args.append(args)
            return [1, 0, 0]

        async def eval(self, *_args: Any) -> Any:
            return [1, 0, 0]

    rec_store = ValkeyDualBucketStore(_RecordingRedis(), daily_secret="sec")
    bad_spec = DualBucketSpec(
        long=BucketSpec(burst=float("nan"), refill_per_sec=-0.0),
        short=BucketSpec(burst=float("-inf"), refill_per_sec=float("inf")),
    )
    res_huge_ts = await rec_store.check(
        namespace="ip", subject="198.51.100.2", tier="page", spec=bad_spec, now_ms=10**310
    )
    assert res_huge_ts is not None and seen_args[-1][1] == 10**310
    assert seen_args[-1][3:] == (0.0, 0.0, 0.0, 0.0)
    res_nan_ts = await rec_store.check(
        namespace="ip", subject="198.51.100.2", tier="page", spec=spec, now_ms=float("nan")
    )
    assert res_nan_ts is not None and isinstance(seen_args[-1][1], int)

    # 4. Strict malformed reply matrix (including OverflowError on float("inf"), bool, float).
    malformed_replies: list[Any] = [
        None,
        "bad",
        [1, 5],
        [True, 9, 0],
        [False, 0, 100],
        [1, True, 0],
        [1, 5, False],
        [2, 0, 0],
        [-1, 0, 0],
        [0.5, 0, 0],
        [1.9, 0, 0],
        ["yes", 0, 0],
        [1, 1.5, 0],
        [1, "1.5", 0],
        [1, float("inf"), 0],
        [1, float("-inf"), 0],
        [1, float("nan"), 0],
        [1, "Infinity", 0],
        [0, 0, float("inf")],
    ]
    for bad in malformed_replies:

        class _BadReplyRedis:
            def __init__(self, reply: Any) -> None:
                self.reply = reply

            async def evalsha(self, *_args: Any) -> Any:
                return self.reply

            async def eval(self, *_args: Any) -> Any:
                return self.reply

        s = ValkeyDualBucketStore(_BadReplyRedis(bad), daily_secret="sec")
        assert (
            await s.check(namespace="ip", subject="198.51.100.3", tier="page", spec=spec) is None
        ), f"Expected fail-open None for malformed reply {bad!r}"
        assert s.is_in_cooldown is True

    for bad_4th in (True, False, 1.5, "1.5", float("inf"), float("nan"), "bad"):

        class _BadMultiRedis:
            def __init__(self, fourth: Any) -> None:
                self.fourth = fourth

            async def evalsha(self, *_args: Any) -> Any:
                return [0, 0, 100, self.fourth]

            async def eval(self, *_args: Any) -> Any:
                return [0, 0, 100, self.fourth]

        ms = ValkeyDualBucketStore(_BadMultiRedis(bad_4th), daily_secret="sec")
        assert (
            await ms.check_many(
                [("ip", "198.51.100.3", "page", spec), ("net", "198.51.100.0/24", "page", spec)]
            )
            is None
        )
        assert ms.is_in_cooldown is True

    # 5. NOSCRIPT -> fallback eval shared-deadline timeout trips cooldown even with frozen clock.
    eval_invocations = 0

    class _NoscriptSlowEvalRedis:
        async def evalsha(self, *_args: Any) -> Any:
            await asyncio.sleep(0.03)
            raise RuntimeError("NOSCRIPT No matching script")

        async def eval(self, *_args: Any) -> Any:
            nonlocal eval_invocations
            eval_invocations += 1
            await asyncio.sleep(0.15)
            return [1, 9, 0]

    deadline_store = ValkeyDualBucketStore(
        _NoscriptSlowEvalRedis(),
        daily_secret="sec",
        timeout_seconds=0.10,
        clock=lambda: 100.0,
    )
    assert (
        await deadline_store.check(namespace="ip", subject="198.51.100.4", tier="page", spec=spec)
        is None
    )
    assert eval_invocations == 1
    assert deadline_store.is_in_cooldown is True

    # 6. CROSSSLOT Phase 1 & Phase 2 NOSCRIPT recovery + Phase 2 concurrent-race denial.
    phase2_calls: list[str] = []

    class _CrossslotNoscriptRaceRedis:
        def __init__(self) -> None:
            self.seen_shas: set[str] = set()
            self.commit_idx = 0

        async def evalsha(self, sha: str, numkeys: int, *args: Any) -> Any:
            if numkeys > 1:
                raise RuntimeError("CROSSSLOT")
            if sha not in self.seen_shas:
                raise RuntimeError("NOSCRIPT")
            return await self._exec(sha, str(args[0]))

        async def eval(self, script: str, numkeys: int, *args: Any) -> Any:
            if numkeys > 1:
                raise RuntimeError("CROSSSLOT")
            sha = hashlib.sha1(script.encode("utf-8")).hexdigest()
            self.seen_shas.add(sha)
            return await self._exec(sha, str(args[0]))

        async def _exec(self, sha: str, key: str) -> Any:
            if sha == race_store.dry_run_script_sha:
                return [1, 9, 0]
            phase2_calls.append(key)
            idx = self.commit_idx
            self.commit_idx += 1
            if idx == 1:
                return [0, 0, 2500]
            return [1, 9, 0]

    race_store = ValkeyDualBucketStore(_CrossslotNoscriptRaceRedis(), daily_secret="sec")
    race_res = await race_store.check_many(
        [
            ("ip", "198.51.100.5", "page", spec),
            ("net", "198.51.100.0/24", "page", spec),
            ("asn", "64512", "page", spec),
        ],
        now_ms=1_000,
    )
    assert race_res is not None
    assert race_res[0].allowed is False
    assert race_res[0].retry_after_ms == 2500
    assert race_res[1] == 1
    assert race_store.is_in_cooldown is False
    assert len(phase2_calls) == 2  # stopped after index 1 denied; never committed index 2

    # 7. CROSSSLOT Phase 1 error (0 Phase 2 commits), Phase 2 error, and shared deadline.
    p1_commits = 0

    class _CrossslotP1ErrRedis:
        async def evalsha(self, sha: str, numkeys: int, *_args: Any) -> Any:
            nonlocal p1_commits
            if numkeys > 1:
                raise RuntimeError("CROSSSLOT")
            if sha == p1_err_store.dry_run_script_sha:
                raise RuntimeError("p1_down")
            p1_commits += 1
            return [1, 9, 0]

        async def eval(self, *_args: Any) -> Any:
            return [1, 9, 0]

    p1_err_store = ValkeyDualBucketStore(_CrossslotP1ErrRedis(), daily_secret="sec")
    assert (
        await p1_err_store.check_many(
            [("ip", "198.51.100.6", "page", spec), ("net", "198.51.100.0/24", "page", spec)]
        )
        is None
    )
    assert p1_err_store.is_in_cooldown is True
    assert p1_commits == 0

    p2_hits = 0

    class _CrossslotP2ErrRedis:
        async def evalsha(self, sha: str, numkeys: int, *_args: Any) -> Any:
            nonlocal p2_hits
            if numkeys > 1:
                raise RuntimeError("CROSSSLOT")
            if sha == p2_err_store.dry_run_script_sha:
                return [1, 9, 0]
            p2_hits += 1
            if p2_hits == 2:
                raise RuntimeError("p2_down")
            return [1, 9, 0]

        async def eval(self, *_args: Any) -> Any:
            return [1, 9, 0]

    p2_err_store = ValkeyDualBucketStore(_CrossslotP2ErrRedis(), daily_secret="sec")
    assert (
        await p2_err_store.check_many(
            [("ip", "198.51.100.7", "page", spec), ("net", "198.51.100.0/24", "page", spec)]
        )
        is None
    )
    assert p2_err_store.is_in_cooldown is True

    cs_deadline_steps = 0

    class _CrossslotSlowDeadlineRedis:
        async def evalsha(self, _sha: str, numkeys: int, *_args: Any) -> Any:
            nonlocal cs_deadline_steps
            if numkeys > 1:
                raise RuntimeError("CROSSSLOT")
            cs_deadline_steps += 1
            await asyncio.sleep(0.045)
            return [1, 9, 0]

        async def eval(self, *_args: Any) -> Any:
            return [1, 9, 0]

    cs_deadline_store = ValkeyDualBucketStore(
        _CrossslotSlowDeadlineRedis(),
        daily_secret="sec",
        timeout_seconds=0.10,
        clock=lambda: 100.0,
    )
    assert (
        await cs_deadline_store.check_many(
            [
                ("ip", "198.51.100.8", "page", spec),
                ("net", "198.51.100.0/24", "page", spec),
                ("asn", "64512", "page", spec),
            ]
        )
        is None
    )
    assert 2 <= cs_deadline_steps < 6  # shared 100ms budget exhausted before all 6 steps
    assert cs_deadline_store.is_in_cooldown is True
