"""Live Valkey / Redis Lua 5.1 integration tests (zero third-party client dependencies).

Set ``UNDERHOOK_TEST_VALKEY_URL=127.0.0.1:6379`` to run against a live Valkey 8.1+ instance.
When unset, the module skips cleanly so offline / zero-Docker unit runs stay fast.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
from pathlib import Path
from typing import Any

import pytest

from underhook.valkey import (
    BucketSpec,
    DualBucketSpec,
    ValkeyDualBucketStore,
    load_dual_token_bucket_dry_run_lua,
    load_dual_token_bucket_lua,
    load_dual_token_bucket_multi_lua,
)

VALKEY_ADDR = os.environ.get("UNDERHOOK_TEST_VALKEY_URL", "").strip()
pytestmark = pytest.mark.skipif(
    not VALKEY_ADDR,
    reason="Set UNDERHOOK_TEST_VALKEY_URL=host:port to run live Valkey Lua 5.1 tests",
)

LUA_DIR = Path(__file__).resolve().parents[2] / "lua"


def _parse_host_port(addr: str) -> tuple[str, int]:
    cleaned = addr.removeprefix("redis://").removeprefix("valkey://")
    if ":" not in cleaned:
        return (cleaned or "127.0.0.1", 6379)
    host, _, port_str = cleaned.rpartition(":")
    return (host or "127.0.0.1", int(port_str or "6379"))


class _RespError(RuntimeError):
    pass


class _AsyncResp2Client:
    """Minimal zero-dependency async RESP2 TCP client with exact UTF-8 byte-length framing."""

    def __init__(self, host: str, port: int) -> None:
        self._host = host
        self._port = port
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._lock = asyncio.Lock()

    async def connect(self) -> None:
        self._reader, self._writer = await asyncio.open_connection(self._host, self._port)

    async def close(self) -> None:
        if self._writer is not None:
            self._writer.close()
            await self._writer.wait_closed()
            self._writer = None
            self._reader = None

    async def cmd(self, *parts: Any) -> Any:
        async with self._lock:
            assert self._reader is not None and self._writer is not None
            chunks = [f"*{len(parts)}\r\n".encode("ascii")]
            for p in parts:
                raw = p if isinstance(p, bytes) else str(p).encode("utf-8")
                chunks.append(f"${len(raw)}\r\n".encode("ascii"))
                chunks.append(raw)
                chunks.append(b"\r\n")
            self._writer.write(b"".join(chunks))
            await self._writer.drain()
            return await self._read_reply(self._reader)

    async def _read_reply(self, reader: asyncio.StreamReader) -> Any:
        line = await reader.readuntil(b"\r\n")
        prefix = line[:1]
        payload = line[1:-2]
        if prefix == b"+":
            return payload.decode("utf-8")
        if prefix == b"-":
            raise _RespError(payload.decode("utf-8", errors="replace"))
        if prefix == b":":
            return int(payload)
        if prefix == b"$":
            length = int(payload)
            if length == -1:
                return None
            data = await reader.readexactly(length)
            crlf = await reader.readexactly(2)
            assert crlf == b"\r\n"
            return data.decode("utf-8")
        if prefix == b"*":
            count = int(payload)
            if count == -1:
                return None
            return [await self._read_reply(reader) for _ in range(count)]
        raise RuntimeError(f"Unexpected RESP2 prefix: {prefix!r}")

    async def evalsha(self, sha: str, numkeys: int, *args: Any) -> Any:
        return await self.cmd("EVALSHA", sha, numkeys, *args)

    async def eval(self, script: str, numkeys: int, *args: Any) -> Any:
        return await self.cmd("EVAL", script, numkeys, *args)


def _cmdstat_calls(info_text: str, cmd_name: str) -> int:
    m = re.search(rf"^cmdstat_{re.escape(cmd_name)}:calls=(\d+),", info_text, flags=re.MULTILINE)
    return int(m.group(1)) if m else 0


@pytest.mark.asyncio
async def test_live_valkey_lua_51_parity_zero_writes_math_and_crossslot() -> None:
    host, port = _parse_host_port(VALKEY_ADDR)
    client = _AsyncResp2Client(host, port)
    await client.connect()
    try:
        assert await client.cmd("PING") == "PONG"
        await client.cmd("FLUSHDB")
        await client.cmd("SCRIPT", "FLUSH")

        single_lua = load_dual_token_bucket_lua()
        multi_lua = load_dual_token_bucket_multi_lua()
        dry_run_lua = load_dual_token_bucket_dry_run_lua()

        # 1. SCRIPT LOAD SHA-1 matches Python hashlib.sha1 and raw disk files verbatim.
        for filename, loaded in (
            ("dual_token_bucket.lua", single_lua),
            ("dual_token_bucket_multi.lua", multi_lua),
            ("dual_token_bucket_dry_run.lua", dry_run_lua),
        ):
            disk = (LUA_DIR / filename).read_text(encoding="utf-8")
            assert loaded == disk
            valkey_sha = await client.cmd("SCRIPT", "LOAD", loaded)
            assert valkey_sha == hashlib.sha1(disk.encode("utf-8")).hexdigest()

        # 2. Cold EVALSHA after SCRIPT FLUSH triggers real Valkey NOSCRIPT -> EVAL -> warm EVALSHA
        #    for both check() and check_many() through ValkeyDualBucketStore (0 cooldown trips).
        await client.cmd("SCRIPT", "FLUSH")
        await client.cmd("CONFIG", "RESETSTAT")
        spec = DualBucketSpec(
            long=BucketSpec(burst=5.0, refill_per_sec=1.0),
            short=BucketSpec(burst=5.0, refill_per_sec=5.0),
        )
        store = ValkeyDualBucketStore(
            client, daily_secret="live-valkey-secret", timeout_seconds=1.0
        )

        b_s1 = await client.cmd("INFO", "commandstats")
        first_single = await store.check(
            namespace="ip", subject="198.51.100.1", tier="page", spec=spec, now_ms=10_000
        )
        a_s1 = await client.cmd("INFO", "commandstats")
        assert (
            first_single is not None
            and first_single.allowed is True
            and first_single.remaining == 4
        )
        assert store.is_in_cooldown is False
        assert _cmdstat_calls(a_s1, "eval") - _cmdstat_calls(b_s1, "eval") == 1

        second_single = await store.check(
            namespace="ip", subject="198.51.100.1", tier="page", spec=spec, now_ms=10_000
        )
        a_s2 = await client.cmd("INFO", "commandstats")
        assert (
            second_single is not None
            and second_single.allowed is True
            and second_single.remaining == 3
        )
        assert _cmdstat_calls(a_s2, "eval") - _cmdstat_calls(a_s1, "eval") == 0
        assert _cmdstat_calls(a_s2, "evalsha") - _cmdstat_calls(a_s1, "evalsha") == 1

        b_m1 = await client.cmd("INFO", "commandstats")
        first_many = await store.check_many(
            [
                ("ip", "198.51.100.2", "page", spec),
                ("net", "198.51.100.0/24", "page", spec),
            ],
            now_ms=10_000,
        )
        a_m1 = await client.cmd("INFO", "commandstats")
        assert first_many is not None and first_many[0].allowed is True and first_many[1] == -1
        assert store.is_in_cooldown is False
        assert _cmdstat_calls(a_m1, "eval") - _cmdstat_calls(b_m1, "eval") == 1

        second_many = await store.check_many(
            [
                ("ip", "198.51.100.2", "page", spec),
                ("net", "198.51.100.0/24", "page", spec),
            ],
            now_ms=10_000,
        )
        a_m2 = await client.cmd("INFO", "commandstats")
        assert (
            second_many is not None
            and second_many[0].allowed is True
            and second_many[0].remaining == 3
        )
        assert _cmdstat_calls(a_m2, "eval") - _cmdstat_calls(a_m1, "eval") == 0
        assert _cmdstat_calls(a_m2, "evalsha") - _cmdstat_calls(a_m1, "evalsha") == 1

        # 3. Positive control + 0 HSET / 0 EXPIRE on 50 consecutive denied calls.
        await client.cmd("CONFIG", "RESETSTAT")
        k_deny = "uh:test:py:deny_writes"
        before_allow = await client.cmd("INFO", "commandstats")
        res_allow = await client.evalsha(store.script_sha, 1, k_deny, 100_000, 1, 1, 0.1, 1, 0.1)
        assert res_allow == [1, 0, 0]
        after_allow = await client.cmd("INFO", "commandstats")
        assert _cmdstat_calls(after_allow, "hset") - _cmdstat_calls(before_allow, "hset") == 1
        assert _cmdstat_calls(after_allow, "expire") - _cmdstat_calls(before_allow, "expire") == 1

        for i in range(50):
            denied = await client.evalsha(
                store.script_sha, 1, k_deny, 100_000 + i, 1, 1, 0.1, 1, 0.1
            )
            assert denied[0] == 0 and denied[1] == 0 and denied[2] > 0
        after_denies = await client.cmd("INFO", "commandstats")
        assert _cmdstat_calls(after_denies, "hset") - _cmdstat_calls(after_allow, "hset") == 0
        assert _cmdstat_calls(after_denies, "expire") - _cmdstat_calls(after_allow, "expire") == 0

        # 4. Zero garbage key allocation on cost > burst and burst == 0.
        k_impossible = "uh:test:py:impossible"
        k_zero_burst = "uh:test:py:zero_burst"
        before_imp = await client.cmd("INFO", "commandstats")
        assert await client.evalsha(
            store.script_sha, 1, k_impossible, 100_000, 50, 10, 1, 10, 1
        ) == [0, 0, 60_000]
        assert await client.evalsha(store.script_sha, 1, k_zero_burst, 100_000, 1, 0, 1, 10, 1) == [
            0,
            0,
            60_000,
        ]
        after_imp = await client.cmd("INFO", "commandstats")
        assert await client.cmd("EXISTS", k_impossible) == 0
        assert await client.cmd("EXISTS", k_zero_burst) == 0
        assert _cmdstat_calls(after_imp, "hset") - _cmdstat_calls(before_imp, "hset") == 0
        assert _cmdstat_calls(after_imp, "expire") - _cmdstat_calls(before_imp, "expire") == 0

        # 5. Zero fractional refill starvation (fails on unpatched script at t = 3_598_000 ms).
        k_slow = "uh:test:py:slow_bucket"
        assert await client.evalsha(store.script_sha, 1, k_slow, 0, 1, 1, 0.000278, 1, 1) == [
            1,
            0,
            0,
        ]
        before_poll = await client.cmd("INFO", "commandstats")
        for ms in range(1, 1001):
            d = await client.evalsha(store.script_sha, 1, k_slow, ms, 1, 1, 0.000278, 1, 1)
            assert d[0] == 0
        after_poll = await client.cmd("INFO", "commandstats")
        assert _cmdstat_calls(after_poll, "hset") - _cmdstat_calls(before_poll, "hset") == 0
        # Fixed: 3598s * 0.000278 = 1.000244 >= 1.0 -> allowed.
        # Unpatched (ts=1000): 3597s * 0.000278 = 0.999966 < 1.0 -> denied.
        assert await client.evalsha(
            store.script_sha, 1, k_slow, 3_598_000, 1, 1, 0.000278, 1, 1
        ) == [1, 0, 0]

        # 6. Future-clock skew boundary: <=60s no write, >60s heals ts, corrupt hash 0 writes.
        k_jitter = "uh:test:py:jitter"
        await client.cmd(
            "HSET", k_jitter, "lt", "0.000000", "st", "0.000000", "ts", "1797000030000"
        )
        await client.cmd("EXPIRE", k_jitter, 300)
        before_jit = await client.cmd("INFO", "commandstats")
        assert (
            await client.evalsha(store.script_sha, 1, k_jitter, 1_797_000_000_000, 1, 5, 1, 5, 1)
        )[0] == 0
        after_jit = await client.cmd("INFO", "commandstats")
        assert _cmdstat_calls(after_jit, "hset") - _cmdstat_calls(before_jit, "hset") == 0

        k_future = "uh:test:py:future"
        await client.cmd(
            "HSET", k_future, "lt", "0.250000", "st", "0.250000", "ts", "1797000120000"
        )
        await client.cmd("EXPIRE", k_future, 300)
        before_fut = await client.cmd("INFO", "commandstats")
        # Pass float timestamp to prove exact integer formatting (no .0 or scientific notation).
        assert (
            await client.evalsha(store.script_sha, 1, k_future, "1797000000123.75", 1, 5, 1, 5, 1)
        )[0] == 0
        after_fut = await client.cmd("INFO", "commandstats")
        assert _cmdstat_calls(after_fut, "hset") - _cmdstat_calls(before_fut, "hset") == 1
        assert _cmdstat_calls(after_fut, "expire") - _cmdstat_calls(before_fut, "expire") == 0
        assert await client.cmd("HGET", k_future, "ts") == "1797000000123"
        assert await client.cmd("HGET", k_future, "lt") == "0.250000"
        assert await client.cmd("HGET", k_future, "st") == "0.250000"
        assert int(await client.cmd("PTTL", k_future)) > 0
        # After 1s elapsed, refills from 0.25 -> 1.25 and allows.
        assert (
            await client.evalsha(store.script_sha, 1, k_future, 1_797_000_001_123, 1, 5, 1, 5, 1)
        ) == [1, 0, 0]

        corrupt_cases = [
            ("lt", "nan", "st", "1", "ts", "100"),
            ("lt", "-5", "st", "1", "ts", "100"),
            ("lt", "1"),
        ]
        for idx, fields in enumerate(corrupt_cases):
            kc = f"uh:test:py:corrupt:{idx}"
            await client.cmd("HSET", kc, *fields)
            b_c = await client.cmd("INFO", "commandstats")
            assert await client.evalsha(store.script_sha, 1, kc, 1_000, 50, 10, 1, 10, 1) == [
                0,
                0,
                60_000,
            ]
            a_c = await client.cmd("INFO", "commandstats")
            assert _cmdstat_calls(a_c, "hset") - _cmdstat_calls(b_c, "hset") == 0
            assert _cmdstat_calls(a_c, "expire") - _cmdstat_calls(b_c, "expire") == 0

        # 7. Lua 5.1 math hardening: exact drain ("0.000000"), (+inf)*0.0 no-NaN, 1e20 MAX_SAFE_REM,
        #    multi-key duplicate specs & dry-run zero-EXPIRE.
        k_drain = "uh:test:py:drain"
        assert await client.evalsha(store.script_sha, 1, k_drain, "-0", 1, 1, 1, 1, 1) == [1, 0, 0]
        assert await client.cmd("HGET", k_drain, "lt") == "0.000000"
        assert await client.cmd("HGET", k_drain, "ts") == "0"

        k_ovf = "uh:test:py:elapsed_ovf"
        await client.cmd("HSET", k_ovf, "lt", "0.000000", "st", "0.000000", "ts", "-1e308")
        assert await client.evalsha(store.script_sha, 1, k_ovf, "1e308", 1, 10, 0, 10, 0) == [
            0,
            0,
            60_000,
        ]

        k_huge = "uh:test:py:huge_burst"
        huge_res = await client.evalsha(store.script_sha, 1, k_huge, 1_000, 1, "1e20", 1, "1e20", 1)
        assert huge_res == [1, 9_007_199_254_740_991, 0]

        # Multi-key: n==0, cost<=0, bucket-2 zero-leak, duplicates, 0-rate first, final-token TTL.
        assert await client.evalsha(store.multi_script_sha, 0, 1_000, 1) == [1, 0, 0, 0]
        k_m0 = "uh:test:py:m_zero_cost"
        assert await client.evalsha(store.multi_script_sha, 1, k_m0, 1_000, 0, 7, 1, 7, 1) == [
            1,
            7,
            0,
            0,
        ]
        assert await client.cmd("EXISTS", k_m0) == 0

        # Bucket 2 denies -> bucket 1 untouched, 0 writes.
        k_b1, k_b2 = "uh:test:py:b1", "uh:test:py:b2"
        await client.cmd("HSET", k_b1, "lt", "5.000000", "st", "5.000000", "ts", "1000")
        await client.cmd("HSET", k_b2, "lt", "0.000000", "st", "0.000000", "ts", "1000")
        b_m = await client.cmd("INFO", "commandstats")
        assert (
            await client.evalsha(
                store.multi_script_sha, 2, k_b1, k_b2, 1_000, 1, 10, 1, 10, 1, 10, 1, 10, 1
            )
        ) == [0, 0, 1_000, 2]
        a_m = await client.cmd("INFO", "commandstats")
        assert await client.cmd("HGET", k_b1, "lt") == "5.000000"
        assert _cmdstat_calls(a_m, "hset") - _cmdstat_calls(b_m, "hset") == 0

        # Duplicate key with 0-rate first spec + fast second spec returns 60000 (no retry-spin!).
        k_spin = "uh:test:py:dup_spin"
        await client.cmd("HSET", k_spin, "lt", "6.000000", "st", "10.000000", "ts", "1000")
        assert (
            await client.evalsha(
                store.multi_script_sha, 2, k_spin, k_spin, 1_000, 5, 10, 0, 10, 10, 10, 10, 10, 10
            )
        ) == [0, 0, 60_000, 2]

        # Duplicate key slow-then-fast TTL uses final committed tokens (5 -> 100 at 0.01 => 9505s).
        k_ttl = "uh:test:py:dup_ttl"
        assert (
            await client.evalsha(
                store.multi_script_sha,
                2,
                k_ttl,
                k_ttl,
                1_000,
                5,
                100,
                0.01,
                100,
                10,
                10,
                10,
                10,
                10,
            )
        ) == [1, 5, 0, 0]
        assert await client.cmd("HGET", k_ttl, "lt") == "5.000000"
        ttl_sec = int(await client.cmd("TTL", k_ttl))
        assert ttl_sec > 9_000

        # Duplicate key future-ts heal on denial executes at most 1 HSET.
        k_mheal = "uh:test:py:mheal"
        await client.cmd("HSET", k_mheal, "lt", "0.000000", "st", "0.000000", "ts", "200000")
        b_mh = await client.cmd("INFO", "commandstats")
        assert (
            await client.evalsha(
                store.multi_script_sha, 2, k_mheal, k_mheal, 1_000, 1, 5, 1, 5, 1, 5, 1, 5, 1
            )
        )[0] == 0
        a_mh = await client.cmd("INFO", "commandstats")
        assert _cmdstat_calls(a_mh, "hset") - _cmdstat_calls(b_mh, "hset") == 1
        assert await client.cmd("HGET", k_mheal, "ts") == "1000"

        # Dry-run: never expires, heals >60s future ts on both allow and deny.
        await client.cmd("SCRIPT", "LOAD", dry_run_lua)
        k_dr = "uh:test:py:dry_heal_allow"
        await client.cmd("HSET", k_dr, "lt", "5.000000", "st", "5.000000", "ts", "200000")
        b_dr = await client.cmd("INFO", "commandstats")
        assert await client.evalsha(store.dry_run_script_sha, 1, k_dr, 1_000, 1, 5, 1, 5, 1) == [
            1,
            4,
            0,
        ]
        a_dr = await client.cmd("INFO", "commandstats")
        assert _cmdstat_calls(a_dr, "expire") - _cmdstat_calls(b_dr, "expire") == 0
        assert await client.cmd("HGET", k_dr, "lt") == "5.000000"
        assert await client.cmd("HGET", k_dr, "ts") == "1000"

        k_dr_deny = "uh:test:py:dry_heal_deny"
        await client.cmd("HSET", k_dr_deny, "lt", "0.000000", "st", "0.000000", "ts", "200000")
        b_drd = await client.cmd("INFO", "commandstats")
        assert (
            await client.evalsha(store.dry_run_script_sha, 1, k_dr_deny, 1_000, 1, 5, 1, 5, 1)
        ) == [0, 0, 1_000]
        a_drd = await client.cmd("INFO", "commandstats")
        assert _cmdstat_calls(a_drd, "expire") - _cmdstat_calls(b_drd, "expire") == 0
        assert await client.cmd("HGET", k_dr_deny, "ts") == "1000"

        # 8. End-to-end CROSSSLOT wrapper parity vs atomic check_many on real Valkey 8.1!
        class _CrossSlotWrapper:
            async def evalsha(self, sha: str, numkeys: int, *args: Any) -> Any:
                if numkeys > 1:
                    raise _RespError("CROSSSLOT Keys in request don't hash to the same slot")
                return await client.evalsha(sha, numkeys, *args)

            async def eval(self, script: str, numkeys: int, *args: Any) -> Any:
                if numkeys > 1:
                    raise _RespError("CROSSSLOT Keys in request don't hash to the same slot")
                return await client.eval(script, numkeys, *args)

        atomic_store = ValkeyDualBucketStore(
            client, daily_secret="parity-atomic", timeout_seconds=1.0
        )
        cs_store = ValkeyDualBucketStore(
            _CrossSlotWrapper(), daily_secret="parity-crossslot", timeout_seconds=1.0
        )
        s10 = DualBucketSpec(
            long=BucketSpec(burst=10.0, refill_per_sec=1.0),
            short=BucketSpec(burst=10.0, refill_per_sec=1.0),
        )
        s3 = DualBucketSpec(
            long=BucketSpec(burst=3.0, refill_per_sec=1.0),
            short=BucketSpec(burst=10.0, refill_per_sec=1.0),
        )

        # (a) Non-duplicate bucket-2 denial [A, B] zero-leak parity: A has tokens, B exhausted.
        for st in (atomic_store, cs_store):
            ka = st.hash_key("ip", "198.51.100.9", "page")
            kb = st.hash_key("net", "198.51.100.9/24", "page")
            await client.cmd("HSET", ka, "lt", "5.000000", "st", "5.000000", "ts", "5000")
            await client.cmd("HSET", kb, "lt", "0.000000", "st", "0.000000", "ts", "5000")
        checks_b2 = [
            ("ip", "198.51.100.9", "page", s10),
            ("net", "198.51.100.9/24", "page", s10),
        ]
        r_b2_a = await atomic_store.check_many(checks_b2, cost=1.0, now_ms=5_000)
        r_b2_c = await cs_store.check_many(checks_b2, cost=1.0, now_ms=5_000)
        assert r_b2_a == r_b2_c and r_b2_c is not None
        assert r_b2_c[0].allowed is False and r_b2_c[1] == 1
        assert await client.cmd("HGET", cs_store.hash_key("ip", "198.51.100.9", "page"), "lt") == (
            "5.000000"
        )

        # (b) Duplicate identical [A, B, A] burst=3 cost=2 -> both deny 60000 at idx 2, B untouched.
        checks_ident = [
            ("ip", "198.51.100.10", "page", s3),
            ("net", "198.51.100.0/24", "page", s10),
            ("ip", "198.51.100.10", "page", s3),
        ]
        assert await atomic_store.check_many(checks_ident, cost=2.0, now_ms=5_000) == (
            await cs_store.check_many(checks_ident, cost=2.0, now_ms=5_000)
        )
        assert await client.cmd("EXISTS", cs_store.hash_key("net", "198.51.100.0/24", "page")) == 0

        # (b) Tighter-first [(A, 3), (A, 10)] cost=2 -> both deny 60000 at idx 1.
        checks_tf = [("ip", "198.51.100.11", "page", s3), ("ip", "198.51.100.11", "page", s10)]
        r_tf_a = await atomic_store.check_many(checks_tf, cost=2.0, now_ms=5_000)
        r_tf_c = await cs_store.check_many(checks_tf, cost=2.0, now_ms=5_000)
        assert r_tf_a == r_tf_c and r_tf_c is not None and r_tf_c[0].allowed is False

        # (c) Tighter-second [(A, 10), (A, 3)] cost=2 -> both ALLOW!
        checks_ts = [("ip", "198.51.100.12", "page", s10), ("ip", "198.51.100.12", "page", s3)]
        r_ts_a = await atomic_store.check_many(checks_ts, cost=2.0, now_ms=5_000)
        r_ts_c = await cs_store.check_many(checks_ts, cost=2.0, now_ms=5_000)
        assert r_ts_a == r_ts_c and r_ts_c is not None and r_ts_c[0].allowed is True

        # (d) Partial-token tighter-second: lt=3 -> both return denied idx=1, retry_after_ms=1000!
        for st in (atomic_store, cs_store):
            ka = st.hash_key("ip", "198.51.100.13", "page")
            await client.cmd("HSET", ka, "lt", "3.000000", "st", "10.000000", "ts", "6000")
        checks_p = [("ip", "198.51.100.13", "page", s10), ("ip", "198.51.100.13", "page", s3)]
        r_p_a = await atomic_store.check_many(checks_p, cost=2.0, now_ms=6_000)
        r_p_c = await cs_store.check_many(checks_p, cost=2.0, now_ms=6_000)
        assert r_p_a == r_p_c and r_p_c is not None
        assert r_p_c[0].allowed is False and r_p_c[0].retry_after_ms == 1_000 and r_p_c[1] == 1
    finally:
        await client.close()
