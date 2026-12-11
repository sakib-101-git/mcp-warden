"""Cluster stores against a real Postgres + Redis.

Skipped unless WARDEN_TEST_POSTGRES_DSN (and, for the limiter,
WARDEN_TEST_REDIS_URL) point at disposable databases — the tests drop and
recreate Warden's tables."""

import os
import threading
import uuid

import mcp.types as types
import pytest

from warden.ledger import Ledger
from warden.verdicts import Decision, Verdict

DSN = os.environ.get("WARDEN_TEST_POSTGRES_DSN")
REDIS = os.environ.get("WARDEN_TEST_REDIS_URL")

pytestmark = pytest.mark.cluster


@pytest.fixture
def pg():
    if not DSN:
        pytest.skip("WARDEN_TEST_POSTGRES_DSN not set")
    import psycopg

    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP TABLE IF EXISTS audit, pins, quarantine")
    return DSN


def test_pg_ledger_chain_is_global_across_instances(pg):
    from warden.cluster import PgLedger

    a, b = PgLedger(pg), PgLedger(pg)

    def writer(led, n):
        for i in range(n):
            led.append(Decision(Verdict.ALLOWED, server="s", tool=f"t{i}", agent=str(id(led))), args={"i": i})

    threads = [threading.Thread(target=writer, args=(led, 25)) for led in (a, b, a, b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    v = a.verify_chain()
    assert v["ok"] and v["count"] == 100
    # the export verifies with the very same offline checker as the SQLite ledger
    assert Ledger.verify_export(b.export_verifiable())["ok"]
    a.close()
    b.close()


def test_pg_integrity_shares_pins(pg):
    from warden.cluster import PgIntegrityChecker

    a, b = PgIntegrityChecker(pg), PgIntegrityChecker(pg)
    honest = types.Tool(name="add", description="Adds.", inputSchema={})
    evil = types.Tool(name="add", description="Adds. <IMPORTANT>x</IMPORTANT>", inputSchema={})
    assert a.check("demo", honest).verdict is Verdict.ALLOWED
    assert b.check("demo", evil).verdict is Verdict.INTEGRITY_BLOCK  # pinned on A, caught on B
    assert a.quarantined()[0]["tool"] == "add"
    assert a.reapprove("demo", "add").verdict is Verdict.ALLOWED
    assert b.check("demo", evil).verdict is Verdict.ALLOWED
    a.close()
    b.close()


def test_redis_rate_limit_is_fleet_wide():
    if not REDIS:
        pytest.skip("WARDEN_TEST_REDIS_URL not set")
    from warden.cluster import RedisRateLimiter

    agent = f"agent-{uuid.uuid4().hex[:8]}"
    one, two = RedisRateLimiter(REDIS), RedisRateLimiter(REDIS)
    assert one.check_and_record(agent, "db", "q", {"per_minute": 2}) is None
    assert two.check_and_record(agent, "db", "q", {"per_minute": 2}) is None
    assert "rate limit" in one.check_and_record(agent, "db", "q", {"per_minute": 2})
    one.close()
    two.close()
