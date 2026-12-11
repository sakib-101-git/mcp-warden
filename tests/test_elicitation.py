import asyncio

from warden.elicitation import ElicitationGate
from warden.verdicts import Verdict


async def test_approve_and_deny():
    gate = ElicitationGate()
    p = gate.create(server="fs", tool="write_file", agent="a", arguments={"path": "/w/x"})
    assert gate.pending_list()[0]["id"] == p.id
    waiter = asyncio.create_task(gate.wait(p.id))
    await asyncio.sleep(0)
    assert gate.resolve(p.id, True, "test")
    d = await waiter
    assert d.verdict is Verdict.ALLOWED and "approved" in d.reason
    assert gate.pending_list() == []

    p2 = gate.create(server="fs", tool="write_file", agent="a")
    waiter = asyncio.create_task(gate.wait(p2.id))
    await asyncio.sleep(0)
    gate.resolve(p2.id, False, "test")
    assert (await waiter).verdict is Verdict.BLOCKED


async def test_resolve_is_idempotent_and_unknown_ids_are_refused():
    gate = ElicitationGate()
    p = gate.create(server="s", tool="t", agent="a")
    assert gate.resolve(p.id, False)
    assert not gate.resolve(p.id, True)  # the loser of a race cannot flip it
    assert not gate.resolve("nope", True)
    assert (await gate.wait(p.id)).verdict is Verdict.BLOCKED


async def test_timeout_fails_closed():
    gate = ElicitationGate(default_timeout=0.05)
    p = gate.create(server="s", tool="t", agent="a")
    d = await gate.wait(p.id)
    assert d.verdict is Verdict.BLOCKED and "failing closed" in d.reason
    assert not gate.resolve(p.id, True)  # too late
    assert (await gate.wait("missing")).verdict is Verdict.BLOCKED
