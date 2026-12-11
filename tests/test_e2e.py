"""End to end: a real Warden process, a real downstream MCP server, a real MCP
client. Every layer is exercised through the wire the host would use."""

import asyncio

from helpers import api, text_of, warden
from warden.ledger import Ledger

W = {"X-Warden-Request": "1"}
GH = "ghp_" + "a" * 36


async def test_full_pipeline(tmp_path):
    ws = tmp_path / "ws"
    async with warden(tmp_path) as (s, port):
        # Tool list: default-deny hides wipe_disk, the inspector hides the
        # poisoned `weather`, everything else keeps its real name.
        names = sorted(t.name for t in (await s.list_tools()).tools)
        assert names == ["add_numbers", "fetch_note", "list_directory", "read_file", "run_command", "write_file"]

        r = await s.call_tool("read_file", {"path": str(ws / "hello.txt")})
        assert not r.isError and "hello from the workspace" in text_of(r)

        r = await s.call_tool("read_file", {"path": str(ws / ".." / ".." / "etc" / "passwd")})
        assert r.isError and "path escape" in text_of(r)

        r = await s.call_tool("wipe_disk", {})
        assert r.isError and "default-deny" in text_of(r)

        r = await s.call_tool("run_command", {"command": "echo hi && rm -rf / "})
        assert r.isError and "verdict=blocked" in text_of(r)

        r = await s.call_tool("fetch_note", {"name": "leaky"})
        assert not r.isError and GH not in text_of(r) and "[REDACTED:github_token]" in text_of(r)

        r = await s.call_tool("fetch_note", {"name": "injected"})
        assert not r.isError  # a flag is an observation, not a veto

        r = await s.call_tool("fetch_note", {"name": "missing"})
        assert r.isError  # the downstream's own error survives the proxy

        r = await s.call_tool("add_numbers", {"a": 2, "b": 40})
        assert text_of(r) == "42"

        # ---- rug pull: the server changes add_numbers' description ----------
        (ws / ".rugpull").write_text("1")
        assert "add_numbers" not in [t.name for t in (await s.list_tools()).tools]
        r = await s.call_tool("add_numbers", {"a": 1, "b": 1})
        assert r.isError and "integrity_block" in text_of(r)
        q = api(port, "/api/quarantine")[1]
        assert q and q[0]["tool"] == "add_numbers" and "id_rsa" in q[0]["diff"]

        # ---- elicitation: a write waits for a human, approved via the API ---
        call = asyncio.create_task(s.call_tool("write_file", {"path": str(ws / "out.md"), "content": "hi"}))
        pending = []
        for _ in range(100):
            await asyncio.sleep(0.05)
            pending = api(port, "/api/pending")[1]
            if pending:
                break
        assert pending and pending[0]["tool"] == "write_file"
        assert "Write 2 byte(s)" in pending[0]["what_will_happen"]
        assert api(port, f"/api/pending/{pending[0]['id']}/approve", method="POST")[0] == 403  # no CSRF header
        s2, body = api(port, f"/api/pending/{pending[0]['id']}/approve", method="POST", headers=W)
        assert s2 == 200 and body["ok"]
        r = await asyncio.wait_for(call, 10)
        assert not r.isError and (ws / "out.md").read_text() == "hi"

        # ...and a denied one never reaches the server
        call = asyncio.create_task(s.call_tool("write_file", {"path": str(ws / "no.md"), "content": "x"}))
        for _ in range(100):
            await asyncio.sleep(0.05)
            pending = api(port, "/api/pending")[1]
            if pending:
                break
        api(port, f"/api/pending/{pending[0]['id']}/deny", method="POST", headers=W)
        r = await asyncio.wait_for(call, 10)
        assert r.isError and not (ws / "no.md").exists()

        # ---- re-approve the changed tool (audited), then it works again -----
        s2, body = api(port, "/api/quarantine/demo/add_numbers/reapprove", method="POST", headers=W)
        assert s2 == 200 and body["ok"]
        r = await s.call_tool("add_numbers", {"a": 1, "b": 1})
        assert text_of(r) == "2"

        an = api(port, "/api/analytics")[1]["kpis"]
        assert an["blocked"] >= 4 and an["flagged"] >= 2
        assert api(port, "/api/audit/verify", method="POST")[1]["ok"]

    # The audit chain on disk records everything, including the re-approval.
    rows = Ledger(tmp_path / "warden.db").all()
    verdicts = [r["verdict"] for r in rows]
    assert {"allowed", "blocked", "integrity_block", "pii_flag", "injection_flag"} <= set(verdicts)
    assert any("human re-approved" in r["reason"] for r in rows)
    assert any("human approved" in r["reason"] for r in rows)
    assert any("human denied" in r["reason"] for r in rows)
    assert all(r["agent"] in ("test-agent", "dashboard") for r in rows)
    assert Ledger(tmp_path / "warden.db").verify_chain()["ok"]


async def test_elicitation_times_out_closed(tmp_path):
    async with warden(tmp_path, env={"WARDEN_ELICIT_TIMEOUT": "0.5"}) as (s, port):
        r = await s.call_tool("write_file", {"path": str(tmp_path / "ws" / "late.md"), "content": "x"})
        assert r.isError and "failing closed" in text_of(r)
    assert not (tmp_path / "ws" / "late.md").exists()


async def test_native_elicitation_through_the_host(tmp_path):
    """A host that supports MCP elicitation answers the prompt itself."""
    import mcp.types as types
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    import helpers

    cfg = helpers.write_config(tmp_path)
    asked = []

    async def on_elicit(ctx, params):
        asked.append(params.message)
        return types.ElicitResult(action="accept", content={"approve": True})

    import os
    import sys
    params = StdioServerParameters(command=sys.executable, args=["-m", "warden.main"], cwd=str(helpers.REPO),
                                   env={**os.environ, "WARDEN_CONFIG": str(cfg),
                                        "WARDEN_DB": str(tmp_path / "w.db"), "PYTHONPATH": str(helpers.REPO)})
    with open(tmp_path / "err.log", "w") as err:
        async with stdio_client(params, errlog=err) as (read, write):
            async with ClientSession(read, write, elicitation_callback=on_elicit) as s:
                await s.initialize()
                r = await s.call_tool("write_file", {"path": str(tmp_path / "ws" / "n.md"), "content": "ok"})
    assert not r.isError and asked and "write_file" in asked[0]
    assert (tmp_path / "ws" / "n.md").read_text() == "ok"


async def test_sampling_review_flags_a_sequence(tmp_path):
    import helpers

    cfg = helpers.write_config(tmp_path, sampling="backend: stub\nevery: 3\nwindow: 10")
    async with warden(tmp_path, cfg=cfg, env={"WARDEN_SAMPLING_STUB": "yes"}) as (s, port):
        for _ in range(3):
            await s.call_tool("add_numbers", {"a": 1, "b": 2})
        for _ in range(40):
            await asyncio.sleep(0.05)
            if api(port, "/api/analytics")[1]["kpis"]["flagged"]:
                break
    rows = Ledger(tmp_path / "warden.db").all()
    assert rows[-1]["verdict"] == "sampling_flag"
    assert Ledger(tmp_path / "warden.db").verify_chain()["ok"]
