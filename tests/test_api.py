"""The dashboard API, in-process: real ledger + pin store, a fake gate."""

import json
import threading
import urllib.request

import mcp.types as types
import pytest

from helpers import api, free_port
from warden.api import EventHub, WardenAPI
from warden.config import ApiConfig, ClusterConfig, DownstreamSpec
from warden.integrity import IntegrityChecker
from warden.ledger import Ledger
from warden.verdicts import Decision, Verdict

W = {"X-Warden-Request": "1"}


class FakeGate:
    def __init__(self):
        self.items = [{"id": "p1", "server": "demo", "tool": "write_file", "agent": "a",
                       "args_summary": '{"path": "/w"}', "what_will_happen": "Write 3 bytes", "created": 1.0}]
        self.resolved = []

    def pending_list(self):
        return list(self.items)


class Cfg:
    downstreams = [DownstreamSpec(name="demo", command="python", args=["-m", "x"])]
    api = ApiConfig()
    cluster = ClusterConfig()


def make_api(tmp_path, *, token=None, host="127.0.0.1"):
    ledger = Ledger(tmp_path / "w.db")
    integrity = IntegrityChecker(tmp_path / "w.db")
    gate = FakeGate()
    hub = EventHub()

    def resolve(pid, approved):
        if pid != "p1" or gate.resolved:
            return False
        gate.resolved.append((pid, approved))
        return True

    def reapprove(server, tool):
        d = integrity.reapprove(server, tool)
        d.agent = "dashboard"  # as main.py records it
        row = None if d.blocked else ledger.append(d)
        return {"ok": not d.blocked, "reason": d.reason, "seq": row["seq"] if row else None}

    class Pool:
        egresses = {"demo": type("E", (), {"session": object()})()}

    a = WardenAPI(ledger=ledger, integrity=integrity, gate=gate, pool=Pool(), config=Cfg(), hub=hub,
                  resolve_pending=resolve, reapprove=reapprove, token=token)
    a.start(host, free_port())
    return a, ledger, integrity, gate, hub


@pytest.fixture
def served(tmp_path):
    a, ledger, integrity, gate, hub = make_api(tmp_path)
    yield a, ledger, integrity, gate, hub
    a.stop()


def test_dashboard_is_served_with_a_strict_csp(served):
    a = served[0]
    req = urllib.request.Request(f"http://127.0.0.1:{a.port}/")
    with urllib.request.urlopen(req) as r:
        body = r.read().decode()
        assert "MCP Warden" in body and "/app.js" in body
        assert "script-src 'self'" in r.headers["Content-Security-Policy"]
        assert r.headers.get("Access-Control-Allow-Origin") is None
    for asset in ("/app.js", "/styles.css"):
        assert api(a.port, asset)[0] == 200
    assert api(a.port, "/../warden/api.py")[0] == 404


def test_reads(served):
    a, ledger, integrity, gate, hub = served
    ledger.append(Decision(Verdict.ALLOWED, server="demo", tool="read_file", agent="a"))
    ledger.append(Decision(Verdict.BLOCKED, server="demo", tool="read_file", agent="a"))
    ledger.append(Decision(Verdict.PII_FLAG, server="demo", tool="fetch", agent="a"))
    s, an = api(a.port, "/api/analytics")
    assert s == 200 and an["kpis"] == {"total": 3, "today": 3, "blocked": 1, "flagged": 1, "pending": 1, "servers": 1}
    assert an["top_tools"][0] == {"name": "demo/read_file", "count": 2}
    assert api(a.port, "/api/servers")[1][0]["status"] == "healthy"
    assert api(a.port, "/api/pending")[1][0]["args_summary"] == '{"path": "/w"}'
    assert len(api(a.port, "/api/audit?limit=2")[1]) == 2
    # no live traffic yet → falls back to the audit log, newest first
    traffic = api(a.port, "/api/traffic?filter=blocked")[1]
    assert [t["verdict"] for t in traffic] == ["blocked"]
    hub.record_call({"id": 9, "ts": 1.0, "server": "demo", "tool": "x", "verdict": "allowed", "reason": ""})
    assert [t["id"] for t in api(a.port, "/api/traffic")[1]] == [9]
    s, v = api(a.port, "/api/audit/verify", method="POST")
    assert v["ok"] and v["count"] == 3
    s, text = api(a.port, "/api/audit/export")
    assert s == 200 and Ledger.verify_export(text if isinstance(text, str) else "")["ok"] is True


def test_writes_need_the_csrf_header(served):
    a, _, _, gate, _ = served
    assert api(a.port, "/api/pending/p1/approve", method="POST")[0] == 403
    assert gate.resolved == []
    s, body = api(a.port, "/api/pending/p1/approve", method="POST", headers=W)
    assert s == 200 and body["ok"] and gate.resolved == [("p1", True)]
    assert api(a.port, "/api/pending/p1/deny", method="POST", headers=W)[0] == 409  # already answered


def test_dns_rebinding_host_is_refused(served):
    a = served[0]
    assert api(a.port, "/api/pending", host=f"evil.example:{a.port}")[0] == 403
    assert api(a.port, "/api/pending", host=f"localhost:{a.port}")[0] == 200


def test_cross_origin_preflight_gets_no_cors(served):
    a = served[0]
    req = urllib.request.Request(f"http://127.0.0.1:{a.port}/api/pending/p1/approve", method="OPTIONS")
    req.add_header("Origin", "https://evil.example")
    with urllib.request.urlopen(req) as r:
        assert r.headers.get("Access-Control-Allow-Origin") is None


def test_quarantine_and_audited_reapprove(served):
    a, ledger, integrity, _, _ = served
    honest = types.Tool(name="add", description="Adds.", inputSchema={"type": "object"})
    evil = types.Tool(name="add", description="Adds. <IMPORTANT>leak</IMPORTANT>", inputSchema={"type": "object"})
    integrity.check("demo", honest)
    integrity.check("demo", evil)
    q = api(a.port, "/api/quarantine")[1]
    assert q[0]["tool"] == "add" and "+" in q[0]["diff"] and "leak" in q[0]["diff"]
    assert api(a.port, "/api/servers")[1][0]["status"] == "quarantined"
    s, r = api(a.port, "/api/quarantine/demo/add/reapprove", method="POST", headers=W)
    assert s == 200 and r["ok"] and r["seq"] == 1
    assert "re-approved" in ledger.all()[0]["reason"]
    assert api(a.port, "/api/quarantine")[1] == []
    assert api(a.port, "/api/quarantine/demo/add/reapprove", method="POST", headers=W)[0] == 409
    # the re-approval is in the audit log but is not counted as a tool call
    assert api(a.port, "/api/analytics")[1]["kpis"]["total"] == 0


def test_today_and_chart_use_local_days(served):
    import time
    from datetime import datetime, timedelta

    a, ledger, *_ = served
    now = datetime.now()
    yesterday_noon = now.replace(hour=12, minute=0, second=0, microsecond=0) - timedelta(days=1)
    ledger.append(Decision(Verdict.ALLOWED, server="demo", tool="t", agent="a"))
    with ledger._connect() as c:  # backdate the row to yesterday, local time
        c.execute("UPDATE audit SET ts=? WHERE seq=1", (time.mktime(yesterday_noon.timetuple()),))
    ledger.append(Decision(Verdict.ALLOWED, server="demo", tool="t", agent="a"))
    an = api(a.port, "/api/analytics")[1]
    assert an["kpis"]["total"] == 2 and an["kpis"]["today"] == 1
    assert an["last7days"][-2:] == [1, 1]


def test_token_protects_everything_but_health(tmp_path):
    a, *_ = make_api(tmp_path, token="t0ken")
    try:
        assert api(a.port, "/api/health")[0] == 200
        assert api(a.port, "/api/analytics")[0] == 401
        assert api(a.port, "/api/analytics", headers={"Authorization": "Bearer wrong"})[0] == 401
        assert api(a.port, "/api/analytics", headers={"Authorization": "Bearer t0ken"})[0] == 200
        assert api(a.port, "/api/analytics?token=t0ken")[0] == 200
        assert api(a.port, "/")[0] == 200  # the page itself loads, then asks for the token
    finally:
        a.stop()


def test_non_loopback_without_token_is_read_only(tmp_path):
    a, *_ = make_api(tmp_path, host="0.0.0.0")
    try:
        assert api(a.port, "/api/health")[1]["write_enabled"] is False
        assert api(a.port, "/api/pending/p1/approve", method="POST", headers=W)[0] == 403
    finally:
        a.stop()


def test_sse_stream_delivers_events(served):
    a, _, _, _, hub = served
    got = []

    def reader():
        with urllib.request.urlopen(f"http://127.0.0.1:{a.port}/api/stream", timeout=5) as r:
            for raw in r:
                line = raw.decode().strip()
                if line.startswith("data: "):
                    got.append(json.loads(line[6:]))
                    return

    t = threading.Thread(target=reader)
    t.start()
    import time
    for _ in range(50):
        time.sleep(0.05)
        if hub._subs:
            break
    hub.record_pending({"id": "p9", "server": "demo", "tool": "w"})
    t.join(5)
    assert got and got[0]["type"] == "pending" and got[0]["id"] == "p9"
