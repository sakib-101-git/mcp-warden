import sqlite3

from warden.ledger import GENESIS_PREV, Ledger
from warden.verdicts import Decision, Verdict


def fill(ledger, n=5):
    for i in range(n):
        v = [Verdict.ALLOWED, Verdict.BLOCKED, Verdict.PII_FLAG][i % 3]
        ledger.append(Decision(v, reason=f"r{i}", server="s", tool=f"t{i}", agent="a"),
                      args={"i": i}, result_text=f"out{i}")


def test_chain_appends_and_verifies(tmp_path):
    led = Ledger(tmp_path / "a.db")
    assert led.verify_chain() == {"ok": True, "broken_seq": None, "count": 0, "detail": "chain intact"}
    fill(led)
    rows = led.all()
    assert [r["seq"] for r in rows] == [1, 2, 3, 4, 5]
    assert rows[0]["prev_hash"] == GENESIS_PREV
    assert all(rows[i]["prev_hash"] == rows[i - 1]["entry_hash"] for i in range(1, 5))
    assert led.verify_chain()["ok"] and led.count() == 5
    assert [r["seq"] for r in led.all(2)] == [4, 5]


def _tamper(path, sql):
    con = sqlite3.connect(path)
    con.execute(sql)
    con.commit()
    con.close()


def test_tampering_is_detected(tmp_path):
    p = tmp_path / "a.db"
    led = Ledger(p)
    fill(led)
    _tamper(p, "UPDATE audit SET verdict='allowed' WHERE seq=2")
    v = led.verify_chain()
    assert not v["ok"] and v["broken_seq"] == 2 and "tampered" in v["detail"]


def test_deletion_is_detected(tmp_path):
    p = tmp_path / "a.db"
    led = Ledger(p)
    fill(led)
    _tamper(p, "DELETE FROM audit WHERE seq=3")
    v = led.verify_chain()
    assert not v["ok"] and v["broken_seq"] == 4


def test_export_verifies_offline_and_detects_edits(tmp_path):
    led = Ledger(tmp_path / "a.db")
    fill(led)
    jsonl = led.export_verifiable()
    assert Ledger.verify_export(jsonl)["ok"]
    forged = jsonl.replace('"verdict":"blocked"', '"verdict":"allowed"', 1)
    assert not Ledger.verify_export(forged)["ok"]
    csv = led.export_csv()
    assert csv.startswith("# MCP Warden audit export — UNVERIFIED") and "entry_hash" in csv


def test_args_and_results_are_hashed_not_stored(tmp_path):
    led = Ledger(tmp_path / "a.db")
    row = led.append(Decision(Verdict.ALLOWED, server="s", tool="t"), args={"password": "hunter2"},
                     result_text="AKIA...")
    raw = (tmp_path / "a.db").read_bytes()
    assert b"hunter2" not in raw and len(row["args_hash"]) == 64
