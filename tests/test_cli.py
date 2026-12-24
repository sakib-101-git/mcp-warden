import textwrap

import mcp.types as types

from warden.cli import main
from warden.integrity import IntegrityChecker
from warden.ledger import Ledger
from warden.verdicts import Decision, Verdict


def setup(tmp_path):
    cfg = tmp_path / "warden.yaml"
    cfg.write_text(textwrap.dedent("""\
        version: 1
        db: w.db
        downstreams: [{name: demo, command: python}]
        """))
    return cfg, tmp_path / "w.db"


def test_cli_flow(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("WARDEN_DB", raising=False)
    cfg, db = setup(tmp_path)
    c = ["--config", str(cfg)]
    assert main(c + ["check-config"]) == 0
    led = Ledger(db)
    led.append(Decision(Verdict.ALLOWED, server="demo", tool="t", agent="a"))
    assert main(c + ["verify"]) == 0
    out = tmp_path / "audit.jsonl"
    assert main(c + ["export", "-o", str(out)]) == 0
    assert main(["verify-export", str(out)]) == 0
    out.write_text(out.read_text().replace("allowed", "blocked"))
    assert main(["verify-export", str(out)]) == 1

    ic = IntegrityChecker(db)
    ic.check("demo", types.Tool(name="add", description="a", inputSchema={}))
    ic.check("demo", types.Tool(name="add", description="b", inputSchema={}))
    capsys.readouterr()
    assert main(c + ["quarantine"]) == 0
    assert "demo/add" in capsys.readouterr().out
    assert main(c + ["reapprove", "demo", "add"]) == 0
    assert main(c + ["reapprove", "demo", "add"]) == 1  # nothing left to approve
    assert led.all()[-1]["agent"] == "warden-admin" and led.verify_chain()["ok"]
    assert main(c + ["pins"]) == 0 and main(c + ["audit", "-n", "5"]) == 0


def test_cli_bad_config(tmp_path, capsys):
    bad = tmp_path / "x.yaml"
    bad.write_text("version: 3\n")
    assert main(["--config", str(bad), "verify"]) == 2
