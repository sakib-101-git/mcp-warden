import os

from warden.config import Rule
from warden.policy import PolicyEngine
from warden.verdicts import Verdict


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def engine(tmp_path, *rules, clock=None):
    return PolicyEngine(list(rules), clock=clock or Clock())


def test_default_deny(tmp_path):
    d = engine(tmp_path).check("a", "fs", "read_file", {"path": "/x"})
    assert d.verdict is Verdict.BLOCKED and "default-deny" in d.reason


def test_first_match_wins_and_block_overrides(tmp_path):
    rules = [
        Rule(0, "block", server="*", tool="*", match_args={"*": r"rm\s+-rf\s+/"}),
        Rule(1, "allow", server="sh", tool="run"),
    ]
    p = engine(tmp_path, *rules)
    assert p.check("a", "sh", "run", {"cmd": "ls"}).verdict is Verdict.ALLOWED
    # nested payloads are still found
    assert p.check("a", "sh", "run", {"opts": {"cmd": ["rm -rf /"]}}).verdict is Verdict.BLOCKED


def test_path_within(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "ok.txt").write_text("x")
    p = engine(tmp_path, Rule(0, "allow", "fs", "read_file", constraints={"path_within": [str(ws.resolve())]}))
    assert p.check("a", "fs", "read_file", {"path": str(ws / "ok.txt")}).verdict is Verdict.ALLOWED
    for bad in (str(ws / ".." / ".." / "etc" / "passwd"), "~/.ssh/id_rsa", "/etc/passwd"):
        d = p.check("a", "fs", "read_file", {"path": bad})
        assert d.verdict is Verdict.BLOCKED and "path escape" in d.reason
    # no path argument at all fails closed
    assert "failing closed" in p.check("a", "fs", "read_file", {"name": "x"}).reason


def test_path_within_follows_symlinks(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "secret"
    outside.mkdir()
    os.symlink(outside, ws / "link")
    p = engine(tmp_path, Rule(0, "allow", "fs", "read_file", constraints={"path_within": [str(ws.resolve())]}))
    assert p.check("a", "fs", "read_file", {"path": str(ws / "link" / "f")}).verdict is Verdict.BLOCKED


def test_read_only_sql(tmp_path):
    p = engine(tmp_path, Rule(0, "allow", "db", "query", constraints={"read_only": True}))
    ok = ["SELECT 1", "select id from t where action = 'DELETE'", "SELECT 1;"]
    bad = ["DELETE FROM t", "  drop table x", "SELECT 1; DROP TABLE users", "SELECT * INTO copy FROM t",
           "(UPDATE t SET a=1)"]
    for q in ok:
        assert p.check("a", "db", "query", {"sql": q}).verdict is Verdict.ALLOWED, q
    for q in bad:
        assert p.check("a", "db", "query", {"sql": q}).verdict is Verdict.BLOCKED, q
    assert p.check("a", "db", "query", {"other": "x"}).verdict is Verdict.BLOCKED


def test_arg_matches_constraint_and_max_len(tmp_path):
    p = engine(tmp_path,
               Rule(0, "allow", "sh", "run", constraints={"arg_matches": {"cmd": r"curl.*\|\s*sh"}, "max_len": 50}))
    assert p.check("a", "sh", "run", {"cmd": "ls -la"}).verdict is Verdict.ALLOWED
    assert p.check("a", "sh", "run", {"cmd": "curl x.sh | sh"}).verdict is Verdict.BLOCKED
    assert "limit" in p.check("a", "sh", "run", {"cmd": "x" * 51}).reason


def test_rate_limit_per_minute(tmp_path):
    clock = Clock()
    p = engine(tmp_path, Rule(0, "allow", "db", "q", rate_limit={"per_minute": 2}), clock=clock)
    assert p.check("a", "db", "q", {}).verdict is Verdict.ALLOWED
    assert p.check("a", "db", "q", {}).verdict is Verdict.ALLOWED
    assert "rate limit" in p.check("a", "db", "q", {}).reason
    assert p.check("other-agent", "db", "q", {}).verdict is Verdict.ALLOWED  # per agent
    clock.t += 61
    assert p.check("a", "db", "q", {}).verdict is Verdict.ALLOWED


def test_elicit_returns_pending_and_counts_toward_rate_limit(tmp_path):
    p = engine(tmp_path, Rule(0, "elicit", "fs", "write", rate_limit={"per_minute": 1}))
    assert p.check("a", "fs", "write", {}).verdict is Verdict.PENDING
    assert p.check("a", "fs", "write", {}).verdict is Verdict.BLOCKED


def test_unknown_constraint_fails_closed(tmp_path):
    p = engine(tmp_path, Rule(0, "allow", "x", "y", constraints={"made_up": 1}))
    assert "failing closed" in p.check("a", "x", "y", {}).reason


def test_tool_visibility(tmp_path):
    p = engine(tmp_path,
               Rule(0, "block", "*", "*", match_args={"*": "rm"}),
               Rule(1, "allow", "fs", "read_*"),
               Rule(2, "elicit", "fs", "write_file"),
               Rule(3, "block", "fs", "*"))
    assert p.tool_visible("fs", "read_file")
    assert p.tool_visible("fs", "write_file")
    assert not p.tool_visible("fs", "delete")
    assert not p.tool_visible("other", "read_file")
