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


# ---- path_within: argument names beyond `path` -------------------------------

def _fs_engine(tmp_path, tool="t"):
    ws = tmp_path / "ws"
    (ws / "sub").mkdir(parents=True, exist_ok=True)
    (ws / "a.txt").write_text("a")
    return ws, engine(tmp_path, Rule(0, "allow", "s", tool, constraints={"path_within": [str(ws.resolve())]}))


def test_path_within_checks_repo_path(tmp_path):
    # The official git server names its path argument `repo_path`.
    ws, p = _fs_engine(tmp_path)
    assert p.check("a", "s", "t", {"repo_path": str(ws)}).verdict is Verdict.ALLOWED
    d = p.check("a", "s", "t", {"repo_path": "/etc"})
    assert d.verdict is Verdict.BLOCKED and "path escape" in d.reason


def test_path_within_checks_every_entry_of_a_path_list(tmp_path):
    # The official filesystem server's read_multiple_files takes `paths: [...]`.
    ws, p = _fs_engine(tmp_path)
    ok = {"paths": [str(ws / "a.txt"), str(ws / "sub")]}
    assert p.check("a", "s", "t", ok).verdict is Verdict.ALLOWED
    d = p.check("a", "s", "t", {"paths": [str(ws / "a.txt"), "/etc/passwd"]})
    assert d.verdict is Verdict.BLOCKED and "path escape" in d.reason and "/etc/passwd" in d.reason
    # An empty list names no path to check, so on its own it fails closed.
    assert "failing closed" in p.check("a", "s", "t", {"paths": []}).reason


def test_path_within_resolves_relative_files_against_the_repo(tmp_path):
    # git_add(repo_path, files=["a.txt"]): the files are relative to the repo,
    # not to wherever Warden happens to run.
    ws, p = _fs_engine(tmp_path)
    assert p.check("a", "s", "t", {"repo_path": str(ws), "files": ["a.txt", "sub/x"]}).verdict is Verdict.ALLOWED
    d = p.check("a", "s", "t", {"repo_path": str(ws), "files": ["../../etc/passwd"]})
    assert d.verdict is Verdict.BLOCKED and "path escape" in d.reason


def test_path_within_recognises_other_path_argument_names(tmp_path):
    ws, p = _fs_engine(tmp_path)
    inside, outside = str(ws / "a.txt"), "/etc/passwd"
    for name in ("filePath", "repoPath", "file_paths", "source_path", "destination_path", "cwd",
                 "working_directory", "root", "files", "directories", "old_path", "new_path"):
        assert p.check("a", "s", "t", {name: inside}).verdict is Verdict.ALLOWED, name
        d = p.check("a", "s", "t", {name: outside})
        assert d.verdict is Verdict.BLOCKED and "path escape" in d.reason, name


def test_path_within_fails_closed_on_unreadable_path_values(tmp_path):
    ws, p = _fs_engine(tmp_path)
    for bad in ({"paths": [str(ws / "a.txt"), 7]}, {"path": {"nested": "/etc/passwd"}}, {"paths": [["/etc"]]}):
        d = p.check("a", "s", "t", bad)
        assert d.verdict is Verdict.BLOCKED and "failing closed" in d.reason, bad


def test_path_within_checks_both_ends_of_a_move(tmp_path):
    ws, p = _fs_engine(tmp_path)
    assert p.check("a", "s", "t", {"source": str(ws / "a.txt"), "destination": str(ws / "b.txt")}).verdict \
        is Verdict.ALLOWED
    assert p.check("a", "s", "t", {"source": str(ws / "a.txt"), "destination": "/tmp/x"}).verdict \
        is Verdict.BLOCKED


# ---- read_only: writes that do not lead the statement -------------------------

def _ro(tmp_path):
    return engine(tmp_path, Rule(0, "allow", "db", "query", constraints={"read_only": True}))


def test_read_only_blocks_data_modifying_ctes(tmp_path):
    p = _ro(tmp_path)
    bad = [
        "WITH gone AS (DELETE FROM users RETURNING *) SELECT count(*) FROM gone",
        "with x as (update t set a = 1 returning id) select * from x",
        "WITH x AS (INSERT INTO t (a) VALUES (1) RETURNING id) SELECT id FROM x",
        "WITH x AS (MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE RETURNING *) SELECT 1",
        # the CTE is a read, but the statement it feeds is a write
        "WITH old AS (SELECT id FROM t WHERE ts < now()) DELETE FROM t WHERE id IN (SELECT id FROM old)",
        "WITH RECURSIVE r AS (SELECT 1) UPDATE t SET a = 1",
        # comments and odd spacing do not hide the verb
        "WITH x AS (/* harmless */ DELETE FROM t RETURNING 1) SELECT 1",
        "WITH x AS (\n\tDELETE\nFROM t RETURNING 1) SELECT 1",
        # a quote inside a comment must not swallow what follows as a string
        "WITH a AS (SELECT 1) -- don't mind me\n, d AS (DELETE FROM t RETURNING 1) SELECT 1 -- '",
        # Databases disagree on whether \' ends a string. Under standard SQL this
        # DELETE is live code; under MySQL's reading the second one is. Either
        # way the write is found, whichever reading the database uses.
        "WITH a AS (SELECT 'a\\' AS s) DELETE FROM t --')  SELECT 1",
        "WITH a AS (SELECT 'x\\'' AS a) DELETE FROM t WHERE 'q' = '' RETURNING 1) SELECT 1",
        # EXPLAIN ANALYZE runs the statement it explains
        "EXPLAIN ANALYZE DELETE FROM t",
        "explain (analyze, buffers) update t set a = 1",
    ]
    for q in bad:
        d = p.check("a", "db", "query", {"sql": q})
        assert d.verdict is Verdict.BLOCKED and "read_only" in d.reason, q


def test_read_only_blocks_other_state_changes(tmp_path):
    p = _ro(tmp_path)
    bad = [
        "SET transaction_read_only = off",
        "SELECT set_config('transaction_read_only', 'off', false)",
        "SELECT nextval('orders_id_seq')",
        "SELECT dblink_exec('dbname=x', 'DELETE FROM t')",
        "COPY t TO '/tmp/out.csv'",
        "SELECT * FROM t FOR UPDATE",
        "LOCK TABLE t",
        "DO $$ BEGIN DELETE FROM t; END $$",
        "REFRESH MATERIALIZED VIEW mv",
        "SELECT 1 FROM t WHERE 1 = 1 UNION SELECT 2 INTO OUTFILE '/tmp/x'",
        "SELECT $$unterminated",
    ]
    for q in bad:
        d = p.check("a", "db", "query", {"sql": q})
        assert d.verdict is Verdict.BLOCKED and "read_only" in d.reason, q


def test_read_only_still_allows_plain_reads(tmp_path):
    p = _ro(tmp_path)
    ok = [
        "WITH recent AS (SELECT * FROM orders WHERE ts > now() - interval '1 day') SELECT count(*) FROM recent",
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT * FROM r",
        "SELECT replace(name, 'a', 'b') FROM t",
        "SELECT updated_at, created_by, deleted FROM t",
        "SELECT \"delete\", \"update\" FROM t",
        "SELECT * FROM log WHERE note = 'please DELETE this; and UPDATE that'".replace(";", ","),
        "SELECT $$ DELETE FROM t $$ AS text",
        "EXPLAIN SELECT * FROM t",
        "SELECT 'It''s fine' AS s",
    ]
    for q in ok:
        d = p.check("a", "db", "query", {"sql": q})
        assert d.verdict is Verdict.ALLOWED, (q, d.reason)
