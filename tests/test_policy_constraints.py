"""path_within and read_only: what they must refuse, and what they must let through."""

import tempfile
import unittest
from pathlib import Path

from warden.config import Rule
from warden.policy import PolicyEngine


def blocked(constraints, arguments):
    engine = PolicyEngine([Rule(index=0, action="allow", constraints=constraints)])
    return engine.check("agent", "server", "tool", arguments).blocked


class PathWithin(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = str(Path(self._tmp.name).resolve())

    def check(self, **arguments):
        return blocked({"path_within": [self.root]}, arguments)

    def test_repo_path(self):
        self.assertFalse(self.check(repo_path=self.root))
        self.assertTrue(self.check(repo_path="/etc"))

    def test_list_of_paths(self):
        self.assertFalse(self.check(paths=[f"{self.root}/a", f"{self.root}/b"]))
        self.assertTrue(self.check(paths=[f"{self.root}/a", "/etc/passwd"]))

    def test_unusable_path_values_fail_closed(self):
        self.assertTrue(self.check(paths=[]))
        self.assertTrue(self.check(paths=[{"p": "/etc/passwd"}]))
        # A valid path beside it must not excuse the one that cannot be checked.
        self.assertTrue(self.check(path=f"{self.root}/a", target={"p": "/etc/passwd"}))


class ReadOnly(unittest.TestCase):
    READS = [
        "SELECT * FROM t",
        "SELECT id FROM t WHERE action = 'DELETE'",
        "WITH x AS (SELECT 1 AS a) SELECT * FROM x",
        "WITH x AS (SELECT 1) SELECT * FROM t WHERE action = 'DELETE'",
        "WITH x AS (SELECT replace(a, 'b', 'c') AS a FROM t) SELECT a, deleted FROM x",
        "-- monthly report\nSELECT * FROM t",
        "/* report */ SELECT * FROM t;",
        "EXPLAIN SELECT * FROM t",
    ]
    WRITES = [
        "DELETE FROM t",
        "SELECT 1; DROP TABLE t",
        "WITH x AS (SELECT 1) DELETE FROM t",
        "with x as (select 1)delete from t",
        "WITH x AS (SELECT 1)/**/DELETE FROM t",
        "WITH x AS (SELECT 1) UPDATE t SET a = 1",
        "WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x",
        "WITH x AS (SELECT 1) REPLACE INTO t VALUES (1)",
        "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
        "EXPLAIN ANALYZE DELETE FROM t",
        "/* report */ DROP TABLE t",
        "-- report\nDELETE FROM t",
        "/*!50000 DROP TABLE t */",
        "/* /* */ SELECT */ DROP TABLE t",
    ]

    def test_reads_pass(self):
        for sql in self.READS:
            with self.subTest(sql=sql):
                self.assertFalse(blocked({"read_only": True}, {"query": sql}))

    def test_writes_are_blocked(self):
        for sql in self.WRITES:
            with self.subTest(sql=sql):
                self.assertTrue(blocked({"read_only": True}, {"query": sql}))


if __name__ == "__main__":
    unittest.main()
