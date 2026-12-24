"""Policy engine — default-deny, plus argument-level constraints.

THE ATTACK (A5, over-privileged access). MCP has no argument constraint
language. You hand an agent a `read_file` tool and you have handed it your whole
filesystem; you hand it `db_query` and you have handed it `DROP TABLE`. The tool
is honest. The *grant* is too wide. One prompt injection later, the agent uses
the full width of the grant and every one of those calls looks legitimate,
because it is: the model was allowed to make it.

THE DEFENSE, in two parts.

1. **Default-deny.** A tool with no matching allow rule does not run. Not "runs
   with a warning" — does not run. This inverts the burden: every capability an
   agent has is one somebody wrote down on purpose. (CLAUDE.md invariant 2.)

2. **Constraints on the arguments, not just the tool name.** `read_file` is not
   a yes/no question. `read_file` *inside the workspace* is fine;
   `read_file("~/.ssh/id_rsa")` is the attack. The primitives:

   path_within  canonicalize every path argument (symlinks, `..`, `~`) and
                require each to land inside an allowed root — `path`,
                `repo_path`, each entry of `paths: [...]`, relative `files`
                resolved against their `repo_path`. This is where the classic
                `/work/../../etc/passwd` escape dies.
   read_only    reject SQL writes (INSERT/UPDATE/DELETE/MERGE/DROP/…) wherever
                they sit in the statement's code — leading, inside a CTE, after
                one, under EXPLAIN ANALYZE — plus stacked statements and known
                state-changing functions, so a "reporting" tool cannot mutate
                the database. It is a lexical check: pair it with a read-only
                database role.
   arg_matches  substring/regex deny on argument values — `rm -rf`, `curl … |
                sh`, whatever your incident report last week was about.
   max_len      a 4 MB "filename" is not a filename; it is either an overflow
                probe or an exfiltration channel.
   rate_limit   30 reads/minute is a report. 3,000 is a copy of the database.

Everything about this layer is written to fail closed. An unknown constraint key
blocks. A constraint that cannot find the argument it was written to guard
blocks. A malformed path blocks. The one thing this engine will never do is
shrug and forward the call.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import re
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Callable, Iterable

from warden.config import CONSTRAINT_KEYS, Rule
from warden.verdicts import Decision, Verdict

log = logging.getLogger("warden.policy")

# Argument names a `path_within` constraint is understood to guard. A constraint
# that finds none of these in a call fails closed (see _check_path_within): a
# path rule that silently matches nothing is worse than no rule, because the
# operator believes they are protected.
#
# Names are compared after normalising case and separators, so `file_path`,
# `filePath` and `file-path` are one name. Besides the exact names below, any
# argument whose LAST word is a path word counts (`repo_path`, `source_path`,
# `old_path`, `paths`, `files`, `directories`, …): real servers name their path
# arguments every which way — the official git server says `repo_path`, the
# official filesystem server says `paths` — and a name we fail to recognise is
# either a refused valid call or, worse, an unguarded one.
PATH_ARG_NAMES = {
    "path", "file", "file_path", "filepath", "filename", "dir", "directory",
    "folder", "src", "source", "dst", "dest", "destination", "target", "output",
    "cwd", "root", "repo", "repository", "workdir", "workspace",
}
PATH_ARG_LAST_WORDS = {
    "path", "paths", "file", "files", "filepath", "filepaths", "filename", "filenames",
    "dir", "dirs", "directory", "directories", "folder", "folders", "root", "roots",
}
# Arguments that name a base directory other path arguments are relative to:
# git_add(repo_path="/work/repo", files=["a.txt"]) means /work/repo/a.txt, not
# a.txt next to wherever Warden was started. The base itself is checked too.
BASE_DIR_ARG_NAMES = {
    "repo_path", "repo", "repository", "repo_dir", "repository_path",
    "cwd", "workdir", "working_dir", "working_directory", "base_dir", "base_path", "root",
}


def _words(name: str) -> list[str]:
    """`repoPath` / `repo_path` / `repo-path` → ["repo", "path"]."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return [w for w in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if w]


def _norm(name: str) -> str:
    return "_".join(_words(name))


def _is_path_arg(name: str) -> bool:
    words = _words(name)
    if not words:
        return False
    return "_".join(words) in PATH_ARG_NAMES or words[-1] in PATH_ARG_LAST_WORDS


# Same idea for `read_only`: the argument names that carry SQL.
SQL_ARG_NAMES = {"sql", "query", "statement", "stmt", "q"}

# A statement whose FIRST keyword is one of these changes state (or session
# state that guards writes, like `SET transaction_read_only = off`).
SQL_WRITE_LEADING = re.compile(
    r"^\s*\(?\s*(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|REPLACE|MERGE|UPSERT|GRANT|"
    r"REVOKE|ATTACH|DETACH|VACUUM|PRAGMA|EXEC|EXECUTE|CALL|DO|SET|RESET|COPY|LOCK|REINDEX|"
    r"CLUSTER|REFRESH|COMMENT|LOAD|IMPORT|RENAME|PREPARE|DECLARE|NOTIFY|SECURITY|REASSIGN|"
    r"DISCARD)\b",
    re.IGNORECASE,
)
# Verbs that write wherever they appear in the statement's CODE — i.e. outside
# string literals, quoted identifiers and dollar-quoted bodies. Leading-verb
# anchoring alone is not enough: `WITH gone AS (DELETE FROM t RETURNING *)
# SELECT …` leads with WITH, `WITH old AS (SELECT …) DELETE FROM t …` puts the
# write after the CTE, and `EXPLAIN ANALYZE DELETE …` really runs the DELETE.
# Because literals are removed first, `WHERE action = 'DELETE'` still passes.
SQL_WRITE_ANYWHERE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|MERGE|UPSERT|TRUNCATE|DROP|ALTER|CREATE|GRANT|REVOKE|COPY|"
    r"ATTACH|DETACH)\b|\bREPLACE\s+INTO\b|\bFOR\s+(?:KEY\s+)?SHARE\b",
    re.IGNORECASE,
)
# `SELECT … INTO newtable` (and MySQL's `INTO OUTFILE`) writes despite leading
# with SELECT.
SQL_SELECT_INTO = re.compile(r"\bSELECT\b.*\bINTO\b", re.IGNORECASE | re.DOTALL)
# Functions that change state from inside a plain SELECT. Not exhaustive — a
# lexical check cannot know every function a database offers — which is why
# read_only belongs on top of a read-only database role, never instead of one.
SQL_WRITE_FUNCTIONS = re.compile(
    r"\b(nextval|setval|set_config|dblink_exec|dblink|lo_import|lo_export|lo_unlink|"
    r"lo_create|lo_from_bytea|lo_put|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|"
    r"pg_rotate_logfile|pg_file_write|query_to_xml|query_to_xmlschema|"
    r"query_to_xml_and_xmlschema)\s*\(",
    re.IGNORECASE,
)
_DOLLAR_TAG = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")


def _sql_code_views(sql: str, *, backslash_escapes: bool) -> tuple[str, str] | None:
    """Split `sql` into what the database will treat as code.

    Returns (code, code_and_comments): string literals, quoted identifiers and
    dollar-quoted bodies are replaced by a space in both; comments are dropped
    from the first and kept (with their quote characters neutralised) in the
    second. Returns None when a literal, identifier or comment never closes —
    the caller fails closed on that rather than guess where the string ends.

    Databases disagree on details (MySQL reads `\'` inside a string as an
    escaped quote, standard SQL does not), and a write the lexer files under
    "string" is a write it misses. So the caller runs this once per reading
    and refuses the statement if ANY reading finds a write. Keeping comment
    text in the second view works the same way: whether or not the database
    agrees that something is a comment, its words are still checked.
    """
    code: list[str] = []
    full: list[str] = []
    i, n = 0, len(sql)

    def ident_char(j: int) -> bool:
        return 0 <= j < n and (sql[j].isalnum() or sql[j] in "_$")

    while i < n:
        c = sql[i]
        two = sql[i:i + 2]
        if two == "--" or c == "#":
            j = sql.find("\n", i)
            j = n if j == -1 else j
            body = sql[i:j]
            code.append(" ")
            full.append(" " + body.replace("'", " ").replace('"', " ").replace("`", " ").lstrip("-#"))
            i = j
            continue
        if two == "/*":
            depth, j = 1, i + 2
            while j < n and depth:
                if sql.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif sql.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            if depth:
                return None
            body = sql[i + 2:j - 2]
            code.append(" ")
            full.append(" " + body.replace("'", " ").replace('"', " ").replace("`", " ") + " ")
            i = j
            continue
        if c == "'":
            # E'…' strings always honour backslash escapes (PostgreSQL).
            escaped = backslash_escapes or (i > 0 and sql[i - 1] in "eE" and not ident_char(i - 2))
            j = i + 1
            while True:
                if j >= n:
                    return None
                if escaped and sql[j] == "\\":
                    j += 2
                    continue
                if sql[j] == "'":
                    if sql.startswith("''", j):
                        j += 2
                        continue
                    break
                j += 1
            code.append(" ")
            full.append(" ")
            i = j + 1
            continue
        if c in '"`':
            j = i + 1
            while True:
                if j >= n:
                    return None
                if sql[j] == c:
                    if j + 1 < n and sql[j + 1] == c:
                        j += 2
                        continue
                    break
                j += 1
            code.append(" ")
            full.append(" ")
            i = j + 1
            continue
        if c == "$" and not ident_char(i - 1):
            m = _DOLLAR_TAG.match(sql, i)
            if m:
                end = sql.find(m.group(0), m.end())
                if end == -1:
                    return None
                code.append(" ")
                full.append(" ")
                i = end + len(m.group(0))
                continue
        code.append(c)
        full.append(c)
        i += 1
    return "".join(code), "".join(full)


def _strings_in(value: Any) -> Iterable[str]:
    """Every string reachable inside an argument value.

    Arguments are JSON: a payload can hide one level down in a list or a nested
    object (`{"opts": {"cmd": "rm -rf /"}}`). A scanner that only looks at
    top-level strings is trivially bypassed by adding a wrapper.
    """
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings_in(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings_in(v)


class PolicyEngine:
    """First matching rule wins; no match means blocked."""

    def __init__(
        self,
        rules: list[Rule],
        default_action: str = "block",
        clock: Callable[[], float] = time.monotonic,
        rate_limiter: Any = None,
    ) -> None:
        self.rules = rules
        self.default_action = default_action
        self._clock = clock  # injectable so rate-limit tests don't sleep
        # (agent, server, tool) → timestamps of recent allowed calls
        self._calls: dict[tuple[str, str, str], deque[float]] = defaultdict(deque)
        # Optional shared limiter (Phase 9): when set (e.g. RedisRateLimiter), rate
        # limits become a fleet-wide ceiling instead of per-instance. It does its
        # own check-and-record, so the in-memory counters below stay untouched.
        self.rate_limiter = rate_limiter

    # ---- the seam entry point ------------------------------------------------

    def check(self, agent: str, server: str, tool: str, arguments: dict[str, Any]) -> Decision:
        arguments = arguments or {}

        def verdict(v: Verdict, reason: str, **details: Any) -> Decision:
            return Decision(
                verdict=v, reason=reason, layer="policy",
                server=server, tool=tool, agent=agent, details=details,
            )

        rule = self._first_match(server, tool, arguments)

        # ---- default-deny ----------------------------------------------------
        if rule is None:
            return verdict(
                Verdict.BLOCKED,
                f"default-deny: no policy rule allows {server}/{tool}. "
                f"Add an allow rule to warden.yaml if this tool is meant to be reachable.",
                default_action=self.default_action,
            )

        if rule.action == "block":
            return verdict(
                Verdict.BLOCKED,
                f"denied by {rule.describe()}",
                rule=rule.index,
            )

        # ---- constraints (they apply to allow AND elicit alike) --------------
        violation = self._check_constraints(rule, arguments)
        if violation is not None:
            return verdict(Verdict.BLOCKED, f"{violation} [{rule.describe()}]", rule=rule.index)

        # ---- rate limit ------------------------------------------------------
        if rule.rate_limit:
            if self.rate_limiter is not None:
                over = self.rate_limiter.check_and_record(agent, server, tool, rule.rate_limit)
            else:
                over = self._rate_limited(agent, server, tool, rule)
            if over is not None:
                return verdict(Verdict.BLOCKED, f"{over} [{rule.describe()}]", rule=rule.index)

        # An elicit call counts against the rate limit just like an allow: a
        # human being asked 3,000 times a minute is its own denial of service.
        if rule.rate_limit and self.rate_limiter is None:
            self._record_call(agent, server, tool)

        # ---- elicit ----------------------------------------------------------
        if rule.action == "elicit":
            # Phase 5's gate consumes this: PENDING parks the call until a human
            # approves or denies. PENDING is not a block and not an allow — it is
            # a question, and it is the only verdict that resolves into another.
            return verdict(
                Verdict.PENDING,
                f"human approval required by {rule.describe()}",
                rule=rule.index,
            )

        return verdict(Verdict.ALLOWED, f"allowed by {rule.describe()}", rule=rule.index)

    # ---- list-time visibility ------------------------------------------------

    def tool_visible(self, server: str, tool: str) -> bool:
        """Could this tool EVER be allowed? Decided without arguments, for
        `tools/list`.

        A default-denied tool is withheld from the host entirely, for the same
        reason a rug-pulled one is: a tool the model never sees is a tool it
        cannot be steered into calling, and its description never enters the
        model's context. (The dashboard's own API, Phase 8, can still show
        denied tools — this only governs what we advertise to the model.)

        Only UNCONDITIONAL rules — those without an `arg_matches` selector —
        decide visibility, because an arg-conditional rule (e.g. the global
        `rm -rf` hard block, which matches `*/*` only when an argument contains
        the pattern) says nothing about a tool until a specific call arrives.
        Per-argument *constraints* likewise apply at call time, not here.
        """
        for rule in self.rules:
            if rule.match_args:
                continue  # arg-conditional — cannot settle visibility with no args
            if not fnmatch.fnmatchcase(server, rule.server):
                continue
            if not fnmatch.fnmatchcase(tool, rule.tool):
                continue
            return rule.action in ("allow", "elicit")
        return False  # default-deny

    # ---- matching ------------------------------------------------------------

    def _first_match(self, server: str, tool: str, arguments: dict[str, Any]) -> Rule | None:
        """First rule whose selectors all match. Order in the file is precedence,
        which is what lets a narrow `block` rule sit above a broad `allow`."""
        for rule in self.rules:
            if not fnmatch.fnmatchcase(server, rule.server):
                continue
            if not fnmatch.fnmatchcase(tool, rule.tool):
                continue
            if rule.match_args and not self._args_match(rule.match_args, arguments):
                continue
            return rule
        return None

    @staticmethod
    def _args_match(patterns: dict[str, str], arguments: dict[str, Any]) -> bool:
        """True if EVERY pattern finds its target — an AND, so a selector can be
        made as specific as the operator needs."""
        for arg_name, pattern in patterns.items():
            rx = re.compile(pattern, re.IGNORECASE)
            if arg_name == "*":
                haystack = list(_strings_in(arguments))
            else:
                if arg_name not in arguments:
                    return False
                haystack = list(_strings_in(arguments[arg_name]))
            if not any(rx.search(s) for s in haystack):
                return False
        return True

    # ---- constraints ---------------------------------------------------------

    def _check_constraints(self, rule: Rule, arguments: dict[str, Any]) -> str | None:
        """Return a violation reason, or None if every constraint is satisfied."""
        for key, spec in rule.constraints.items():
            if key not in CONSTRAINT_KEYS:
                # Defense in depth: config.py already rejects unknown keys at
                # startup, but a rule built programmatically must not be able to
                # smuggle one past us. Unknown guard ⇒ no guard ⇒ block.
                return f"unknown constraint {key!r} — failing closed"

            if key == "path_within":
                v = self._check_path_within(spec, arguments)
            elif key == "read_only":
                v = self._check_read_only(spec, arguments)
            elif key == "arg_matches":
                v = self._check_arg_matches(spec, arguments)
            elif key == "max_len":
                v = self._check_max_len(spec, arguments)
            else:  # pragma: no cover — CONSTRAINT_KEYS and this dispatch agree
                v = f"constraint {key!r} is declared but not implemented — failing closed"

            if v is not None:
                return v
        return None

    @staticmethod
    def _check_path_within(roots: list[str], arguments: dict[str, Any]) -> str | None:
        # Collect every path-like argument. A value may be one path or a list of
        # them (`paths`, `files`); anything else under a path-like name — a
        # number, a nested object, a list holding a non-string — is a shape we
        # cannot check, so it fails closed instead of being quietly skipped.
        found: list[tuple[str, str | None]] = []
        for key, value in arguments.items():
            if not _is_path_arg(key) or value is None:
                continue
            if isinstance(value, str):
                found.append((key, value))
            elif isinstance(value, list) and all(isinstance(v, str) for v in value):
                found.extend((f"{key}[{i}]", v) for i, v in enumerate(value))
                if not value:
                    found.append((key, None))  # present, but names no path to check
            else:
                return (
                    f"argument {key!r} looks like a path but holds a "
                    f"{type(value).__name__} Warden cannot check — failing closed"
                )
        if not found:
            return (
                "path_within is declared but this call has no path argument "
                f"(looked for {sorted(PATH_ARG_NAMES)} and names ending in "
                f"{sorted(PATH_ARG_LAST_WORDS)}) — failing closed"
            )

        # A base directory (repo_path, cwd, …) anchors relative paths in the
        # other arguments. With no base, a relative path resolves against
        # Warden's own working directory, as before.
        bases = [v for k, v in arguments.items()
                 if _norm(k) in BASE_DIR_ARG_NAMES and isinstance(v, str) and v]
        base = Path(bases[0]).expanduser() if len(bases) == 1 else None

        allowed = [Path(r) for r in roots]
        for name, raw in found:
            if raw is None:
                continue  # an empty list: a path argument, but no path to check
            try:
                # expanduser() first (so `~/.ssh/id_rsa` is understood, not
                # treated as a relative directory literally named "~"), then
                # resolve() to collapse `..` and follow symlinks. Both matter:
                # `/work/../../etc/passwd` and a symlink at /work/out → /etc are
                # the same escape wearing different clothes.
                p = Path(raw).expanduser()
                if base is not None and not p.is_absolute():
                    p = base / p
                candidate = p.resolve()
            except (OSError, RuntimeError, ValueError) as exc:
                return f"argument {name!r} is not a usable path ({exc}) — failing closed"

            if not any(candidate == root or candidate.is_relative_to(root) for root in allowed):
                return (
                    f"path escape: {name}={raw!r} resolves to {candidate}, "
                    f"outside the allowed root(s) {roots}"
                )
        return None

    @staticmethod
    def _check_read_only(enabled: bool, arguments: dict[str, Any]) -> str | None:
        if not enabled:
            return None
        found = [(k, v) for k, v in arguments.items() if k.lower() in SQL_ARG_NAMES and isinstance(v, str)]
        if not found:
            return (
                "read_only is declared but this call has no SQL argument "
                f"(looked for {sorted(SQL_ARG_NAMES)}) — failing closed"
            )
        for name, sql in found:
            stripped = sql.strip()
            # Stacked statements first: `SELECT 1; DROP TABLE users` passes any
            # single-statement check and ruins your afternoon. A reporting grant
            # has no business issuing more than one statement, so ANY interior
            # `;` (a `;` with content after it) is refused — which also means the
            # write checks below only have to reason about one statement.
            if ";" in stripped.rstrip(";"):
                return f"read_only violated: argument {name!r} stacks multiple SQL statements"
            for backslash_escapes in (False, True):
                views = _sql_code_views(stripped, backslash_escapes=backslash_escapes)
                if views is None:
                    return (f"read_only violated: argument {name!r} has a string, quoted name or "
                            "comment that never closes — failing closed")
                code, code_and_comments = views
                hit = SQL_WRITE_LEADING.match(code)
                if hit:
                    return (f"read_only violated: argument {name!r} begins with the write verb "
                            f"{hit.group(1).upper()!r}")
                hit = SQL_WRITE_ANYWHERE.search(code_and_comments)
                if hit:
                    verb = " ".join(hit.group(0).upper().split())
                    return f"read_only violated: argument {name!r} contains the write {verb!r}"
                if SQL_SELECT_INTO.search(code_and_comments):
                    return f"read_only violated: argument {name!r} uses SELECT … INTO, which writes"
                hit = SQL_WRITE_FUNCTIONS.search(code_and_comments)
                if hit:
                    return (f"read_only violated: argument {name!r} calls {hit.group(1).lower()}(), "
                            "which changes state")
        return None

    @staticmethod
    def _check_arg_matches(patterns: dict[str, str], arguments: dict[str, Any]) -> str | None:
        """As a CONSTRAINT, arg_matches is a veto: matching means blocked.
        (As a `match:` selector it is the opposite — it decides which rule
        applies. Same syntax, two jobs, and the yaml section says which.)"""
        for arg_name, pattern in patterns.items():
            rx = re.compile(pattern, re.IGNORECASE)
            targets = (
                arguments.items() if arg_name == "*"
                else [(arg_name, arguments[arg_name])] if arg_name in arguments
                else []
            )
            for name, value in targets:
                for s in _strings_in(value):
                    hit = rx.search(s)
                    if hit:
                        return f"argument {name!r} matches the denied pattern {pattern!r} (matched {hit.group(0)!r})"
        return None

    @staticmethod
    def _check_max_len(limit: int, arguments: dict[str, Any]) -> str | None:
        for name, value in arguments.items():
            for s in _strings_in(value):
                if len(s) > limit:
                    return f"argument {name!r} is {len(s)} chars, over the {limit}-char limit"
        total = len(json.dumps(arguments, default=str))
        if total > limit * 4:
            return f"arguments total {total} chars, over the {limit * 4}-char aggregate limit"
        return None

    # ---- rate limiting -------------------------------------------------------

    def _rate_limited(self, agent: str, server: str, tool: str, rule: Rule) -> str | None:
        now = self._clock()
        key = (agent, server, tool)
        history = self._calls[key]

        for window_name, seconds in (("per_minute", 60.0), ("per_hour", 3600.0)):
            limit = rule.rate_limit.get(window_name)
            if not limit:
                continue
            cutoff = now - seconds
            recent = sum(1 for t in history if t > cutoff)
            if recent >= limit:
                return (
                    f"rate limit exceeded: {recent} call(s) to {tool} by {agent} "
                    f"in the last {window_name.replace('per_', '')} (limit {limit})"
                )
        return None

    def _record_call(self, agent: str, server: str, tool: str) -> None:
        now = self._clock()
        history = self._calls[(agent, server, tool)]
        history.append(now)
        # Keep the window bounded — an hour is the longest limit we support.
        while history and history[0] < now - 3600.0:
            history.popleft()

    # ---- introspection (for the verify scripts and the Phase 8 dashboard) ----

    def describe(self) -> str:
        if not self.rules:
            return "no rules — everything is denied by default"
        return f"{len(self.rules)} rule(s), default={self.default_action}"
