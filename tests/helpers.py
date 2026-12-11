"""Shared helpers for the end-to-end tests: spawn a real Warden (as a separate
process, speaking MCP over stdio) in front of the demo server, with a throwaway
config, workspace and database."""

from __future__ import annotations

import contextlib
import json
import os
import socket
import sys
import textwrap
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, AsyncIterator

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO = Path(__file__).resolve().parent.parent

HARD_BLOCK = r"rm\\s+-rf\\s+/|:\\(\\)\\s*\\{\\s*:|\\bmkfs\\b|>\\s*/dev/sd"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write_config(tmp: Path, *, sampling: str = "backend: null") -> Path:
    ws = tmp / "ws"
    ws.mkdir(exist_ok=True)
    (ws / "hello.txt").write_text("hello from the workspace\n", encoding="utf-8")
    cfg = tmp / "warden.yaml"
    cfg.write_text(textwrap.dedent(f"""\
        version: 1
        db: warden.db
        downstreams:
          - name: demo
            command: python
            args: ["-m", "warden.demo_server", "{ws}"]
            cwd: "{REPO}"
        defaults:
          action: deny
        agents:
          default: default-agent
          "warden-tests": test-agent
        policy:
          - match:
              server: "*"
              tool: "*"
              arg_matches: {{ "*": "{HARD_BLOCK}" }}
            action: block
          - match: {{ server: demo, tool: read_file }}
            action: allow
            constraints:
              path_within: ["{ws}"]
          - match: {{ server: demo, tool: list_directory }}
            action: allow
            constraints:
              path_within: ["{ws}"]
          - match: {{ server: demo, tool: write_file }}
            action: elicit
            constraints:
              path_within: ["{ws}"]
          - match: {{ server: demo, tool: fetch_note }}
            action: allow
          - match: {{ server: demo, tool: add_numbers }}
            action: allow
          - match: {{ server: demo, tool: run_command }}
            action: allow
          - match: {{ server: demo, tool: weather }}
            action: allow
        """) + "sampling:\n" + "".join(f"  {line.strip()}\n" for line in sampling.splitlines()),
        encoding="utf-8")
    return cfg


@contextlib.asynccontextmanager
async def warden(tmp: Path, *, env: dict[str, str] | None = None,
                 cfg: Path | None = None) -> AsyncIterator[tuple[ClientSession, int]]:
    """Run Warden for the length of the block; yield (session, dashboard port)."""
    cfg = cfg or write_config(tmp)
    port = free_port()
    child_env = {
        **os.environ,
        "WARDEN_CONFIG": str(cfg),
        "WARDEN_DB": str(tmp / "warden.db"),
        "WARDEN_API_PORT": str(port),
        "WARDEN_ELICIT_TIMEOUT": "20",
        "PYTHONPATH": str(REPO),
        **(env or {}),
    }
    params = StdioServerParameters(command=sys.executable, args=["-m", "warden.main"],
                                   env=child_env, cwd=str(REPO))
    errlog = open(tmp / "warden.stderr.log", "w")
    try:
        async with stdio_client(params, errlog=errlog) as (read, write):
            async with ClientSession(read, write, client_info=_client_info()) as session:
                await session.initialize()
                yield session, port
    finally:
        errlog.close()


def _client_info():
    import mcp.types as types

    return types.Implementation(name="warden-tests", version="1.0")


def api(port: int, path: str, *, method: str = "GET", headers: dict[str, str] | None = None,
        host: str | None = None) -> tuple[int, Any]:
    """Tiny HTTP client for the dashboard API. Returns (status, parsed body)."""
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
                                 data=b"" if method == "POST" else None)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if host:
        req.add_header("Host", host)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode()
            status = resp.status
    except urllib.error.HTTPError as exc:
        body = exc.read().decode()
        status = exc.code
    try:
        return status, json.loads(body)
    except ValueError:
        return status, body


def text_of(result: Any) -> str:
    return "\n".join(getattr(b, "text", "") for b in result.content)
