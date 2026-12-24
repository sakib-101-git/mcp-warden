"""Warden in front of the official reference servers — the filesystem server
(Node) and the git server (Python) — through the same wire a host uses.

These need the servers installed, so they run only when told where they are:

    npm install @modelcontextprotocol/server-filesystem
    pip install mcp-server-git        # in its own virtualenv: it needs mcp>=2
    WARDEN_TEST_FS_SERVER=node_modules/.bin/mcp-server-filesystem \\
    WARDEN_TEST_GIT_SERVER=/path/to/venv/bin/mcp-server-git \\
        python -m pytest tests/test_real_servers.py

Each check here is a call that used to fail through Warden: every filesystem
call came back as an output-validation error (structuredContent dropped, even
after a write had happened), a failed call lost its own error message, and
git and multi-file calls were refused because `repo_path` and `paths` were not
recognised as path arguments."""

import os
import subprocess

import pytest

from helpers import text_of, warden

FS = os.environ.get("WARDEN_TEST_FS_SERVER")
GIT = os.environ.get("WARDEN_TEST_GIT_SERVER")


def _cfg(tmp, ws, name: str, command: str, args: list[str]):
    cfg = tmp / "warden.yaml"
    arg_list = ", ".join(f'"{a}"' for a in args)
    cfg.write_text(
        "version: 1\n"
        "db: warden.db\n"
        "downstreams:\n"
        f"  - name: {name}\n"
        f"    command: {command}\n"
        f"    args: [{arg_list}]\n"
        "defaults: { action: deny }\n"
        "policy:\n"
        '  - match: { server: "*", tool: "*" }\n'
        "    action: allow\n"
        f'    constraints: {{ path_within: ["{ws}"] }}\n'
        "sampling:\n"
        "  backend: null\n",
        encoding="utf-8")
    return cfg


@pytest.mark.skipif(not FS, reason="set WARDEN_TEST_FS_SERVER to the official filesystem server")
async def test_official_filesystem_server(tmp_path):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    (ws / "a.txt").write_text("alpha\n")
    (ws / "b.txt").write_text("beta\n")
    cfg = _cfg(tmp_path, ws, "fs", FS, [str(ws)])
    async with warden(tmp_path, cfg=cfg) as (s, _):
        await s.list_tools()

        r = await s.call_tool("write_file", {"path": str(ws / "new.txt"), "content": "written"})
        assert not r.isError, text_of(r)
        assert r.structuredContent is not None
        assert (ws / "new.txt").read_text() == "written"

        r = await s.call_tool("read_text_file", {"path": str(ws / "a.txt")})
        assert not r.isError and "alpha" in text_of(r) and r.structuredContent is not None

        r = await s.call_tool("read_multiple_files", {"paths": [str(ws / "a.txt"), str(ws / "b.txt")]})
        assert not r.isError and "alpha" in text_of(r) and "beta" in text_of(r)
        r = await s.call_tool("read_multiple_files", {"paths": [str(ws / "a.txt"), "/etc/passwd"]})
        assert r.isError and "path escape" in text_of(r)

        r = await s.call_tool("move_file", {"source": str(ws / "b.txt"), "destination": str(tmp_path / "out.txt")})
        assert r.isError and "path escape" in text_of(r) and (ws / "b.txt").exists()

        # A real failure is an error, with the server's own message.
        r = await s.call_tool("read_text_file", {"path": str(ws / "missing.txt")})
        assert r.isError and "ENOENT" in text_of(r)


@pytest.mark.skipif(not GIT, reason="set WARDEN_TEST_GIT_SERVER to the official git server")
async def test_official_git_server(tmp_path):
    ws = (tmp_path / "ws").resolve()
    ws.mkdir()
    subprocess.run(["git", "init", "-q", str(ws)], check=True)
    (ws / "a.txt").write_text("alpha\n")
    cfg = _cfg(tmp_path, ws, "git", GIT, ["--repository", str(ws)])
    async with warden(tmp_path, cfg=cfg) as (s, _):
        await s.list_tools()

        r = await s.call_tool("git_status", {"repo_path": str(ws)})
        assert not r.isError and "a.txt" in text_of(r)

        # `files` are relative to the repository, not to Warden's directory.
        r = await s.call_tool("git_add", {"repo_path": str(ws), "files": ["a.txt"]})
        assert not r.isError, text_of(r)

        r = await s.call_tool("git_status", {"repo_path": str(tmp_path)})
        assert r.isError and "path escape" in text_of(r)
        r = await s.call_tool("git_add", {"repo_path": str(ws), "files": ["../../etc/passwd"]})
        assert r.isError and "path escape" in text_of(r)
