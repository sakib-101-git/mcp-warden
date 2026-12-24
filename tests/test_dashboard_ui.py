"""The dashboard page itself, driven in jsdom against a real running Warden.

These run app.js from the page Warden serves, against the live API and the SSE
stream, and click every control: filter chips, approve and deny, re-approve a
quarantined tool, verify the chain, both exports, and the token unlock form.

They need Node and the packages in tests/dashboard (`npm ci` there); without
them they skip. jsdom runs the page's DOM and JavaScript but does not draw it,
so layout and colours are not covered here.
"""

import asyncio
import shutil
from pathlib import Path

import pytest

from helpers import text_of, warden

HERE = Path(__file__).resolve().parent / "dashboard"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None or not (HERE / "node_modules" / "jsdom").exists(),
    reason="needs node and `npm ci` in tests/dashboard",
)


async def _node(*args: str) -> tuple[int, str]:
    proc = await asyncio.create_subprocess_exec(
        "node", *args, cwd=str(HERE),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    out, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
    return proc.returncode, out.decode()


async def test_click_through_every_control(tmp_path):
    async with warden(tmp_path, env={"WARDEN_ELICIT_TIMEOUT": "90"}) as (s, port):
        ws = tmp_path / "ws"
        await s.list_tools()
        await s.call_tool("read_file", {"path": str(ws / "hello.txt")})
        await s.call_tool("read_file", {"path": str(ws / "../../../etc/passwd")})
        await s.call_tool("fetch_note", {"name": "injected"})
        await s.call_tool("fetch_note", {"name": "leaky"})
        await s.call_tool("run_command", {"command": "mkfs.ext4 scratch.img"})
        await s.call_tool("add_numbers", {"a": 2, "b": 3})
        (ws / ".rugpull").write_text("1")
        await s.list_tools()  # add_numbers is now quarantined

        # Two calls that wait for a human: the page approves the first, denies the second.
        w1 = asyncio.create_task(s.call_tool("write_file", {"path": str(ws / "a.txt"), "content": "approved"}))
        await asyncio.sleep(0.5)
        w2 = asyncio.create_task(s.call_tool("write_file", {"path": str(ws / "b.txt"), "content": "denied"}))
        page = asyncio.create_task(_node("click_through.mjs", str(port)))

        r1, r2 = await asyncio.wait_for(asyncio.gather(w1, w2), timeout=90)
        assert not r1.isError and (ws / "a.txt").read_text() == "approved"
        assert r2.isError and "denied" in text_of(r2) and not (ws / "b.txt").exists()

        await asyncio.sleep(1)
        await s.call_tool("list_directory", {"path": str(ws)})  # must reach the page over SSE
        rc, out = await page
        assert rc == 0, out
        assert "NO PROBLEMS" in out
        assert "Chain intact" in out


async def test_token_form_unlocks_the_page(tmp_path):
    token = "dash-check-token"
    async with warden(tmp_path, env={"WARDEN_API_TOKEN": token}) as (s, port):
        await s.call_tool("add_numbers", {"a": 1, "b": 2})
        rc, out = await _node("token_unlock.mjs", str(port), token)
    assert rc == 0, out
    lines = {ln.split(":", 1)[0]: ln for ln in out.splitlines() if ln.startswith("[token]")}
    assert 'auth shown=true err shown=false conn="Locked"' in lines["[token] after 6000ms"]
    assert 'err shown=true conn="Locked"' in lines["[token] after wrong token"]
    assert 'auth shown=false err shown=false conn="Live" total=1' in lines["[token] after right token"]
