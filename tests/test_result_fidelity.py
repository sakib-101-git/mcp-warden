"""What the host receives is what the downstream returned — every field —
apart from secrets, which are redacted wherever they appear.

Regression tests for results that used to be mangled on the way through:
structuredContent was dropped (so any tool declaring an outputSchema, like
every tool of the official filesystem server, came back as an "Output
validation error" even when it had already succeeded), and isError was
dropped (so failures looked like successes)."""

import sys
import textwrap

from helpers import REPO, text_of, warden

TOKEN = "ghp_" + "b" * 36


def _cfg(tmp):
    cfg = tmp / "warden.yaml"
    cfg.write_text(textwrap.dedent(f"""\
        version: 1
        db: warden.db
        downstreams:
          - name: results
            command: {sys.executable}
            args: ["{REPO / 'tests' / 'result_server.py'}"]
        defaults: {{ action: deny }}
        policy:
          - match: {{ server: results, tool: "*" }}
            action: allow
        sampling:
          backend: null
        """), encoding="utf-8")
    return cfg


async def test_structured_results_survive_with_their_output_schema(tmp_path):
    async with warden(tmp_path, cfg=_cfg(tmp_path)) as (s, _):
        tools = {t.name: t for t in (await s.list_tools()).tools}
        assert tools["report"].outputSchema["required"] == ["path", "bytes"]
        r = await s.call_tool("report", {})
        assert not r.isError, text_of(r)
        assert r.structuredContent == {"path": "/ws/a.txt", "bytes": 5}
        assert text_of(r) == "a.txt: 5 bytes"


async def test_secrets_in_structured_results_are_redacted_not_dropped(tmp_path):
    async with warden(tmp_path, cfg=_cfg(tmp_path)) as (s, _):
        await s.list_tools()
        r = await s.call_tool("report_with_secret", {})
        assert not r.isError, text_of(r)
        assert TOKEN not in str(r.structuredContent) and TOKEN not in text_of(r)
        assert r.structuredContent["bytes"] == 5 and "[REDACTED:github_token]" in r.structuredContent["note"]


async def test_downstream_errors_stay_errors(tmp_path):
    async with warden(tmp_path, cfg=_cfg(tmp_path)) as (s, _):
        await s.list_tools()
        r = await s.call_tool("fail_plain", {})
        assert r.isError and text_of(r) == "disk on fire"
        # An error from a tool that declares an outputSchema keeps its own
        # message rather than turning into an output-validation complaint.
        r = await s.call_tool("fail_structured", {})
        assert r.isError and text_of(r) == "ENOENT: no such file"


async def test_every_content_type_and_meta_survives(tmp_path):
    async with warden(tmp_path, cfg=_cfg(tmp_path)) as (s, _):
        await s.list_tools()
        r = await s.call_tool("rich", {})
        assert not r.isError
        kinds = [b.type for b in r.content]
        assert kinds == ["text", "resource", "resource_link", "image"]
        text, res, link, img = r.content
        # Annotations and per-block _meta are part of the block, not decoration.
        assert text.text == "summary"
        assert text.annotations is not None and text.annotations.audience == ["user"]
        assert text.meta == {"source": "unit"}
        # An embedded text resource is content the model reads: scan it too.
        assert TOKEN not in res.resource.text and "[REDACTED:github_token]" in res.resource.text
        assert str(res.resource.uri) == "file:///ws/config.env"
        assert str(link.uri) == "file:///ws/a.txt" and link.name == "a.txt"
        assert img.data == "iVBORw0KGgo=" and img.mimeType == "image/png"
        # Result-level _meta is forwarded, with the same redaction.
        assert r.meta is not None and r.meta["trace_id"] == "t-123"
        assert TOKEN not in str(r.meta)
