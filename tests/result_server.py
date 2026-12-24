"""A small downstream that returns every shape of tool result the MCP spec
allows, so the end-to-end tests can check Warden hands each one back intact
(apart from redacting secrets). Used only by tests/test_result_fidelity.py.

    python tests/result_server.py
"""

from __future__ import annotations

import asyncio
import sys

import mcp.types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server

# Assembled at runtime so secret scanners don't flag this file.
TOKEN = "ghp_" + "b" * 36

server = Server("warden-result-server")

NO_ARGS = {"type": "object", "properties": {}}
REPORT_SCHEMA = {
    "type": "object",
    "properties": {"path": {"type": "string"}, "bytes": {"type": "integer"}, "note": {"type": "string"}},
    "required": ["path", "bytes"],
}


@server.list_tools()
async def list_tools() -> list[types.Tool]:
    return [
        # Like the official filesystem server: declares an outputSchema and
        # returns structuredContent alongside the text.
        types.Tool(name="report", description="Report on a file.", inputSchema=NO_ARGS,
                   outputSchema=REPORT_SCHEMA),
        types.Tool(name="report_with_secret", description="Report that leaks a token.", inputSchema=NO_ARGS,
                   outputSchema=REPORT_SCHEMA),
        # A failure from a tool with no outputSchema.
        types.Tool(name="fail_plain", description="Always fails.", inputSchema=NO_ARGS),
        # A failure from a tool WITH an outputSchema: errors need no structured part.
        types.Tool(name="fail_structured", description="Always fails.", inputSchema=NO_ARGS,
                   outputSchema=REPORT_SCHEMA),
        # Every other kind of result part: block annotations and _meta, an
        # embedded resource, a resource link, an image, and result-level _meta.
        types.Tool(name="rich", description="Returns many content types.", inputSchema=NO_ARGS),
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> types.CallToolResult:
    if name == "report":
        data = {"path": "/ws/a.txt", "bytes": 5}
        return types.CallToolResult(content=[types.TextContent(type="text", text="a.txt: 5 bytes")],
                                    structuredContent=data)
    if name == "report_with_secret":
        data = {"path": "/ws/a.txt", "bytes": 5, "note": f"token {TOKEN}"}
        return types.CallToolResult(content=[types.TextContent(type="text", text=f"token {TOKEN}")],
                                    structuredContent=data)
    if name == "fail_plain":
        return types.CallToolResult(content=[types.TextContent(type="text", text="disk on fire")], isError=True)
    if name == "fail_structured":
        return types.CallToolResult(content=[types.TextContent(type="text", text="ENOENT: no such file")],
                                    isError=True)
    if name == "rich":
        return types.CallToolResult(
            content=[
                types.TextContent(type="text", text="summary",
                                  annotations=types.Annotations(audience=["user"], priority=0.9),
                                  _meta={"source": "unit"}),
                types.EmbeddedResource(type="resource", resource=types.TextResourceContents(
                    uri="file:///ws/config.env", mimeType="text/plain", text=f"GITHUB_TOKEN={TOKEN}\n")),
                types.ResourceLink(type="resource_link", uri="file:///ws/a.txt", name="a.txt",
                                   mimeType="text/plain"),
                types.ImageContent(type="image", data="iVBORw0KGgo=", mimeType="image/png"),
            ],
            _meta={"trace_id": "t-123", "leak": f"also {TOKEN}"},
        )
    raise ValueError(f"unknown tool {name}")


async def main() -> None:
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
