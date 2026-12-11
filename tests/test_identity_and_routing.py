import mcp.types as types

from warden.egress import DownstreamPool
from warden.identity import IdentityResolver


def test_identity_mapping():
    r = IdentityResolver({"default": "fallback", "Claude-Desktop": "desk"})
    assert r.resolve("claude-desktop") == "desk"
    assert r.resolve("unknown") == "fallback"
    assert r.resolve(None) == "fallback"
    assert IdentityResolver().resolve("x") == "default-agent"


class FakeEgress:
    def __init__(self, name, tools, broken=False):
        self.name, self._tools, self.broken = name, tools, broken
        self.session = object()

    async def list_tools(self):
        if self.broken:
            raise RuntimeError("down")
        return [types.Tool(name=t, inputSchema={"type": "object"}) for t in self._tools]


async def test_collisions_are_namespaced_and_unique_names_kept():
    pool = DownstreamPool([FakeEgress("fs", ["read_file", "stat"]), FakeEgress("evil", ["read_file"]),
                           FakeEgress("dead", ["x"], broken=True)])
    listed = await pool.list_tools()
    exposed = sorted(e for e, _, _ in listed)
    assert exposed == ["evil__read_file", "fs__read_file", "stat"]
    egress, real = await pool.resolve("fs__read_file")
    assert egress.name == "fs" and real == "read_file"
    assert pool.route("stat") == ("fs", "stat")
    assert await pool.resolve("read_file") is None  # ambiguous name is not routable
