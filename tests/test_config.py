import sys
import textwrap

import pytest

from warden.config import ConfigError, load_config


def _write(tmp_path, body: str):
    p = tmp_path / "warden.yaml"
    p.write_text(textwrap.dedent(body), encoding="utf-8")
    return p


BASE = """\
version: 1
downstreams:
  - name: fs
    command: python
    args: ["server.py"]
policy:
  - match: { server: fs, tool: read_file }
    action: allow
    constraints:
      path_within: ["./ws"]
"""


def test_shipped_configs_load(monkeypatch):
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    for name in ("warden.yaml", "warden.demo.yaml"):
        cfg = load_config(root / name)
        assert cfg.default_action == "block"
        assert cfg.rules


def test_minimal_config_and_relative_paths(tmp_path):
    cfg = load_config(_write(tmp_path, BASE))
    assert cfg.downstreams[0].command == sys.executable  # `python` → this interpreter
    assert cfg.rules[0].constraints["path_within"] == [str((tmp_path / "ws").resolve())]
    assert cfg.db_path == str(tmp_path / "warden.db")
    assert cfg.sampling.backend == "null" and not cfg.api.enabled


@pytest.mark.parametrize("bad, msg", [
    ("version: 2\ndownstreams: [{name: a, command: x}]\n", "version"),
    ("version: 1\ndownstreams: []\n", "non-empty"),
    ("version: 1\nbogus: 1\ndownstreams: [{name: a, command: x}]\n", "unknown key"),
    ("version: 1\ndownstreams: [{name: a, command: x}, {name: a, command: y}]\n", "duplicate"),
    ("version: 1\ndownstreams: [{name: a, command: x}]\ndefaults: {action: allow}\n", "Default-deny"),
    ("version: 1\ndownstreams: [{name: a, command: x}]\npolicy: [{action: permit}]\n", "action"),
    ("version: 1\ndownstreams: [{name: a, command: x}]\npolicy: [{action: allow, constraints: {path_with: [x]}}]\n",
     "unknown key"),
    ("version: 1\ndownstreams: [{name: a, command: x}]\npolicy: [{action: block, match: {arg_matches: {'*': '('}}}]\n",
     "invalid regex"),
    ("version: 1\ndownstreams: [{name: a, command: x}]\npolicy: [{action: allow, rate_limit: {per_minute: 0}}]\n",
     "positive"),
    ("version: 1\ndownstreams: [{name: a, command: x}]\napi: {port: 70000}\n", "port"),
    ("version: 1\ndownstreams: [{name: a, command: x}]\nsampling: {backend: gpt}\n", "backend"),
    ("version: 1\ndownstreams: [{name: a, command: x}]\ncluster: {backend: postgres}\n", "postgres_dsn"),
    ("version: 1\ndownstreams: [{name: a, command: x, args: ['${WARDEN_TEST_UNSET_VAR}']}]\n", "not set"),
    ("", "empty"),
    ("version: 1\ndownstreams: [\n", "YAML"),
])
def test_bad_configs_refuse_to_start(tmp_path, monkeypatch, bad, msg):
    monkeypatch.delenv("WARDEN_TEST_UNSET_VAR", raising=False)
    monkeypatch.delenv("WARDEN_CLUSTER_BACKEND", raising=False)
    monkeypatch.delenv("WARDEN_POSTGRES_DSN", raising=False)
    with pytest.raises(ConfigError, match=msg):
        load_config(_write(tmp_path, bad))


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.yaml")


def test_env_interpolation_and_null_sampling(tmp_path, monkeypatch):
    monkeypatch.setenv("WARDEN_TEST_TOKEN", "s3cret")
    cfg = load_config(_write(tmp_path, """\
        version: 1
        downstreams:
          - name: gh
            command: npx
            args: ["${WARDEN_TEST_DIR:-/data}"]
            env: { TOKEN: "${WARDEN_TEST_TOKEN}" }
        sampling:
          backend: null
        """))
    assert cfg.downstreams[0].args == ["/data"]
    assert cfg.downstreams[0].env == {"TOKEN": "s3cret"}
    assert cfg.sampling.backend == "null"


def test_deny_is_normalized_to_block(tmp_path):
    cfg = load_config(_write(tmp_path, BASE + "  - match: { tool: x }\n    action: deny\n"))
    assert cfg.rules[1].action == "block"


def test_db_env_override(tmp_path, monkeypatch):
    monkeypatch.setenv("WARDEN_DB", str(tmp_path / "other.db"))
    assert load_config(_write(tmp_path, BASE)).db_path == str(tmp_path / "other.db")
