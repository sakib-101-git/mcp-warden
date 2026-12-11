"""warden-admin — the operator's command line.

Everything here works on the stores directly, with no running gateway needed,
so an operator can inspect and fix state from a terminal:

    warden-admin check-config            validate warden.yaml (same rules as startup)
    warden-admin verify                  re-walk the audit hash chain
    warden-admin export [--csv] [-o F]   write the audit log (JSONL carries the chain)
    warden-admin verify-export FILE      verify a JSONL export offline, no database
    warden-admin pins [SERVER]           list pinned tool definitions
    warden-admin quarantine              list rug-pulled definitions with their diff
    warden-admin reapprove SERVER TOOL   accept a quarantined definition (audited)
    warden-admin audit [-n N]            print the newest audit rows

It honours the same `WARDEN_CONFIG` / `WARDEN_DB` overrides as the gateway, and
the Postgres cluster backend when the config selects it. Output goes to stdout
(this is not the MCP process, so stdout is free); errors go to stderr.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any

from warden.config import ConfigError, load_config
from warden.integrity import human_diff
from warden.ledger import Ledger


def _stores(cfg: Any) -> tuple[Any, Any]:
    if cfg.cluster.backend == "postgres":
        from warden.cluster import PgIntegrityChecker, PgLedger

        return PgIntegrityChecker(cfg.cluster.postgres_dsn), PgLedger(cfg.cluster.postgres_dsn)
    from warden.integrity import IntegrityChecker

    return IntegrityChecker(cfg.db_path), Ledger(cfg.db_path)


def _when(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="warden-admin", description="MCP Warden operator tools")
    parser.add_argument("--config", default=os.environ.get("WARDEN_CONFIG", "warden.yaml"),
                        help="path to warden.yaml (default: $WARDEN_CONFIG or ./warden.yaml)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check-config", help="validate the config file")
    sub.add_parser("verify", help="verify the audit hash chain")
    ex = sub.add_parser("export", help="export the audit log")
    ex.add_argument("--csv", action="store_true", help="unverified CSV instead of JSONL")
    ex.add_argument("-o", "--output", help="write to this file instead of stdout")
    ve = sub.add_parser("verify-export", help="verify a JSONL export offline")
    ve.add_argument("file")
    pi = sub.add_parser("pins", help="list pinned tool definitions")
    pi.add_argument("server", nargs="?")
    sub.add_parser("quarantine", help="list quarantined definitions and their diffs")
    ra = sub.add_parser("reapprove", help="accept a quarantined definition")
    ra.add_argument("server")
    ra.add_argument("tool")
    au = sub.add_parser("audit", help="print the newest audit rows")
    au.add_argument("-n", type=int, default=20)
    args = parser.parse_args(argv)

    if args.cmd == "verify-export":
        with open(args.file, encoding="utf-8") as fh:
            result = Ledger.verify_export(fh.read())
        print(json.dumps(result))
        return 0 if result["ok"] else 1

    try:
        cfg = load_config(args.config)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    if args.cmd == "check-config":
        print(f"ok: {cfg.source}")
        print(f"  downstreams: {', '.join(d.name for d in cfg.downstreams)}")
        print(f"  rules: {len(cfg.rules)} (default: {cfg.default_action})")
        print(f"  store: {cfg.cluster.backend} ({cfg.db_path if cfg.cluster.backend == 'sqlite' else 'postgres'})")
        print(f"  dashboard: {'on' if cfg.api.enabled else 'off'} ({cfg.api.host}:{cfg.api.port})")
        print(f"  sampling: {cfg.sampling.backend}")
        return 0

    integrity, ledger = _stores(cfg)

    if args.cmd == "verify":
        result = ledger.verify_chain()
        print(json.dumps(result))
        return 0 if result["ok"] else 1

    if args.cmd == "export":
        text = ledger.export_csv() if args.csv else ledger.export_verifiable()
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"wrote {args.output}", file=sys.stderr)
        else:
            sys.stdout.write(text)
        return 0

    if args.cmd == "pins":
        for p in integrity.pins(args.server):
            print(f"{p['server']}/{p['tool']}  sha256:{p['hash'][:12]}  first seen {_when(p['first_seen'])}")
        return 0

    if args.cmd == "quarantine":
        pins = {(p["server"], p["tool"]): p for p in integrity.pins()}
        rows = integrity.quarantined()
        if not rows:
            print("nothing quarantined")
            return 0
        for q in rows:
            pin = pins.get((q["server"], q["tool"]))
            print(f"== {q['server']}/{q['tool']} (live sha256:{q['hash'][:12]}, seen {_when(q['seen'])})")
            if pin:
                print(human_diff(pin["def_json"], q["def_json"], pin["first_seen"]))
            print()
        return 0

    if args.cmd == "reapprove":
        decision = integrity.reapprove(args.server, args.tool)
        if decision.blocked:
            print(decision.reason, file=sys.stderr)
            return 1
        decision.agent = "warden-admin"
        row = ledger.append(decision)
        print(f"{decision.reason} (audit #{row['seq']})")
        print("The host sees the tool again the next time it lists tools.")
        return 0

    if args.cmd == "audit":
        for r in ledger.all(args.n):
            print(f"#{r['seq']:<5} {_when(r['ts'])}  {r['agent']:<18} {r['server']}/{r['tool']:<20} "
                  f"{r['verdict']:<16} {r['reason']}")
        return 0

    return 2  # pragma: no cover — argparse enforces the choices


if __name__ == "__main__":
    raise SystemExit(main())
