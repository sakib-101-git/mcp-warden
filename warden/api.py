"""API — read-only HTTP + SSE for the dashboard.

The dashboard is a spectator, not a participant. This module exposes Warden's
live state over plain HTTP on localhost so a browser can render it, and it does
so under three hard constraints:

  * **It never touches the MCP wire.** Warden speaks JSON-RPC over stdout; this
    server runs in its own daemon thread on its own TCP port and logs only to
    stderr. One stray write to stdout would corrupt the protocol.
  * **It is read-only, with three exceptions** — approve/deny of a *pending*
    call, which resolve a real paused elicitation (not relabel a row), and
    re-approval of a quarantined (rug-pulled) tool definition, which re-pins it
    and is itself written to the audit chain. Every other endpoint only reads
    the ledger, the pin store, and the live queues.
  * **It is additive.** If the API fails to start or a request raises, the
    gateway keeps enforcing policy exactly as before. The dashboard going dark
    must never weaken the proxy.

Stdlib only (`http.server` + `threading` + `queue`) so the security core stays
dependency-light. The dashboard itself is three static files in
`warden/dashboard/`, served from `/` by this same server — same origin, so no
CORS is needed and none is granted.

Because those three write endpoints can approve a paused tool call, the API
defends itself against the browser, not just the network:

  * **No wildcard CORS.** A page on another origin cannot read the API (so it
    cannot learn a pending id), and every write requires the custom header
    `X-Warden-Request: 1`, which a cross-origin page cannot send without a
    CORS preflight this server never approves. That closes CSRF.
  * **Host allow-list.** When bound to loopback, a request whose `Host` header
    is not localhost / 127.0.0.1 / [::1] is refused, which closes DNS rebinding
    (an attacker's domain re-pointed at 127.0.0.1).
  * **Optional bearer token.** Set `WARDEN_API_TOKEN` and every `/api/*`
    request must carry `Authorization: Bearer <token>` (or `?token=` for the
    SSE stream, which browsers cannot add headers to). On a non-loopback bind
    the writes are refused outright unless a token is set.

The seam feeds this module through an `EventHub`: every completed call, and
every pending/resolved transition, is published to a ring buffer (for
`/api/traffic`) and fanned out to SSE subscribers (for `/api/stream`). Because
the seam runs on the asyncio loop and HTTP handlers run on worker threads, the
hand-off uses thread-safe primitives only, and resolving a pending call is
marshalled back onto the loop by the caller-supplied `resolve_pending`.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import logging
import mimetypes
import os
import queue
import threading
import time
from collections import deque
from pathlib import Path
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlparse

from warden.integrity import human_diff
from warden.verdicts import FLAG_VERDICTS, TERMINAL_BLOCK, Verdict

log = logging.getLogger("warden.api")

DASHBOARD_DIR = Path(__file__).parent / "dashboard"
_LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1", "[::1]"}
WRITE_HEADER = "X-Warden-Request"

# Verdicts grouped under each Live-Traffic filter chip. Kept here (not in the
# handler) so it reads next to the enum it mirrors.
_BLOCKED = {v.value for v in TERMINAL_BLOCK}
_FLAGGED = {v.value for v in FLAG_VERDICTS}
# Audit rows written by an operator rather than by a host's tool call (a
# re-approval from the dashboard or from warden-admin). They stay in the audit
# log, but they are not tool calls, so the call counts leave them out.
ADMIN_AGENTS = frozenset({"dashboard", "warden-admin"})


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


class EventHub:
    """Thread-safe fan-out of live events + a bounded ring buffer of traffic.

    The seam (asyncio loop thread) publishes; HTTP handlers (worker threads)
    read the ring buffer and drain per-subscriber queues. `queue.Queue` and a
    `Lock` are all this needs — no asyncio, so it works identically whichever
    thread calls in.
    """

    def __init__(self, buffer: int = 500) -> None:
        self._recent: deque[dict[str, Any]] = deque(maxlen=buffer)
        self._subs: set[queue.Queue] = set()
        self._lock = threading.Lock()

    # ---- producer side (called from the seam) --------------------------------

    def record_call(self, rec: dict[str, Any]) -> None:
        """A completed tool call (any verdict). Buffered for /api/traffic."""
        with self._lock:
            self._recent.append(rec)
        self._publish({"type": "call", **rec})

    def record_pending(self, rec: dict[str, Any]) -> None:
        """A call parked awaiting a human. Not buffered — it isn't traffic yet."""
        self._publish({"type": "pending", **rec})

    def record_resolved(self, rec: dict[str, Any]) -> None:
        """A pending call was answered (approved/denied/timed out)."""
        self._publish({"type": "resolved", **rec})

    def _publish(self, event: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:  # a stuck client must not back-pressure the seam
                pass

    # ---- consumer side (called from SSE handlers) ----------------------------

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=1000)
        with self._lock:
            self._subs.add(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            self._subs.discard(q)

    def size(self) -> int:
        with self._lock:
            return len(self._recent)

    def recent(self, limit: int, filt: str = "all") -> list[dict[str, Any]]:
        """Most-recent-first traffic, optionally filtered by verdict group."""
        with self._lock:
            rows = list(self._recent)
        rows.reverse()
        return [r for r in rows if _matches_filter(r, filt)][:limit]


def _matches_filter(r: dict[str, Any], filt: str) -> bool:
    v = r.get("verdict", "")
    if filt in ("all", ""):
        return True
    if filt == "allowed":
        return v == Verdict.ALLOWED.value
    if filt == "blocked":
        return v in _BLOCKED
    if filt == "pending":
        return v == Verdict.PENDING.value
    if filt == "flagged":
        return v in _FLAGGED
    return True


def _is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


class WardenAPI:
    """The dashboard's read model + the two approve/deny bridges.

    Holds references to the live layers so every response reflects real state.
    `resolve_pending(pending_id, approved)` is supplied by the seam and is the
    ONLY write path — it marshals `ElicitationGate.resolve` back onto the
    asyncio loop (a gate's `asyncio.Event` may only be set from the loop thread).
    """

    def __init__(
        self,
        *,
        ledger: Any,
        integrity: Any,
        gate: Any,
        pool: Any,
        config: Any,
        hub: EventHub,
        resolve_pending: Callable[[str, bool], bool],
        reapprove: Callable[[str, str], dict[str, Any]] | None = None,
        token: str | None = None,
    ) -> None:
        self.ledger = ledger
        self.integrity = integrity
        self.gate = gate
        self.pool = pool
        self.config = config
        self.hub = hub
        self.resolve_pending = resolve_pending
        self.reapprove = reapprove
        self.token = token if token is not None else (os.environ.get("WARDEN_API_TOKEN") or None)
        self.loopback_only = True
        self.started = time.time()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # ---- lifecycle -----------------------------------------------------------

    def start(self, host: str = "127.0.0.1", port: int = 8787) -> None:
        self.loopback_only = _is_loopback(host)
        if not self.loopback_only and not self.token:
            log.warning(
                "dashboard API bound to %s with no WARDEN_API_TOKEN — it is readable by anyone "
                "who can reach it, and approve/deny/re-approve are DISABLED until a token is set", host)
        httpd = ThreadingHTTPServer((host, port), _Handler)
        httpd.daemon_threads = True  # SSE threads must not block process exit
        httpd.api = self  # type: ignore[attr-defined]  # handlers read this
        self._httpd = httpd
        self._thread = threading.Thread(
            target=httpd.serve_forever, name="warden-api", daemon=True
        )
        self._thread.start()
        log.info("dashboard listening on http://%s:%d/", host, self.port)

    @property
    def port(self) -> int:
        return self._httpd.server_address[1] if self._httpd else 0

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None

    # ---- read models (built fresh per request; all reads are cheap) ----------

    def servers(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for d in self.config.downstreams:
            name = d.name
            quarantined = _safe(lambda: self.integrity.quarantined(name), [])
            pins = _safe(lambda: self.integrity.pins(name), [])
            connected = _safe(
                lambda: getattr(self.pool.egresses.get(name), "session", None) is not None,
                False,
            )
            if quarantined:
                status, risk = "quarantined", "high"
            elif not connected:
                status, risk = "degraded", "medium"
            else:
                status, risk = "healthy", "low"
            out.append({
                "name": name,
                "endpoint": f"stdio: {d.command} {' '.join(d.args)}".strip(),
                "status": status,
                "risk": risk,
                "tools": len(pins),
                "quarantined": len(quarantined),
                "tool_names": [p["tool"] for p in pins],
                "last_seen": _iso(time.time()),
            })
        return out

    def traffic(self, limit: int, filt: str = "all") -> list[dict[str, Any]]:
        """Live traffic from the in-memory feed; after a restart (or on a
        read-only cluster API instance, which sees no live calls) fall back to
        the newest audit rows so the table is never misleadingly empty."""
        rows = self.hub.recent(limit, filt)
        if rows or self.hub.size():
            return rows
        audit = _safe(lambda: self.ledger.all(max(limit, 1) * 4), [])
        out = [{
            "id": r["seq"], "ts": r["ts"], "server": r["server"], "tool": r["tool"],
            "agent": r["agent"], "verdict": r["verdict"], "reason": r["reason"], "latency_ms": None,
        } for r in reversed(audit)]
        return [r for r in out if _matches_filter(r, filt)][:limit]

    def quarantine(self) -> list[dict[str, Any]]:
        """Every quarantined (rug-pulled) definition, with the diff a human must
        read before re-approving it."""
        pins = {(p["server"], p["tool"]): p for p in _safe(lambda: self.integrity.pins(), [])}
        out = []
        for q in _safe(lambda: self.integrity.quarantined(), []):
            pin = pins.get((q["server"], q["tool"]))
            diff = ""
            if pin is not None:
                diff = _safe(lambda: human_diff(pin["def_json"], q["def_json"], pin["first_seen"]), "")
            out.append({
                "server": q["server"],
                "tool": q["tool"],
                "pinned_hash": pin["hash"] if pin else None,
                "live_hash": q["hash"],
                "seen": q["seen"],
                "diff": diff,
            })
        return out

    def health(self) -> dict[str, Any]:
        return {
            "ok": True,
            "uptime_s": int(time.time() - self.started),
            "write_enabled": self.writes_enabled,
            "auth": bool(self.token),
            "backend": getattr(getattr(self.config, "cluster", None), "backend", "sqlite"),
        }

    @property
    def writes_enabled(self) -> bool:
        return self.loopback_only or bool(self.token)

    def analytics(self) -> dict[str, Any]:
        rows = [r for r in _safe(lambda: self.ledger.all(), []) if r.get("agent") not in ADMIN_AGENTS]
        # Days are the gateway host's local calendar days, so "Today" starts at
        # the operator's midnight, not UTC midnight.
        today_date = datetime.now().date()

        def days_ago(ts: float) -> int:
            return (today_date - datetime.fromtimestamp(ts).date()).days

        blocked = sum(1 for r in rows if r["verdict"] in _BLOCKED)
        flagged = sum(1 for r in rows if r["verdict"] in _FLAGGED)
        today = sum(1 for r in rows if days_ago(r["ts"]) == 0)
        pending = len(_safe(lambda: self.gate.pending_list(), []))

        # Calls per day for the last 7 days, oldest → newest (chart order).
        last7 = [0] * 7
        for r in rows:
            n = days_ago(r["ts"])
            if 0 <= n < 7:
                last7[6 - n] += 1

        counts: dict[str, int] = {}
        for r in rows:
            key = f"{r['server']}/{r['tool']}" if r["server"] else r["tool"]
            counts[key] = counts.get(key, 0) + 1
        top = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)[:6]

        return {
            "kpis": {
                "total": len(rows),
                "today": today,
                "blocked": blocked,
                "flagged": flagged,
                "pending": pending,
                "servers": len(self.config.downstreams),
            },
            "last7days": last7,
            "top_tools": [{"name": n, "count": c} for n, c in top],
        }

    def pending(self) -> list[dict[str, Any]]:
        items = _safe(lambda: self.gate.pending_list(), [])
        return [
            {
                "id": p["id"],
                "server": p["server"],
                "tool": p["tool"],
                "agent": p["agent"],
                "created": p.get("created"),
                "args_summary": p.get("args_summary", ""),
                "reason": p.get("what_will_happen", ""),
                "what_will_happen": p.get("what_will_happen", ""),
            }
            for p in items
        ]


def _safe(fn: Callable[[], Any], default: Any) -> Any:
    """Any read failure degrades to a default — the dashboard must never take
    the gateway down, so a locked DB or a torn-down pool just shows stale/empty
    rather than raising into the HTTP thread."""
    try:
        return fn()
    except Exception:
        log.debug("api read failed — serving default", exc_info=True)
        return default


class _Handler(BaseHTTPRequestHandler):
    """Routes one request. `self.server.api` is the WardenAPI instance."""

    protocol_version = "HTTP/1.1"

    @property
    def api(self) -> WardenAPI:
        return self.server.api  # type: ignore[attr-defined]

    # Quiet by default; BaseHTTPRequestHandler logs to stderr (never stdout),
    # but per-request lines are noise next to the MCP logs.
    def log_message(self, fmt: str, *args: Any) -> None:
        log.debug("api %s - " + fmt, self.address_string(), *args)

    # ---- helpers -------------------------------------------------------------

    def _security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _json(self, obj: Any, status: int = 200) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _bytes(self, body: bytes, content_type: str, filename: str | None = None) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self._security_headers()
        if content_type.startswith("text/html"):
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; connect-src 'self'; img-src 'self' data:; "
                "style-src 'self'; script-src 'self'; frame-ancestors 'none'",
            )
        self.end_headers()
        self.wfile.write(body)

    def _text(self, text: str, content_type: str, filename: str | None = None) -> None:
        self._bytes(text.encode("utf-8"), content_type, filename)

    # ---- access control ------------------------------------------------------

    def _host_ok(self) -> bool:
        """DNS-rebinding guard: on a loopback bind, only loopback Host names."""
        if not self.api.loopback_only:
            return True
        host = (self.headers.get("Host") or "").strip()
        if host.startswith("["):
            name = host[: host.find("]") + 1]
        else:
            name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        return name.lower() in _LOOPBACK_NAMES

    def _token_ok(self, qs: dict[str, list[str]]) -> bool:
        token = self.api.token
        if not token:
            return True
        auth = self.headers.get("Authorization", "")
        given = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        if not given:
            given = (qs.get("token") or [""])[0]
        return bool(given) and hmac.compare_digest(given.encode(), token.encode())

    def _guard(self, path: str, qs: dict[str, list[str]], write: bool) -> bool:
        """Return True if the request may proceed; otherwise answer it."""
        if not self._host_ok():
            self._json({"error": "forbidden host"}, 403)
            return False
        if path.startswith("/api/") and path != "/api/health" and not self._token_ok(qs):
            self._json({"error": "unauthorized — send Authorization: Bearer <WARDEN_API_TOKEN>"}, 401)
            return False
        if write:
            if self.headers.get(WRITE_HEADER) != "1":
                self._json({"error": f"missing {WRITE_HEADER}: 1 header"}, 403)
                return False
            if not self.api.writes_enabled:
                self._json({"error": "writes are disabled on a non-loopback bind without WARDEN_API_TOKEN"}, 403)
                return False
        return True

    def _static(self, path: str) -> None:
        name = "index.html" if path in ("/", "/index.html") else path.lstrip("/")
        target = (DASHBOARD_DIR / name).resolve()
        if not target.is_file() or not target.is_relative_to(DASHBOARD_DIR.resolve()):
            return self._json({"error": "not found", "path": path}, 404)
        ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        return self._bytes(target.read_bytes(), ctype)

    # ---- verbs ---------------------------------------------------------------

    def do_OPTIONS(self) -> None:  # noqa: N802 (stdlib naming)
        # No CORS is granted: a cross-origin preflight gets no Allow-* headers,
        # so the browser refuses to send the real request.
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        if not self._guard(path, qs, write=False):
            return
        try:
            if not path.startswith("/api/"):
                return self._static(path)
            if path == "/api/health":
                return self._json(self.api.health())
            if path == "/api/servers":
                return self._json(self.api.servers())
            if path == "/api/traffic":
                limit = _int(qs.get("limit"), 100)
                filt = (qs.get("filter") or ["all"])[0]
                return self._json(self.api.traffic(limit, filt))
            if path == "/api/stream":
                return self._stream()
            if path == "/api/audit":
                limit = _int(qs.get("limit"), 200)
                return self._json(_safe(lambda: self.api.ledger.all(limit), []))
            if path == "/api/audit/export":
                fmt = (qs.get("format") or ["jsonl"])[0]
                if fmt == "csv":
                    return self._text(self.api.ledger.export_csv(), "text/csv",
                                      "warden-audit-unverified.csv")
                return self._text(self.api.ledger.export_verifiable(),
                                  "application/x-ndjson", "warden-audit.jsonl")
            if path == "/api/analytics":
                return self._json(self.api.analytics())
            if path == "/api/pending":
                return self._json(self.api.pending())
            if path == "/api/quarantine":
                return self._json(self.api.quarantine())
            return self._json({"error": "not found", "path": path}, 404)
        except Exception as exc:  # a handler bug must not kill the API thread
            log.exception("api GET %s failed", path)
            return self._json({"error": str(exc)}, 500)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        # Drain any request body so keep-alive framing stays correct.
        length = _int([self.headers.get("Content-Length", "0")], 0)
        if length > 0:
            self.rfile.read(min(length, 65536))
        if path == "/api/audit/verify":
            # Read-only (it only re-walks the chain), so no write header needed.
            if not self._guard(path, qs, write=False):
                return
            return self._json(_safe(lambda: self.api.ledger.verify_chain(),
                                    {"ok": False, "broken_seq": None, "count": 0}))
        if not self._guard(path, qs, write=True):
            return
        try:
            parts = [unquote(p) for p in path.strip("/").split("/")]
            # /api/pending/{id}/approve|deny
            if len(parts) == 4 and parts[:2] == ["api", "pending"] and parts[3] in ("approve", "deny"):
                pending_id, action = parts[2], parts[3]
                ok = self.api.resolve_pending(pending_id, action == "approve")
                status = 200 if ok else 409
                return self._json({"ok": bool(ok), "id": pending_id, "action": action}, status)
            # /api/quarantine/{server}/{tool}/reapprove
            if len(parts) == 5 and parts[:2] == ["api", "quarantine"] and parts[4] == "reapprove":
                if self.api.reapprove is None:
                    return self._json({"ok": False, "error": "re-approval is not available here"}, 501)
                result = self.api.reapprove(parts[2], parts[3])
                return self._json(result, 200 if result.get("ok") else 409)
            return self._json({"error": "not found", "path": path}, 404)
        except Exception as exc:
            log.exception("api POST %s failed", path)
            return self._json({"error": str(exc)}, 500)

    # ---- SSE -----------------------------------------------------------------

    def _stream(self) -> None:
        """Server-Sent Events: one JSON event per new call / pending / resolved.

        Runs on this connection's own thread (ThreadingHTTPServer). Blocks on a
        per-subscriber queue with a timeout so it can send keepalive comments
        and notice a dropped client, and always unsubscribes on exit."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

        q = self.api.hub.subscribe()
        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            while True:
                try:
                    event = q.get(timeout=15.0)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")  # keepalive + disconnect probe
                    self.wfile.flush()
                    continue
                payload = json.dumps(event).encode("utf-8")
                self.wfile.write(b"data: " + payload + b"\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass  # client went away — normal
        finally:
            self.api.hub.unsubscribe(q)


def _int(values: list[str] | None, default: int) -> int:
    try:
        return int(values[0]) if values else default
    except (ValueError, TypeError):
        return default
