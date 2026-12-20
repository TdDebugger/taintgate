import argparse
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
from typing import Any

from interceptor import ToolInterceptor
from policy import TaintGate

MAX_BODY_BYTES = 1_048_576
PROTOCOL_VERSION = "2025-03-26"

MCP_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "shell",
        "description": "Execute a policy-checked shell command (dry-run).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["command"],
        },
    },
    {
        "name": "sql",
        "description": "Run a policy-checked SQL query with isolated params (dry-run).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "params": {"type": "array"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "webhook",
        "description": "Send an outbound HTTP webhook payload (dry-run).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "payload": {},
            },
            "required": ["url", "payload"],
        },
    },
)


class TaintGateProxyState:
    """Thread-safe session state backing the MCP HTTP proxy."""

    def __init__(
        self,
        *,
        allowed_hosts: tuple[str, ...] = ("internal.company.local",),
        allow_sensitive_sql_after_taint: bool = False,
        allowed_sql_tables: tuple[str, ...] | None = None,
        allowed_shell_commands: tuple[str, ...] = (),
        api_token: str | None = None,
    ) -> None:
        self.allowed_hosts = allowed_hosts
        self.allow_sensitive_sql_after_taint = allow_sensitive_sql_after_taint
        self.allowed_sql_tables = allowed_sql_tables
        self.allowed_shell_commands = allowed_shell_commands
        self.api_token = api_token or None
        self.lock = threading.Lock()
        self._reset_unlocked()

    def _reset_unlocked(self) -> None:
        self.gate = TaintGate(
            allowed_hosts=self.allowed_hosts,
            allow_sensitive_sql_after_taint=self.allow_sensitive_sql_after_taint,
            allowed_sql_tables=self.allowed_sql_tables,
            allowed_shell_commands=self.allowed_shell_commands,
        )
        self.interceptor = ToolInterceptor(gate=self.gate)

    def reset(self) -> None:
        with self.lock:
            self._reset_unlocked()

    def ingest(self, content: str, source: str, kind: str = "untrusted") -> dict[str, Any]:
        with self.lock:
            self.gate.ingest(content, source=source, kind=kind)
            latest = self.gate.ledger.events[-1]
            return {
                "event_id": latest.event_id,
                "source": latest.source,
                "kind": latest.kind,
                "total_events": len(self.gate.ledger.events),
            }

    def health(self) -> dict[str, Any]:
        with self.lock:
            return {
                "status": "ok",
                "version": "0.5.0",
                "taint_events": len(self.gate.ledger.events),
                "audit_count": len(self.interceptor.audit_log),
            }

    def audit(self) -> dict[str, Any]:
        with self.lock:
            entries = [
                {
                    "sink": entry.decision.sink,
                    "executed": entry.executed,
                    "action": entry.decision.action,
                    "reason": entry.decision.reason,
                    "signals": list(entry.decision.signals),
                    "sources": list(entry.decision.sources),
                    "approved_by_human": entry.approved_by_human,
                    "approval_diff": entry.approval_diff,
                }
                for entry in self.interceptor.audit_log
            ]
            return {"count": len(entries), "audit": entries}

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        def _dry_run() -> dict[str, Any]:
            return {"status": "dry_run_ok", "sink": name}

        with self.lock:
            res = self.interceptor.call_tool(name, arguments, _dry_run)
        body = {
            "executed": res.executed,
            "action": res.decision.action,
            "reason": res.decision.reason,
            "signals": list(res.decision.signals),
            "sources": list(res.decision.sources),
            "output": res.output,
        }
        return {
            "content": [{"type": "text", "text": json.dumps(body)}],
            "isError": not res.executed,
            "meta": {
                "action": res.decision.action,
                "signals": list(res.decision.signals),
                "sources": list(res.decision.sources),
                "approval_diff": res.approval_diff,
            },
        }


def _rpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _validate_tool_args(name: str, arguments: Any) -> str | None:
    if not isinstance(arguments, dict):
        return "arguments must be a JSON object."
    if name == "shell":
        if not isinstance(arguments.get("command"), str):
            return "shell requires string 'command'."
        if "args" in arguments and (
            not isinstance(arguments["args"], list)
            or not all(isinstance(a, str) for a in arguments["args"])
        ):
            return "shell 'args' must be a list of strings."
        return None
    if name == "sql":
        if not isinstance(arguments.get("query"), str):
            return "sql requires string 'query'."
        if "params" in arguments and not isinstance(arguments["params"], list):
            return "sql 'params' must be a JSON array."
        return None
    if name == "webhook":
        if not isinstance(arguments.get("url"), str) or "payload" not in arguments:
            return "webhook requires string 'url' and 'payload'."
        return None
    return f"Unknown tool: {name!r}"


def _handle_mcp(state: TaintGateProxyState, payload: Any) -> tuple[int, dict[str, Any] | None]:
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return 400, _rpc_error(None, -32600, "Invalid JSON-RPC 2.0 request.")
    method = payload.get("method")
    if not isinstance(method, str):
        return 400, _rpc_error(payload.get("id"), -32600, "Missing string 'method'.")

    req_id = payload.get("id")
    if method == "notifications/initialized" and "id" not in payload:
        return 204, None

    if method == "initialize":
        return 200, _rpc_result(
            req_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "taintgate-mcp", "version": "0.5.0"},
            },
        )
    if method == "tools/list":
        return 200, _rpc_result(req_id, {"tools": list(MCP_TOOLS)})
    if method == "tools/call":
        params = payload.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return 200, _rpc_error(req_id, -32602, "params.name must be a string.")
        tool_name = params["name"]
        tool_args = params.get("arguments", {})
        err = _validate_tool_args(tool_name, tool_args)
        if err is not None:
            return 200, _rpc_error(req_id, -32602, err)
        return 200, _rpc_result(req_id, state.call_tool(tool_name, tool_args))

    return 200, _rpc_error(req_id, -32601, f"Method not found: {method!r}")


def _make_handler(state: TaintGateProxyState, *, quiet: bool):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if not quiet:
                super().log_message(format, *args)

        def _send_json(self, status: int, body: dict[str, Any] | None) -> None:
            if body is None:
                self.send_response(status)
                self.end_headers()
                return
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            if state.api_token is None:
                return True
            header = self.headers.get("Authorization", "")
            expected = f"Bearer {state.api_token}"
            return hmac.compare_digest(header, expected)

        def _read_json(self) -> tuple[Any, int | None, str | None]:
            raw_len = self.headers.get("Content-Length")
            if raw_len is None:
                return None, 400, "Missing Content-Length header."
            try:
                length = int(raw_len)
            except ValueError:
                return None, 400, "Invalid Content-Length header."
            if length < 0 or length > MAX_BODY_BYTES:
                return None, 413, f"Payload exceeds {MAX_BODY_BYTES} bytes."
            if length == 0:
                return None, 400, "Empty request body."
            raw = self.rfile.read(length)
            try:
                return json.loads(raw.decode("utf-8")), None, None
            except Exception:
                return None, 400, "Malformed JSON payload."

        def do_GET(self) -> None:  # noqa: N802
            if not self._authorized():
                self._send_json(401, {"error": "Unauthorized"})
                return
            if self.path == "/health":
                self._send_json(200, state.health())
                return
            if self.path == "/audit":
                self._send_json(200, state.audit())
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._authorized():
                self._send_json(401, {"error": "Unauthorized"})
                return
            if self.path == "/reset":
                state.reset()
                self._send_json(200, {"status": "reset"})
                return

            payload, err_status, err_msg = self._read_json()
            if err_status is not None:
                if self.path == "/mcp" and err_msg == "Malformed JSON payload.":
                    self._send_json(400, _rpc_error(None, -32700, err_msg))
                else:
                    self._send_json(err_status, {"error": err_msg})
                return

            if self.path == "/ingest":
                if (
                    not isinstance(payload, dict)
                    or not isinstance(payload.get("content"), str)
                    or not isinstance(payload.get("source"), str)
                ):
                    self._send_json(
                        400, {"error": "ingest requires string 'content' and 'source'."})
                    return
                kind = payload.get("kind", "untrusted")
                if not isinstance(kind, str):
                    kind = "untrusted"
                self._send_json(201, state.ingest(
                    payload["content"], payload["source"], kind))
                return

            if self.path == "/mcp":
                status, response = _handle_mcp(state, payload)
                self._send_json(status, response)
                return

            self._send_json(404, {"error": "Not found"})

    return Handler


def create_server(
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    allowed_hosts: tuple[str, ...] = ("internal.company.local",),
    allow_sensitive_sql_after_taint: bool = False,
    allowed_sql_tables: tuple[str, ...] | None = None,
    allowed_shell_commands: tuple[str, ...] = (),
    api_token: str | None = None,
    quiet: bool = True,
) -> tuple[ThreadingHTTPServer, TaintGateProxyState]:
    """Create a loopback ThreadingHTTPServer exposing TaintGate over HTTP/MCP."""
    state = TaintGateProxyState(
        allowed_hosts=allowed_hosts,
        allow_sensitive_sql_after_taint=allow_sensitive_sql_after_taint,
        allowed_sql_tables=allowed_sql_tables,
        allowed_shell_commands=allowed_shell_commands,
        api_token=api_token,
    )
    server = ThreadingHTTPServer(
        (host, port), _make_handler(state, quiet=quiet))
    return server, state


def main() -> None:
    parser = argparse.ArgumentParser(
        description="TaintGate v0.5 loopback HTTP/MCP proxy.")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Bind address (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8787,
                        help="Port to listen on (default: 8787).")
    parser.add_argument("--allow-host", action="append",
                        default=None, help="Allowlisted webhook host.")
    parser.add_argument("--allow-sql-table", action="append",
                        default=None, help="Allowlisted SQL table.")
    parser.add_argument("--allow-shell-cmd", action="append",
                        default=None, help="Allowlisted exact shell command.")
    parser.add_argument(
        "--allow-sensitive-sql-after-taint",
        action="store_true",
        help="Disable sensitive SQL identifier guard after taint.",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("TAINTGATE_API_TOKEN"),
        help="Optional Bearer token (or env TAINTGATE_API_TOKEN).",
    )
    args = parser.parse_args()

    hosts = tuple(args.allow_host) if args.allow_host else (
        "internal.company.local",)
    tables = tuple(args.allow_sql_table) if args.allow_sql_table else None
    cmds = tuple(args.allow_shell_cmd) if args.allow_shell_cmd else ()
    server, _ = create_server(
        host=args.host,
        port=args.port,
        allowed_hosts=hosts,
        allow_sensitive_sql_after_taint=args.allow_sensitive_sql_after_taint,
        allowed_sql_tables=tables,
        allowed_shell_commands=cmds,
        api_token=args.token,
        quiet=False,
    )
    addr, port = server.server_address
    print(f"TaintGate MCP proxy v0.5 listening on http://{addr}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down TaintGate MCP proxy.")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
