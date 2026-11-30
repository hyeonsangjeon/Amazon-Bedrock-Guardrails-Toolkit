"""MCP stdio JSON-RPC 2.0 Pre-Execution Agent Firewall Proxy.

Supports both modern MCP stdio newline-delimited JSON (NDJSON, spec 2024-11-05+)
and LSP-style ``Content-Length: N\\r\\n\\r\\n`` framing automatically.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import subprocess
import sys
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any, BinaryIO

from guardrail_toolkit.config import default_offline_config, load_toolkit_config
from guardrail_toolkit.firewall.audit import AuditLogger
from guardrail_toolkit.firewall.core import AgentFirewall
from guardrail_toolkit.types import Action

FRAMING_NDJSON = "ndjson"
FRAMING_CONTENT_LENGTH = "content_length"
FRAMING_AUTO = "auto"


def _read_exact(stream: BinaryIO, num_bytes: int) -> bytes:
    """Read exactly num_bytes from a binary stream, handling partial pipe reads."""
    chunks: list[bytes] = []
    remaining = num_bytes
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            raise EOFError(
                f"Unexpected EOF while reading {num_bytes} bytes (read {num_bytes - remaining})"
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_jsonrpc_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read one JSON-RPC message from a binary stream, auto-detecting framing.

    Returns ``(message, detected_framing)`` or ``(None, FRAMING_NDJSON)`` on EOF.
    """
    while True:
        line = stream.readline()
        if not line:
            return None, FRAMING_NDJSON

        stripped = line.strip()
        if not stripped:
            continue

        if stripped.startswith((b"{", b"[")):
            parsed = json.loads(stripped.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Expected JSON-RPC object message.")
            return parsed, FRAMING_NDJSON

        if b":" in line:
            headers: dict[str, str] = {}
            current_line = line
            while True:
                if current_line in (b"\r\n", b"\n", b""):
                    break
                decoded = current_line.decode("ascii", errors="replace").strip()
                if ":" in decoded:
                    key, val = decoded.split(":", 1)
                    headers[key.strip().lower()] = val.strip()
                current_line = stream.readline()
                if not current_line:
                    break

            length_raw = headers.get("content-length")
            if length_raw is None:
                raise ValueError("Missing Content-Length header in framed JSON-RPC message.")
            content_length = int(length_raw)
            if content_length < 0:
                raise ValueError(f"Invalid Content-Length: {content_length}")
            body = _read_exact(stream, content_length)
            parsed = json.loads(body.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Expected JSON-RPC object message.")
            return parsed, FRAMING_CONTENT_LENGTH

        raise ValueError("Unrecognized JSON-RPC frame line.")


def write_jsonrpc_message(
    stream: BinaryIO,
    message: dict[str, Any],
    *,
    framing: str = FRAMING_NDJSON,
) -> None:
    """Serialize and flush one JSON-RPC message using NDJSON or Content-Length framing."""
    body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == FRAMING_CONTENT_LENGTH:
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        stream.write(header + body)
    else:
        stream.write(body + b"\n")
    stream.flush()


def _id_key(msg_id: Any) -> tuple[str, Any]:
    """Build a collision-free key for JSON-RPC request IDs (e.g. int 1 vs str '1')."""
    return (type(msg_id).__name__, msg_id)


class MCPFirewallProxy:
    """Bidirectional MCP stdio JSON-RPC 2.0 proxy enforcing AgentFirewall policies."""

    BLOCKED_REQUEST_CODE = -32001
    BLOCKED_RESPONSE_CODE = -32002

    def __init__(
        self,
        upstream_cmd: Sequence[str] | None = None,
        *,
        firewall: AgentFirewall | None = None,
        framing: str = FRAMING_AUTO,
        env: dict[str, str] | None = None,
        cwd: str | Path | None = None,
    ) -> None:
        if framing not in (FRAMING_AUTO, FRAMING_NDJSON, FRAMING_CONTENT_LENGTH):
            raise ValueError(
                f"Unsupported framing '{framing}'. Expected auto, ndjson, or content_length."
            )
        self.upstream_cmd: list[str] = list(upstream_cmd) if upstream_cmd else []
        self.firewall: AgentFirewall = firewall if firewall is not None else AgentFirewall()
        self.framing: str = framing
        self.env: dict[str, str] | None = env
        self.cwd: str | Path | None = cwd

        self._detected_client_framing: str = (
            FRAMING_NDJSON if framing == FRAMING_AUTO else framing
        )
        self._detected_upstream_framing: str = (
            FRAMING_NDJSON if framing == FRAMING_AUTO else framing
        )
        self._pending_tool_calls: dict[tuple[str, Any], str] = {}
        self._pending_lock = threading.Lock()
        self._client_out_lock = threading.Lock()
        self._upstream_in_lock = threading.Lock()

    def handle_client_message(
        self, message: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect one client -> upstream JSON-RPC message.

        Returns ``(forward_to_upstream, immediate_reply_to_client)``.
        Non-``tools/call`` messages are forwarded transparently.
        """
        if message.get("method") != "tools/call":
            return message, None

        msg_id = message.get("id")
        params_raw = message.get("params")
        params = params_raw if isinstance(params_raw, dict) else {}
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}

        request_id = str(msg_id) if msg_id is not None else None
        decision, sanitized_args = self.firewall.inspect_tool_call(
            tool_name,
            arguments,
            request_id=request_id,
            context={"transport": "mcp_stdio"},
        )

        if not decision.allowed or decision.action == Action.BLOCK:
            if msg_id is None:
                return None, None
            error_reply: dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": self.BLOCKED_REQUEST_CODE,
                    "message": "Blocked by Pre-Execution Agent Firewall",
                    "data": decision.to_safe_dict(),
                },
            }
            return None, error_reply

        if msg_id is not None:
            with self._pending_lock:
                self._pending_tool_calls[_id_key(msg_id)] = tool_name

        if decision.action == Action.REDACT:
            updated_params = dict(params)
            updated_params["arguments"] = sanitized_args
            updated_message = dict(message)
            updated_message["params"] = updated_params
            return updated_message, None

        return message, None

    def handle_upstream_message(self, message: dict[str, Any]) -> dict[str, Any]:
        """Inspect one upstream -> client JSON-RPC message.

        Matches pending ``tools/call`` responses by JSON-RPC ``id`` and inspects
        their ``result`` payload (including MCP ``result.content[].text``).
        """
        if "id" not in message or "result" not in message or "error" in message:
            return message

        msg_id = message["id"]
        if msg_id is None:
            return message

        with self._pending_lock:
            tool_name = self._pending_tool_calls.pop(_id_key(msg_id), None)

        if tool_name is None:
            return message

        out_decision, sanitized_result = self.firewall.inspect_tool_result(
            tool_name,
            message["result"],
            request_id=str(msg_id),
            context={"transport": "mcp_stdio"},
        )

        if not out_decision.allowed or out_decision.action == Action.BLOCK:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": self.BLOCKED_RESPONSE_CODE,
                    "message": "Tool output blocked by Agent Firewall",
                    "data": out_decision.to_safe_dict(),
                },
            }

        if out_decision.action == Action.REDACT:
            updated_message = dict(message)
            updated_message["result"] = sanitized_result
            return updated_message

        return message

    def _effective_client_framing(self) -> str:
        if self.framing != FRAMING_AUTO:
            return self.framing
        return self._detected_client_framing

    def _effective_upstream_framing(self) -> str:
        if self.framing != FRAMING_AUTO:
            return self.framing
        return self._detected_upstream_framing

    def _write_to_client(self, client_out: BinaryIO, message: dict[str, Any]) -> None:
        with self._client_out_lock:
            write_jsonrpc_message(
                client_out, message, framing=self._effective_client_framing()
            )

    def _write_to_upstream(self, upstream_in: BinaryIO, message: dict[str, Any]) -> None:
        with self._upstream_in_lock:
            write_jsonrpc_message(
                upstream_in, message, framing=self._effective_upstream_framing()
            )

    def serve_streams(
        self,
        client_in: BinaryIO,
        client_out: BinaryIO,
        upstream_in: BinaryIO,
        upstream_out: BinaryIO,
        *,
        close_upstream_on_eof: bool = True,
        drain_timeout: float = 5.0,
    ) -> None:
        """Pump JSON-RPC traffic bidirectionally between client and upstream streams."""
        stop_event = threading.Event()

        def upstream_reader() -> None:
            while not stop_event.is_set():
                try:
                    msg, detected = read_jsonrpc_message(upstream_out)
                except (EOFError, OSError, ValueError):
                    break
                if msg is None:
                    break
                if self.framing == FRAMING_AUTO:
                    self._detected_upstream_framing = detected
                outgoing = self.handle_upstream_message(msg)
                try:
                    self._write_to_client(client_out, outgoing)
                except (BrokenPipeError, OSError):
                    break

        reader_thread = threading.Thread(
            target=upstream_reader,
            name="mcp-firewall-upstream-reader",
            daemon=True,
        )
        reader_thread.start()

        try:
            while True:
                try:
                    msg, detected = read_jsonrpc_message(client_in)
                except (EOFError, OSError):
                    break
                except ValueError:
                    parse_err = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {
                            "code": -32700,
                            "message": "Parse error",
                        },
                    }
                    try:
                        self._write_to_client(client_out, parse_err)
                    except (BrokenPipeError, OSError):
                        break
                    continue

                if msg is None:
                    break

                if self.framing == FRAMING_AUTO:
                    self._detected_client_framing = detected
                    self._detected_upstream_framing = detected

                forward_msg, immediate_reply = self.handle_client_message(msg)
                if immediate_reply is not None:
                    try:
                        self._write_to_client(client_out, immediate_reply)
                    except (BrokenPipeError, OSError):
                        break
                if forward_msg is not None:
                    try:
                        self._write_to_upstream(upstream_in, forward_msg)
                    except (BrokenPipeError, OSError):
                        break
        finally:
            if close_upstream_on_eof:
                with contextlib.suppress(OSError):
                    upstream_in.close()
            reader_thread.join(timeout=drain_timeout)
            stop_event.set()

    def run(
        self,
        *,
        client_in: BinaryIO | None = None,
        client_out: BinaryIO | None = None,
        drain_timeout: float = 5.0,
    ) -> int:
        """Spawn the upstream MCP server subprocess and proxy stdio until shutdown."""
        if not self.upstream_cmd:
            raise ValueError("MCPFirewallProxy.run() requires a non-empty upstream_cmd.")

        in_stream = client_in if client_in is not None else sys.stdin.buffer
        out_stream = client_out if client_out is not None else sys.stdout.buffer

        proc = subprocess.Popen(
            self.upstream_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,
            env=self.env,
            cwd=str(self.cwd) if self.cwd is not None else None,
        )
        if proc.stdin is None or proc.stdout is None:
            raise RuntimeError("Failed to open stdio pipes to upstream MCP server.")

        try:
            self.serve_streams(
                in_stream,
                out_stream,
                proc.stdin,
                proc.stdout,
                close_upstream_on_eof=True,
                drain_timeout=drain_timeout,
            )
        finally:
            with contextlib.suppress(OSError):
                proc.stdin.close()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
            with contextlib.suppress(OSError):
                proc.stdout.close()

        return int(proc.returncode or 0)


def _split_proxy_argv(argv: Sequence[str]) -> tuple[list[str], list[str] | None]:
    """Split proxy arguments from upstream command on the first '--' separator."""
    args_list = list(argv)
    if "--" in args_list:
        sep = args_list.index("--")
        return args_list[:sep], args_list[sep + 1 :]
    return args_list, None


def build_arg_parser() -> argparse.ArgumentParser:
    """Create CLI parser for the standalone MCP stdio firewall proxy."""
    parser = argparse.ArgumentParser(
        prog="python -m guardrail_toolkit.firewall.mcp_proxy",
        description="MCP stdio JSON-RPC 2.0 Pre-Execution Agent Firewall Proxy.",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Path to JSON ToolkitConfig file (defaults to offline Korean PII + Policy pipeline).",
    )
    parser.add_argument(
        "--audit-log",
        type=str,
        default=None,
        help="Path to zero-raw-content JSONL audit log file.",
    )
    parser.add_argument(
        "--framing",
        choices=[FRAMING_AUTO, FRAMING_NDJSON, FRAMING_CONTENT_LENGTH],
        default=FRAMING_AUTO,
        help="JSON-RPC stdio framing mode (default: auto).",
    )
    parser.add_argument(
        "upstream_cmd",
        nargs=argparse.REMAINDER,
        help="Upstream MCP server command and arguments (preceded by '--').",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for running the MCP stdio firewall proxy."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    proxy_argv, upstream_after_sep = _split_proxy_argv(raw_argv)

    parser = build_arg_parser()
    args = parser.parse_args(proxy_argv)

    if upstream_after_sep is not None:
        upstream_cmd = upstream_after_sep
    else:
        upstream_cmd = list(args.upstream_cmd)
        if upstream_cmd and upstream_cmd[0] == "--":
            upstream_cmd = upstream_cmd[1:]

    if not upstream_cmd:
        parser.error("An upstream MCP server command is required (e.g. -- python server.py).")

    if args.config:
        toolkit_cfg = load_toolkit_config(args.config)
        if args.audit_log is not None:
            toolkit_cfg.firewall.audit_log_path = args.audit_log
    else:
        toolkit_cfg = default_offline_config(audit_log_path=args.audit_log)

    audit_logger = AuditLogger(log_path=toolkit_cfg.firewall.audit_log_path)
    firewall = AgentFirewall.from_config(toolkit_cfg, audit_logger=audit_logger)
    proxy = MCPFirewallProxy(
        upstream_cmd,
        firewall=firewall,
        framing=args.framing,
    )
    return proxy.run()


if __name__ == "__main__":
    raise SystemExit(main())
