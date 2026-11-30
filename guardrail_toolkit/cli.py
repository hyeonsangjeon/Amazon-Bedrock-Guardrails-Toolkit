"""Command-line interface for guardrail-toolkit."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from guardrail_toolkit.backends.base import create_backend, default_registry
from guardrail_toolkit.config import (
    build_pipeline_from_config,
    default_offline_config,
    load_toolkit_config,
)
from guardrail_toolkit.firewall.audit import AuditLogger
from guardrail_toolkit.firewall.core import AgentFirewall
from guardrail_toolkit.firewall.mcp_proxy import (
    FRAMING_AUTO,
    FRAMING_CONTENT_LENGTH,
    FRAMING_NDJSON,
    MCPFirewallProxy,
)


def _cmd_check(args: argparse.Namespace) -> int:
    if args.text is not None:
        text = args.text
    elif args.file is not None:
        text = Path(args.file).read_text(encoding="utf-8")
    elif not sys.stdin.isatty():
        text = sys.stdin.read()
    else:
        print("Error: provide --text, --file, or piped stdin input.", file=sys.stderr)
        return 2

    if args.backend:
        backend = create_backend(args.backend)
    elif args.config:
        cfg = load_toolkit_config(args.config)
        backend = build_pipeline_from_config(cfg)
    else:
        backend = build_pipeline_from_config(default_offline_config())

    if args.stage == "output":
        decision = backend.evaluate_output(text)
    else:
        decision = backend.evaluate_input(text)

    safe_payload = decision.to_safe_dict()
    if args.json:
        print(json.dumps(safe_payload, ensure_ascii=False, indent=2))
    else:
        status = decision.action.value.upper()
        reasons = ", ".join(decision.reasons) if decision.reasons else "none"
        pii_types = ", ".join(safe_payload["pii_types"]) if safe_payload["pii_types"] else "none"
        print(
            f"Decision: {status} (allowed={decision.allowed}) | "
            f"backend={decision.backend} | mode={decision.execution_mode.value} | "
            f"latency={decision.latency_ms:.3f}ms"
        )
        print(f"Reasons: {reasons} | PII types: {pii_types}")

    return 0 if decision.allowed else 1


def _cmd_backends(args: argparse.Namespace) -> int:
    results: list[dict[str, Any]] = []
    for name in default_registry.list_names():
        try:
            backend = create_backend(name)
            health = backend.healthcheck()
            health.setdefault("backend", name)
            health["registered_name"] = name
            results.append(health)
        except Exception as exc:
            results.append(
                {
                    "registered_name": name,
                    "backend": name,
                    "ready": False,
                    "error": type(exc).__name__,
                }
            )

    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        print(f"{'NAME':<22} {'READY':<7} {'MODE':<20} {'NETWORK':<8} DETAILS")
        for item in results:
            ready_str = "yes" if item.get("ready") else "no"
            mode_str = str(item.get("execution_mode", "-"))
            net_str = (
                "yes"
                if item.get("requires_network") is True
                else ("no" if item.get("requires_network") is False else "-")
            )
            detail = str(item.get("error", ""))
            print(
                f"{item['registered_name']:<22} {ready_str:<7} {mode_str:<20} {net_str:<8} {detail}"
            )
    return 0


def _cmd_mcp_proxy(
    args: argparse.Namespace, upstream_override: list[str] | None
) -> int:
    if upstream_override is not None:
        upstream_cmd = upstream_override
    else:
        upstream_cmd = list(args.upstream_cmd)
        if upstream_cmd and upstream_cmd[0] == "--":
            upstream_cmd = upstream_cmd[1:]

    if not upstream_cmd:
        print(
            "Error: mcp-proxy requires an upstream command after '--' "
            "(e.g. guardrail-toolkit mcp-proxy -- python server.py).",
            file=sys.stderr,
        )
        return 2

    if args.config:
        cfg = load_toolkit_config(args.config)
        if args.audit_log is not None:
            cfg.firewall.audit_log_path = args.audit_log
    else:
        cfg = default_offline_config(audit_log_path=args.audit_log)

    audit_logger = AuditLogger(log_path=cfg.firewall.audit_log_path)
    firewall = AgentFirewall.from_config(cfg, audit_logger=audit_logger)
    proxy = MCPFirewallProxy(upstream_cmd, firewall=firewall, framing=args.framing)
    return proxy.run()


def _cmd_eval(args: argparse.Namespace) -> int:
    runner_module = importlib.import_module("guardrail_toolkit.eval.runner")
    runner_argv = ["--mode", args.mode, "--output-dir", args.output_dir]
    if args.update_docs_svg:
        runner_argv.append("--update-docs-svg")
    result = runner_module.main(runner_argv)
    return int(result) if isinstance(result, int) else 0


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level guardrail-toolkit argparse parser."""
    parser = argparse.ArgumentParser(
        prog="guardrail-toolkit",
        description="Multi-backend Pre-Execution Agent Firewall, MCP stdio proxy, and Eval CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser(
        "check",
        help="Evaluate a text snippet or file against a guardrail pipeline (exit 0=allow, 1=block).",
    )
    input_group = check_parser.add_mutually_exclusive_group()
    input_group.add_argument("--text", type=str, default=None, help="Inline text to inspect.")
    input_group.add_argument(
        "--file", type=str, default=None, help="Path to UTF-8 text file to inspect."
    )
    check_parser.add_argument(
        "--config", type=str, default=None, help="Path to JSON ToolkitConfig file."
    )
    check_parser.add_argument(
        "--backend", type=str, default=None, help="Single registered backend name to run."
    )
    check_parser.add_argument(
        "--stage",
        choices=["input", "output"],
        default="input",
        help="Evaluation stage (default: input).",
    )
    check_parser.add_argument(
        "--json", action="store_true", help="Emit zero-raw-content JSON decision output."
    )

    backends_parser = subparsers.add_parser(
        "backends",
        help="List registered guardrail backends and run readiness healthchecks.",
    )
    backends_parser.add_argument(
        "--json", action="store_true", help="Emit healthcheck report as JSON."
    )

    proxy_parser = subparsers.add_parser(
        "mcp-proxy",
        help="Run the MCP stdio JSON-RPC 2.0 Pre-Execution Agent Firewall proxy.",
    )
    proxy_parser.add_argument(
        "--config", type=str, default=None, help="Path to JSON ToolkitConfig file."
    )
    proxy_parser.add_argument(
        "--audit-log", type=str, default=None, help="Path to zero-raw-content JSONL audit log."
    )
    proxy_parser.add_argument(
        "--framing",
        choices=[FRAMING_AUTO, FRAMING_NDJSON, FRAMING_CONTENT_LENGTH],
        default=FRAMING_AUTO,
        help="JSON-RPC stdio framing mode (default: auto).",
    )
    proxy_parser.add_argument(
        "upstream_cmd",
        nargs=argparse.REMAINDER,
        help="Upstream MCP server command and arguments (preceded by '--').",
    )

    eval_parser = subparsers.add_parser(
        "eval",
        help="Run reproducible offline or live guardrail evaluation suite.",
    )
    eval_parser.add_argument(
        "--mode",
        choices=["offline", "live"],
        default="offline",
        help="Evaluation mode (default: offline).",
    )
    eval_parser.add_argument(
        "--output-dir",
        type=str,
        default="results",
        help="Directory to write evaluation artifacts (default: results).",
    )
    eval_parser.add_argument(
        "--update-docs-svg",
        action="store_true",
        help="Update docs Pareto chart SVG after evaluation.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `guardrail-toolkit`."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    upstream_override: list[str] | None = None

    if "mcp-proxy" in raw_argv and "--" in raw_argv:
        cmd_idx = raw_argv.index("mcp-proxy")
        sep_idx = raw_argv.index("--")
        if cmd_idx < sep_idx:
            upstream_override = raw_argv[sep_idx + 1 :]
            raw_argv = raw_argv[:sep_idx]

    parser = build_parser()
    args = parser.parse_args(raw_argv)

    if args.command == "check":
        return _cmd_check(args)
    if args.command == "backends":
        return _cmd_backends(args)
    if args.command == "mcp-proxy":
        return _cmd_mcp_proxy(args, upstream_override)
    if args.command == "eval":
        return _cmd_eval(args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
