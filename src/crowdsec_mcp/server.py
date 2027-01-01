"""Token-efficient, zero-dependency MCP server for crowdsec-mcp."""
from __future__ import annotations
import argparse, contextvars, json, logging, os, shutil, subprocess, sys
from pathlib import Path
from typing import Any
from crowdsec_mcp.http_transport import serve_http

logger = logging.getLogger("crowdsec_mcp")
_DRY_RUN: contextvars.ContextVar[bool] = contextvars.ContextVar("_DRY_RUN", default=False)
TOOLS: list[dict[str, Any]] = [
    {
        "name": "crowdsec_status",
        "description": "Check cscli binary availability",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "crowdsec_decisions",
        "description": "List, add, or delete CrowdSec ban decisions (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list",
                        "add",
                        "delete"
                    ]
                },
                "ip": {
                    "type": "string"
                },
                "duration": {
                    "type": "string",
                    "default": "4h"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "crowdsec_alerts",
        "description": "List or inspect CrowdSec security alerts (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "default": 50
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            }
        }
    },
    {
        "name": "crowdsec_bouncers",
        "description": "List registered CrowdSec bouncers (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            }
        }
    },
    {
        "name": "crowdsec_machines",
        "description": "List registered CrowdSec machines (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            }
        }
    },
    {
        "name": "crowdsec_metrics",
        "description": "Inspect CrowdSec parser/bucket metrics (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            }
        }
    }
]

def _check_allowed_path(path: str) -> Path:
    resolved = Path(path).expanduser().resolve()
    raw = os.environ.get("CROWDSEC_MCP_ALLOWED_ROOTS", "").strip()
    if not raw:
        return resolved
    for r in raw.split(os.pathsep):
        if r.strip():
            root = Path(r).expanduser().resolve()
            if resolved == root or root in resolved.parents:
                return resolved
    raise PermissionError(f"Path {resolved} is outside CROWDSEC_MCP_ALLOWED_ROOTS")

def _resolve_bin() -> str | None:
    ov = os.environ.get("CROWDSEC_MCP_BIN", "").strip()
    return (ov if Path(ov).exists() or shutil.which(ov) else None) if ov else shutil.which("cscli")

def _run_cmd(args: list[str], timeout: int = 120) -> str:
    if _DRY_RUN.get():
        return json.dumps({"dry_run": True, "command": ["cscli", *args]})
    exe = _resolve_bin()
    if not exe:
        raise RuntimeError("Required binary 'cscli' not found in PATH")
    proc = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout, check=False)  # nosec B603
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"cscli failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout

def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    dry = bool(args.get("dry_run") or (isinstance(args.get("params"), dict) and args["params"].get("dry_run")))
    tok = _DRY_RUN.set(dry)
    try:
        return _dispatch_inner(name, args)
    finally:
        _DRY_RUN.reset(tok)

def _dispatch_inner(name: str, args: dict[str, Any]) -> Any:
    if name == "crowdsec_status":
        return {"cscli": _resolve_bin()}
    if name == "crowdsec_decisions":
        act = args["action"]
        if act == "list":
            out = _run_cmd(["decisions", "list", "-o", "json"])
            return json.loads(out) if out.strip() else []
        if act == "add":
            out = _run_cmd(["decisions", "add", "--ip", str(args["ip"]).strip(), "--duration", str(args.get("duration") or "4h")])
            return json.loads(out) if _DRY_RUN.get() else {"added": True, "output": out}
        if act == "delete":
            out = _run_cmd(["decisions", "delete", "--ip", str(args["ip"]).strip()])
            return json.loads(out) if _DRY_RUN.get() else {"deleted": True, "output": out}
        raise ValueError(f"Unknown action: {act}")
    if name == "crowdsec_alerts":
        out = _run_cmd(["alerts", "list", "-l", str(int(args.get("limit", 50))), "-o", "json"])
        return json.loads(out) if out.strip() else []
    if name == "crowdsec_bouncers":
        out = _run_cmd(["bouncers", "list", "-o", "json"])
        return json.loads(out) if out.strip() else []
    if name == "crowdsec_machines":
        out = _run_cmd(["machines", "list", "-o", "json"])
        return json.loads(out) if out.strip() else []
    if name == "crowdsec_metrics":
        out = _run_cmd(["metrics", "-o", "json"])
        return json.loads(out) if out.strip() else {}
    raise ValueError(f"Unknown tool: {name}")

def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id, method = req.get("id"), req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "crowdsec-mcp", "version": "0.1.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        p = req.get("params", {})
        try:
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(_dispatch_tool(p.get("name", ""), p.get("arguments", {})), indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

def main() -> None:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--http", action="store_true")
    parser.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8000")))
    args, _ = parser.parse_known_args()
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    if args.http or os.environ.get("MCP_TRANSPORT", "").strip().lower() == "http":
        serve_http(server_name="crowdsec-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host=args.host, port=args.port)
        return
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
