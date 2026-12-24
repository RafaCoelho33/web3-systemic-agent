"""
MCP JSON-RPC 2.0 Dispatcher and Stdio Transport Loop.
"""

import asyncio
import json
import sys
from typing import Any, Dict, Optional

try:
    from web3_systemic_agent.mcp.manifests import (
        MCP_PROTOCOL_VERSION,
        MCP_SERVER_NAME,
        MCP_SERVER_VERSION,
        SUPPORTED_MCP_VERSIONS,
    )
except ImportError:
    from mcp.manifests import (
        MCP_PROTOCOL_VERSION,
        MCP_SERVER_NAME,
        MCP_SERVER_VERSION,
        SUPPORTED_MCP_VERSIONS,
    )


async def handle_jsonrpc(
    server: Any,
    request_data: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """Handles a single JSON-RPC 2.0 request or notification according to MCP specifications."""
    if not isinstance(request_data, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {
                "code": -32600,
                "message": "Invalid Request: expected JSON object",
            },
        }

    req_id = request_data.get("id")
    method = request_data.get("method")

    # 1. initialize
    if method == "initialize":
        params = request_data.get("params")
        if not isinstance(params, dict):
            params = {}
        requested_ver = params.get("protocolVersion")
        negotiated_ver = (
            requested_ver
            if requested_ver in SUPPORTED_MCP_VERSIONS
            else MCP_PROTOCOL_VERSION
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated_ver,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "serverInfo": {
                    "name": MCP_SERVER_NAME,
                    "version": MCP_SERVER_VERSION,
                },
                "instructions": (
                    "Use the five free Stage 1 tools (scan_contract_selectors, check_token_honeypot, "
                    "scan_dao_proposals, preflight_tx_firewall, inspect_proxy_and_source) first for "
                    "zero-cost deterministic screening. Escalate to the paid Stage 2 tool "
                    "(deep_semantic_audit, $0.015 USDC standard / $0.25 USDC deep proxy + verified source "
                    "via x402 on Base) only when high-risk selectors, honeypot traps, upgradeable proxies, "
                    "or suspicious governance calldata are detected."
                ),
            },
        }

    # 2. notifications/initialized (notification - no response)
    if method == "notifications/initialized":
        return None

    # 3. ping
    if method == "ping":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {},
        }

    # 3b. server/discover & rpc.discover
    if method in ("server/discover", "rpc.discover"):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "name": MCP_SERVER_NAME,
                "version": MCP_SERVER_VERSION,
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "tools": server.get_tools_manifest(),
            },
        }

    # 3c. logging/setLevel
    if method == "logging/setLevel":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {},
        }

    # 4. tools/list
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": server.get_tools_manifest(),
            },
        }

    # 5. resources/list
    if method == "resources/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "resources": server.get_resources_manifest(),
            },
        }

    # 5b. resources/read
    if method == "resources/read":
        params = request_data.get("params")
        uri = params.get("uri") if isinstance(params, dict) else None
        if not uri or not isinstance(uri, str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": "Invalid params: 'uri' string is required",
                },
            }
        try:
            data = await server.read_resource(uri)
        except ValueError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": str(exc),
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(data, indent=2, default=str),
                    }
                ]
            },
        }

    # 6. prompts/list
    if method == "prompts/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "prompts": server.get_prompts_manifest(),
            },
        }

    # 6b. prompts/get
    if method == "prompts/get":
        params = request_data.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        if not name or not isinstance(name, str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": "Invalid params: 'name' string is required",
                },
            }
        try:
            prompt_result = server.get_prompt(name, arguments)
        except ValueError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": str(exc),
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": prompt_result,
        }

    # 7. tools/call
    if method == "tools/call":
        params = request_data.get("params")
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": "Invalid params: expected JSON object",
                },
            }

        tool_name = params.get("name")
        if not tool_name or not isinstance(tool_name, str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": "Invalid params: 'name' string is required",
                },
            }

        raw_arguments = params.get("arguments")
        if raw_arguments is not None and not isinstance(raw_arguments, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32602,
                    "message": "Invalid params: 'arguments' must be a JSON object",
                },
            }
        arguments = raw_arguments if raw_arguments is not None else {}

        known_tools = {
            "scan_contract_selectors": server.scan_contract_selectors,
            "check_token_honeypot": server.check_token_honeypot,
            "scan_dao_proposals": server.scan_dao_proposals,
            "deep_semantic_audit": server.deep_semantic_audit,
            "preflight_tx_firewall": server.preflight_tx_firewall,
            "inspect_proxy_and_source": server.inspect_proxy_and_source,
        }

        if tool_name not in known_tools:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": f"Tool '{tool_name}' not found",
                },
            }

        try:
            fn = known_tools[tool_name]
            out = await fn(**arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(out, indent=2, default=str),
                        }
                    ],
                    "structuredContent": out,
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps({"error": str(exc)}),
                        }
                    ],
                    "isError": True,
                },
            }

    # Unrecognized method
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": -32601,
            "message": f"Method '{method}' not found",
        },
    }


async def run_stdio_server(server: Any) -> None:
    """Runs the MCP server over standard I/O (JSON-RPC 2.0)."""
    loop = asyncio.get_running_loop()
    while True:
        line = await loop.run_in_executor(None, sys.stdin.readline)
        if not line:
            break
        raw_text = line.strip()
        if not raw_text:
            continue
        try:
            req_data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err_resp) + "\n")
            sys.stdout.flush()
            continue

        resp = await server.handle_jsonrpc(req_data)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
