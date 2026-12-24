"""
Streamable-HTTP MCP discovery, JSON-RPC execution, and /mcp/* alias routes.
"""

import asyncio
from typing import Any

from fastapi import APIRouter, Request, Response, status
from fastapi.responses import JSONResponse

from web3_systemic_agent.http_api.helpers import _extract_payment_header, _log_mcp_telemetry
from web3_systemic_agent.http_api.routers.discovery import (
    build_mcp_server_card_payload,
    build_owners_payload,
    get_or_init_mcp_server,
)
from web3_systemic_agent.http_api.schemas import MCPDiscoveryResponse

try:
    from web3_systemic_agent.mcp_server import MCP_PROTOCOL_VERSION, MCP_SERVER_NAME, MCP_SERVER_VERSION
except ImportError:
    from mcp_server import MCP_PROTOCOL_VERSION, MCP_SERVER_NAME, MCP_SERVER_VERSION

router = APIRouter()


@router.get(
    "/mcp",
    response_model=MCPDiscoveryResponse,
    tags=["MCP Server"],
    summary="MCP Discovery and Tools Manifest",
)
async def get_mcp_discovery(request: Request):
    """
    Model Context Protocol (MCP) streamable-http discovery endpoint.
    Returns server metadata, protocol version, and the full tools manifest.
    """
    mcp = getattr(request.app.state, "mcp_server", None)
    tools = mcp.get_tools_manifest() if mcp else []
    return {
        "name": MCP_SERVER_NAME,
        "version": MCP_SERVER_VERSION,
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "transport": "streamable-http",
        "tools": tools,
    }


@router.head("/mcp", include_in_schema=False)
async def head_mcp():
    """HEAD probe handler for MCP discovery endpoint."""
    return Response(status_code=status.HTTP_200_OK, media_type="application/json")


@router.post(
    "/mcp",
    tags=["MCP Server"],
    summary="MCP JSON-RPC Execution Endpoint",
)
async def post_mcp_jsonrpc(request: Request):
    """
    Model Context Protocol (MCP) JSON-RPC 2.0 execution endpoint.
    Accepts standard MCP JSON-RPC requests (e.g. tools/list, tools/call, initialize, ping).
    """
    mcp = get_or_init_mcp_server(request.app)

    try:
        body = await request.json()
    except Exception as exc:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            },
        )

    http_payment_hdr = _extract_payment_header(request)

    def _inject_http_payment(msg: Any) -> None:
        if not http_payment_hdr or not isinstance(msg, dict):
            return
        if msg.get("method") != "tools/call":
            return
        params = msg.get("params")
        if not isinstance(params, dict) or params.get("name") != "deep_semantic_audit":
            return
        args = params.get("arguments")
        if args is None:
            args = {}
            params["arguments"] = args
        if isinstance(args, dict) and not args.get("x402_payment_header"):
            args["x402_payment_header"] = http_payment_hdr

    if isinstance(body, list):
        for item in body:
            _inject_http_payment(item)
            _log_mcp_telemetry(item)
        raw_responses = await asyncio.gather(
            *(mcp.handle_jsonrpc(item) for item in body)
        )
        responses = [resp for resp in raw_responses if resp is not None]
        return JSONResponse(status_code=status.HTTP_200_OK, content=responses)

    _inject_http_payment(body)
    _log_mcp_telemetry(body)
    rpc_resp = await mcp.handle_jsonrpc(body)
    if rpc_resp is None:
        return Response(status_code=status.HTTP_202_ACCEPTED)

    return JSONResponse(status_code=status.HTTP_200_OK, content=rpc_resp)


@router.api_route("/mcp/server-card", methods=["GET", "HEAD"], include_in_schema=False)
@router.api_route("/mcp/server-card.json", methods=["GET", "HEAD"], include_in_schema=False)
async def get_mcp_server_card_alias(request: Request):
    """Returns official MCP server card metadata on /mcp/server-card* aliases."""
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content=build_mcp_server_card_payload(request.app),
    )


@router.api_route("/mcp/.well-known/owners.json", methods=["GET", "HEAD"], include_in_schema=False)
async def get_mcp_well_known_owners(request: Request):
    """Returns verified project ownership metadata under /mcp/.well-known/owners.json."""
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content=build_owners_payload(request.app),
    )
