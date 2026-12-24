"""
Discovery, health, crawler/well-known manifests, live feed, and contract report routes.
"""

import asyncio
from datetime import datetime, timezone
import logging
from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse
from web3 import Web3

from web3_systemic_agent.http_api.helpers import _get_public_url, resolve_api_symbol
from web3_systemic_agent.http_api.rendering import (
    _build_contract_report_context,
    _build_feed_item,
    _build_landing_html,
    _build_report_html,
    _build_report_svg,
    _wants_html_response,
)
from web3_systemic_agent.http_api.schemas import (
    ContractReportResponse,
    HealthCheckResponse,
    RecentFeedResponse,
    ServiceDiscoveryResponse,
    SimpleHealthResponse,
)
from web3_systemic_agent.http_api.static_docs import (
    ICON_SVG_CONTENT,
    LLMS_FULL_TXT_CONTENT,
    LLMS_TXT_CONTENT,
    ROBOTS_TXT_CONTENT,
    SECURITY_TXT_CONTENT,
)

try:
    from web3_systemic_agent.chain_inspector import ChainInspector
    from web3_systemic_agent.engine import ConditionAgentEngine
    from web3_systemic_agent.mcp_server import MCP_PROTOCOL_VERSION, Web3SystemicMCPServer
    from web3_systemic_agent.semantic_evaluator import GeminiSemanticEvaluator, OpenAISemanticEvaluator
    from web3_systemic_agent.storage import AgentStorage
    from web3_systemic_agent.x402_payment import (
        X402Config,
        build_bazaar_discovery_extension,
        usdc_to_atomic,
    )
except ImportError:
    from chain_inspector import ChainInspector
    from engine import ConditionAgentEngine
    from mcp_server import MCP_PROTOCOL_VERSION, Web3SystemicMCPServer
    from semantic_evaluator import GeminiSemanticEvaluator, OpenAISemanticEvaluator
    from storage import AgentStorage
    from x402_payment import (
        X402Config,
        build_bazaar_discovery_extension,
        usdc_to_atomic,
    )

logger = logging.getLogger(__name__)
router = APIRouter()


def get_or_init_mcp_server(app_instance: FastAPI) -> Web3SystemicMCPServer:
    """Return app.state.mcp_server, lazily initializing it if missing."""
    mcp: Optional[Web3SystemicMCPServer] = getattr(app_instance.state, "mcp_server", None)
    if mcp is None:
        mcp = Web3SystemicMCPServer(
            engine=getattr(app_instance.state, "engine", None),
            remote_mode=False,
        )
        app_instance.state.mcp_server = mcp
    return mcp


def build_mcp_server_card_payload(app_instance: FastAPI) -> Dict[str, Any]:
    """Build the canonical MCP server card payload."""
    public_url = _get_public_url()
    mcp = get_or_init_mcp_server(app_instance)
    return {
        "serverInfo": {
            "name": "io.github.RafaCoelho33/web3-systemic-agent",
            "title": "Web3 Systemic Agent",
            "version": "1.0.2",
        },
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "websiteUrl": public_url,
        "icons": [
            {
                "src": f"{public_url}/icon.svg",
                "mimeType": "image/svg+xml",
                "sizes": ["any"],
            }
        ],
        "transport": "streamable-http",
        "remotes": [
            {
                "type": "streamable-http",
                "url": f"{public_url}/mcp",
            }
        ],
        "authentication": {
            "required": False,
            "schemes": ["none", "x402"],
        },
        "tools": mcp.get_tools_manifest(),
        "resources": mcp.get_resources_manifest(),
        "prompts": mcp.get_prompts_manifest(),
    }


def build_owners_payload(app_instance: FastAPI) -> Dict[str, Any]:
    """Build verified project ownership metadata payload."""
    x402_cfg: X402Config = getattr(app_instance.state, "x402_config", None) or X402Config()
    return {
        "owners": [
            {
                "handle": "RafaCoelho33",
                "github": "https://github.com/RafaCoelho33",
                "repository": "https://github.com/RafaCoelho33/web3-systemic-agent",
                "wallet": x402_cfg.pay_to_address,
                "network": x402_cfg.network,
                "verified": True,
            }
        ]
    }


@router.get(
    "/",
    response_model=ServiceDiscoveryResponse,
    tags=["Monitoring"],
    summary="Service Discovery and Root Status",
)
async def root(request: Request, format: Optional[str] = None):
    """
    Root discovery endpoint supporting content negotiation:
    serves interactive HTML landing page & playground for browsers (?format=html or Accept: text/html),
    and canonical JSON ServiceDiscoveryResponse for programmatic clients.
    """
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    if _wants_html_response(request, format):
        return HTMLResponse(
            content=_build_landing_html(_get_public_url(), x402_cfg),
            status_code=status.HTTP_200_OK,
        )

    if getattr(request.app.state, "public_evaluate_only", False):
        endpoints = {
            "openapi": "/openapi.json",
            "health": "/health",
            "validate_rule": "/rules/validate",
            "evaluate": "/evaluate",
            "audit": "/audit",
            "preflight": "/preflight",
            "deep_audit": "/audit/deep",
            "token_check": "/token/check",
            "feed_recent": "/feed/recent",
            "report_template": "/report/{chain_id}/{address}",
            "evaluate_batch": "/rules/evaluate-batch",
            "enqueue_job": "/rules/enqueue",
            "mcp": "/mcp",
            "llms_txt": "/llms.txt",
            "well_known_x402": "/.well-known/x402",
            "mcp_server_card": "/.well-known/mcp/server-card.json",
            "agent_card": "/.well-known/agent.json",
        }
    else:
        endpoints = {
            "swagger_docs": "/docs",
            "openapi": "/openapi.json",
            "health": "/health",
            "validate_rule": "/rules/validate",
            "evaluate": "/evaluate",
            "audit": "/audit",
            "preflight": "/preflight",
            "deep_audit": "/audit/deep",
            "token_check": "/token/check",
            "feed_recent": "/feed/recent",
            "report_template": "/report/{chain_id}/{address}",
            "evaluate_batch": "/rules/evaluate-batch",
            "enqueue_job": "/rules/enqueue",
            "governance_audit": "/governance/audit-proposals",
            "metrics_summary": "/metrics/summary",
            "payments_ledger": "/payments",
            "error_logs": "/logs/errors",
            "mcp": "/mcp",
            "llms_txt": "/llms.txt",
            "well_known_x402": "/.well-known/x402",
            "mcp_server_card": "/.well-known/mcp/server-card.json",
            "agent_card": "/.well-known/agent.json",
        }
    return {
        "service": "Web3 Condition-Action Trigger Agent",
        "version": "1.0.2",
        "status": "online",
        "x402_enabled": x402_cfg.enabled,
        "x402_network": x402_cfg.network,
        "price_per_eval_usdc": x402_cfg.price_per_eval_usdc,
        "pay_to_address": x402_cfg.pay_to_address,
        "endpoints": endpoints,
    }


@router.head("/", include_in_schema=False)
async def head_root():
    """HEAD probe handler for root discovery endpoint."""
    return Response(status_code=status.HTTP_200_OK, media_type="application/json")


@router.get(
    "/feed/recent",
    response_model=RecentFeedResponse,
    tags=["Monitoring"],
    summary="Live Autonomous Contract & Pool Security Feed",
)
async def get_recent_feed(request: Request, limit: int = 20, source: Optional[str] = None):
    """Public free feed of recently audited smart contracts, DEX pools, and tokens."""
    clamped_limit = max(1, min(int(limit), 50))
    storage_inst: Optional[AgentStorage] = getattr(request.app.state, "storage", None)
    rows: List[Dict[str, Any]] = []
    if storage_inst is not None and hasattr(storage_inst, "get_recent_feed_evaluations"):
        rows = await storage_inst.get_recent_feed_evaluations(
            limit=max(clamped_limit * 2, 20)
        )

    if source is not None and source.strip():
        source_filter = source.strip().lower()
        rows = [
            r for r in rows
            if str(r.get("source") or "").strip().lower() == source_filter
        ]

    public_url = _get_public_url()
    items = [_build_feed_item(row, public_url) for row in rows[:clamped_limit]]
    return {
        "service": "Web3 Systemic Agent",
        "count": len(items),
        "items": items,
    }


@router.head("/feed/recent", include_in_schema=False)
async def head_recent_feed():
    """HEAD probe handler for public security feed."""
    return Response(status_code=status.HTTP_200_OK, media_type="application/json")


@router.get(
    "/report/{chain_id}/{address}/card.svg",
    tags=["Monitoring"],
    summary="Shareable OpenGraph SVG Security Card",
)
async def get_contract_report_card_svg(chain_id: int, address: str, request: Request):
    """Render a 1200x630 SVG OpenGraph badge card for a target contract on a chain."""
    if not Web3.is_address(address):
        raise HTTPException(
            status_code=422,
            detail=f"Invalid EVM address: {address}",
        )
    checksum_addr = Web3.to_checksum_address(address)
    report_ctx = await _build_contract_report_context(request.app, chain_id, checksum_addr)
    svg_str = _build_report_svg(report_ctx)
    return Response(
        content=svg_str,
        media_type="image/svg+xml",
        headers={"Cache-Control": "public, max-age=300"},
    )


@router.head("/report/{chain_id}/{address}/card.svg", include_in_schema=False)
async def head_contract_report_card_svg(chain_id: int, address: str):
    """HEAD probe handler for shareable SVG security card."""
    if not Web3.is_address(address):
        raise HTTPException(
            status_code=422,
            detail=f"Invalid EVM address: {address}",
        )
    return Response(
        status_code=status.HTTP_200_OK,
        media_type="image/svg+xml",
        headers={"Cache-Control": "public, max-age=300"},
    )


@router.get(
    "/report/{chain_id}/{address}",
    response_model=ContractReportResponse,
    tags=["Monitoring"],
    summary="Shareable Contract Security Report (HTML or JSON)",
)
async def get_contract_report(
    chain_id: int,
    address: str,
    request: Request,
    format: Optional[str] = None,
):
    """
    Returns a shareable contract security report combining evaluation history and
    cached static bytecode analysis (HTML with OpenGraph meta tags for browsers,
    structured JSON for programmatic callers).
    """
    if not Web3.is_address(address):
        raise HTTPException(
            status_code=422,
            detail=f"Invalid EVM address: {address}",
        )
    checksum_addr = Web3.to_checksum_address(address)
    report_ctx = await _build_contract_report_context(request.app, chain_id, checksum_addr)

    if _wants_html_response(request, format):
        return HTMLResponse(
            content=_build_report_html(report_ctx, _get_public_url()),
            status_code=status.HTTP_200_OK,
        )

    return {
        "address": report_ctx["address"],
        "chain_id": report_ctx["chain_id"],
        "chain_name": report_ctx["chain_name"],
        "evaluated": report_ctx["evaluated"],
        "latest_decision": report_ctx["latest_decision"],
        "risk_score": report_ctx["risk_score"],
        "verdict_badge": report_ctx["verdict_badge"],
        "bytecode_cached": report_ctx["bytecode_cached"],
        "bytecode_size_bytes": report_ctx["bytecode_size_bytes"],
        "selectors_count": report_ctx["selectors_count"],
        "high_risk_signatures": report_ctx["high_risk_signatures"],
        "honeypot_analysis": report_ctx["honeypot_analysis"],
        "rule_id": report_ctx["rule_id"],
        "source": report_ctx["source"],
        "stage1_passed": report_ctx["stage1_passed"],
        "llm_invoked": report_ctx["llm_invoked"],
        "created_at": report_ctx["created_at"],
        "report_url": report_ctx["report_url"],
        "card_svg_url": report_ctx["card_svg_url"],
        "token_check_x402_url": report_ctx["token_check_x402_url"],
        "audit_x402_url": report_ctx["audit_x402_url"],
        "deep_audit_x402_url": report_ctx["deep_audit_x402_url"],
    }


@router.head("/report/{chain_id}/{address}", include_in_schema=False)
async def head_contract_report(chain_id: int, address: str):
    """HEAD probe handler for shareable contract security report."""
    if not Web3.is_address(address):
        raise HTTPException(
            status_code=422,
            detail=f"Invalid EVM address: {address}",
        )
    return Response(status_code=status.HTTP_200_OK, media_type="application/json")


@router.get("/favicon.ico", include_in_schema=False)
async def favicon():
    """Silent favicon handler returning 204 No Content to avoid browser 404 noise."""
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.api_route("/robots.txt", methods=["GET", "HEAD"], include_in_schema=False)
async def get_robots_txt():
    """Returns robots.txt rules for search engine and AI crawlers."""
    return Response(content=ROBOTS_TXT_CONTENT, media_type="text/plain; charset=utf-8")


@router.api_route("/llms.txt", methods=["GET", "HEAD"], include_in_schema=False)
async def get_llms_txt():
    """Returns concise Markdown guide teaching LLMs how to use the Web3 Systemic Agent."""
    return Response(content=LLMS_TXT_CONTENT, media_type="text/plain; charset=utf-8")


@router.api_route("/llms-full.txt", methods=["GET", "HEAD"], include_in_schema=False)
async def get_llms_full_txt():
    """Returns comprehensive Markdown guide teaching LLMs how to use the Web3 Systemic Agent."""
    return Response(content=LLMS_FULL_TXT_CONTENT, media_type="text/plain; charset=utf-8")


@router.api_route("/icon.svg", methods=["GET", "HEAD"], include_in_schema=False)
@router.api_route("/favicon.svg", methods=["GET", "HEAD"], include_in_schema=False)
async def get_icon_svg():
    """Returns static server SVG icon."""
    return Response(content=ICON_SVG_CONTENT, media_type="image/svg+xml")


@router.api_route("/.well-known/mcp/server-card.json", methods=["GET", "HEAD"], include_in_schema=False)
@router.api_route("/.well-known/mcp.json", methods=["GET", "HEAD"], include_in_schema=False)
async def get_well_known_mcp_server_card(request: Request):
    """Returns official MCP server card metadata."""
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content=build_mcp_server_card_payload(request.app),
    )


@router.api_route("/.well-known/agent.json", methods=["GET", "HEAD"], include_in_schema=False)
@router.api_route("/.well-known/agent-card.json", methods=["GET", "HEAD"], include_in_schema=False)
async def get_agent_card(request: Request):
    """Returns Agent-to-Agent (A2A) agent discovery card."""
    public_url = _get_public_url()
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    mcp = get_or_init_mcp_server(request.app)

    agent_card = {
        "name": "Web3 Systemic Agent",
        "id": "io.github.RafaCoelho33/web3-systemic-agent",
        "version": "1.0.2",
        "description": (
            "Autonomous Web3 Security and Governance Auditor Agent with Two-Stage "
            "Hybrid Architecture (zero-cost on-chain gatekeeping + Gemini LLM semantic audits) "
            "and x402 Bazaar Micropayments."
        ),
        "url": public_url,
        "capabilities": {
            "mcp": True,
            "x402": True,
            "streaming": False,
        },
        "payment": {
            "protocol": "x402",
            "network": x402_cfg.network,
            "price_usdc": x402_cfg.price_per_eval_usdc,
            "pay_to_address": x402_cfg.pay_to_address,
        },
        "endpoints": {
            "mcp": "/mcp",
            "evaluate": "/evaluate",
            "audit": "/audit",
            "preflight": f"{public_url}/preflight",
            "deep_audit": f"{public_url}/audit/deep",
            "token_check": f"{public_url}/token/check",
            "validate_rule": "/rules/validate",
            "llms_txt": "/llms.txt",
            "well_known_x402": "/.well-known/x402",
            "server_card": "/.well-known/mcp/server-card.json",
        },
        "skills": mcp.get_tools_manifest(),
    }
    return JSONResponse(status_code=status.HTTP_200_OK, content=agent_card)


@router.api_route("/.well-known/owners.json", methods=["GET", "HEAD"], include_in_schema=False)
async def get_well_known_owners(request: Request):
    """Returns verified project ownership metadata (GitHub + payout wallet)."""
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content=build_owners_payload(request.app),
    )


@router.api_route("/.well-known/glama.json", methods=["GET", "HEAD"], include_in_schema=False)
async def get_well_known_glama():
    """Returns Glama MCP directory discovery manifest."""
    public_url = _get_public_url()
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "$schema": "https://glama.ai/mcp/schemas/server.json",
            "name": "web3-systemic-agent",
            "description": (
                "Autonomous Web3 Security and Governance Auditor MCP Server. Provides 5 free Stage 1 "
                "on-chain analysis tools (contract selectors, honeypot detection, Snapshot DAO scanning, "
                "preflight transaction firewall, EIP-1967 proxy & verified source inspection), 1 paid "
                "Stage 2 Deep Semantic LLM Audit tool ($0.015 standard / $0.25 deep proxy + verified source "
                "audit via x402 USDC on Base), plus MCP resources and prompts."
            ),
            "maintainers": ["RafaCoelho33"],
            "homepage": public_url,
            "repository": "https://github.com/RafaCoelho33/web3-systemic-agent",
            "capabilities": {
                "tools": True,
                "resources": True,
                "prompts": True,
            },
        },
    )


@router.api_route("/.well-known/x402", methods=["GET", "HEAD"], include_in_schema=False)
async def get_well_known_x402(request: Request):
    """Returns standard x402 Bazaar protocol auto-discovery specification."""
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    token_name = "USD Coin" if x402_cfg.network == "eip155:8453" else "USDC"
    public_url = _get_public_url()

    resource_endpoints = [
        (
            "/evaluate",
            x402_cfg.price_per_eval_usdc,
            "Web3 Security & Governance Audit for /evaluate — EVM Pre-Transaction Security Firewall, Calldata Decoder & DAO Proposal Risk Auditor (Base, Ethereum, Arbitrum, Optimism)",
        ),
        (
            "/audit",
            x402_cfg.price_per_eval_usdc,
            "Web3 Security & Governance Audit for /audit — EVM Pre-Transaction Security Firewall, Calldata Decoder & DAO Proposal Risk Auditor (Base, Ethereum, Arbitrum, Optimism)",
        ),
        (
            "/preflight",
            x402_cfg.price_per_preflight_usdc,
            "Web3 Preflight Transaction Security Firewall for /preflight — Pre-sign Simulation, Approval Screening & Prompt Injection Defense",
        ),
        (
            "/audit/deep",
            x402_cfg.price_per_deep_audit_usdc,
            "Web3 Deep Source & Proxy Smart Contract Audit for /audit/deep — EIP-1967/1822 Proxy State Resolution & Verified Solidity Source Code Evaluation",
        ),
        (
            "/token/check",
            x402_cfg.price_per_token_check_usdc,
            "Web3 Fast Token & Honeypot Scanner for /token/check — Instant EVM Bytecode Honeypot, Tax Trap, Proxy & Sourcify Verification Check",
        ),
    ]

    resources = []
    for path, price_usdc, desc in resource_endpoints:
        full_url = f"{public_url}{path}"
        res_atomic = usdc_to_atomic(price_usdc)
        res_obj = {
            "url": full_url,
            "description": desc,
            "mimeType": "application/json",
            "serviceName": "Web3 Systemic Agent",
            "tags": ["web3-security", "smart-contract-audit", "honeypot-detector", "dao-governance", "base", "evm"],
        }
        resources.append({
            "url": full_url,
            "endpoint": path,
            "price_usdc": price_usdc,
            "amount_atomic": res_atomic,
            "description": res_obj["description"],
            "mimeType": "application/json",
            "serviceName": "Web3 Systemic Agent",
            "tags": res_obj["tags"],
            "accepts": [
                {
                    "scheme": "exact",
                    "network": x402_cfg.network,
                    "amount": str(res_atomic),
                    "maxAmountRequired": str(res_atomic),
                    "amount_usdc": round(price_usdc, 6),
                    "asset": x402_cfg.usdc_contract_address,
                    "usdcAddress": x402_cfg.usdc_contract_address,
                    "payTo": x402_cfg.pay_to_address,
                    "maxTimeoutSeconds": 300,
                    "resource": res_obj,
                    "url": full_url,
                    "description": res_obj["description"],
                    "mimeType": "application/json",
                    "discoverable": True,
                    "extra": {"name": token_name, "version": "2"},
                }
            ],
            "extensions": build_bazaar_discovery_extension(path),
        })

    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={
            "x402Version": 2,
            "service": "Web3 Systemic Agent",
            "network": x402_cfg.network,
            "asset": x402_cfg.asset,
            "pay_to_address": x402_cfg.pay_to_address,
            "price_per_eval_usdc": x402_cfg.price_per_eval_usdc,
            "resources": resources,
        },
    )


@router.api_route("/.well-known/security.txt", methods=["GET", "HEAD"], include_in_schema=False)
@router.api_route("/security.txt", methods=["GET", "HEAD"], include_in_schema=False)
async def get_security_txt():
    """Returns RFC 9116 security vulnerability reporting policy."""
    return Response(content=SECURITY_TXT_CONTENT, media_type="text/plain; charset=utf-8")


@router.head("/health", include_in_schema=False)
async def head_health():
    """HEAD probe handler for health endpoint."""
    return Response(status_code=status.HTTP_200_OK, media_type="application/json")


@router.get(
    "/health",
    response_model=Union[SimpleHealthResponse, HealthCheckResponse],
    tags=["Monitoring"],
)
async def health_check(request: Request, full: bool = False):
    """
    Asynchronously checks service health.

    - If full=False (default): Returns an ultra-lightweight response {"status": "ok"}
      suitable for high-frequency cron jobs and external uptime monitors.
    - If full=True: Probes RPC connectivity across configured EVM networks
      and reports operational status of the semantic evaluation provider and x402 gate.
    """
    if not full:
        return JSONResponse(status_code=status.HTTP_200_OK, content={"status": "ok"})

    active_engine: ConditionAgentEngine = request.app.state.engine
    inspector_cls = resolve_api_symbol("ChainInspector", ChainInspector)

    async def _check_rpc(chain_id: int, url: str) -> tuple[int, bool]:
        inspector = None
        try:
            inspector = inspector_cls(chain_id=chain_id, rpc_url=url, use_cache=False)
            is_conn = await asyncio.wait_for(inspector.verify_connection(), timeout=3.5)
            return chain_id, bool(is_conn)
        except Exception as exc:
            logger.warning(f"Health check RPC failure for chain {chain_id} ({url}): {exc}")
            return chain_id, False
        finally:
            if inspector and hasattr(inspector.w3, "provider") and hasattr(inspector.w3.provider, "disconnect"):
                try:
                    await inspector.w3.provider.disconnect()
                except Exception:
                    pass

    default_rpcs = getattr(inspector_cls, "DEFAULT_RPCS", ChainInspector.DEFAULT_RPCS)
    rpc_tasks = [_check_rpc(cid, url) for cid, url in default_rpcs.items()]
    rpc_results = await asyncio.gather(*rpc_tasks)
    rpc_status = {cid: conn for cid, conn in rpc_results}

    evaluator = active_engine.semantic_evaluator
    evaluator_cls = evaluator.__class__.__name__

    if isinstance(evaluator, GeminiSemanticEvaluator) or evaluator_cls == "GeminiSemanticEvaluator":
        provider_type = "gemini"
        is_mock = False
        model_name = getattr(evaluator, "model_name", getattr(evaluator, "model", "gemini-2.0-flash"))
    elif isinstance(evaluator, OpenAISemanticEvaluator) or evaluator_cls == "OpenAISemanticEvaluator":
        provider_type = "openai"
        is_mock = False
        model_name = getattr(evaluator, "model", "gpt-4o-mini")
    else:
        provider_type = "mock"
        is_mock = True
        model_name = getattr(evaluator, "model_name", getattr(evaluator, "model", None))

    if model_name is not None and not isinstance(model_name, str):
        model_name = None if hasattr(model_name, "_mock_name") else str(model_name)

    if all(rpc_status.values()):
        overall_status = "ok"
    elif any(rpc_status.values()):
        overall_status = "degraded"
    else:
        overall_status = "error"

    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    x402_enabled = bool(x402_cfg.enabled)
    x402_network = x402_cfg.network if x402_enabled else getattr(x402_cfg, "network", None)
    price_per_eval = float(x402_cfg.price_per_eval_usdc)

    return HealthCheckResponse(
        status=overall_status,
        version="1.0.2",
        timestamp=datetime.now(timezone.utc).isoformat(),
        rpc_status=rpc_status,
        semantic_provider=provider_type,
        provider=provider_type,
        is_mock=is_mock,
        model=model_name,
        x402_enabled=x402_enabled,
        x402_network=x402_network,
        price_per_eval_usdc=price_per_eval,
    )
