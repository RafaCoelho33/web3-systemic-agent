"""
Audit, preflight firewall, token check, rule validation, and batch evaluation routes.
"""

import logging
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from web3 import Web3

from web3_systemic_agent.http_api.helpers import (
    _apply_prompt_injection_guard,
    _extract_payment_header,
    _get_public_url,
    _resolve_supported_chain_id,
    _screen_rule_prompt_injection,
    get_batch_max_items,
    resolve_api_symbol,
)
from web3_systemic_agent.http_api.schemas import RuleValidationResponse, ValidationDetail

try:
    from scripts.block_contract_scanner import (
        extract_selectors_from_bytecode,
        is_high_risk_signature,
    )
except ImportError:
    try:
        from block_contract_scanner import (
            extract_selectors_from_bytecode,
            is_high_risk_signature,
        )
    except ImportError:
        extract_selectors_from_bytecode = None
        is_high_risk_signature = None

try:
    from scripts.dex_pool_monitor import analyze_bytecode_honeypot
except ImportError:
    try:
        from dex_pool_monitor import analyze_bytecode_honeypot
    except ImportError:
        analyze_bytecode_honeypot = None

try:
    from web3_systemic_agent.chain_inspector import ChainInspector
    from web3_systemic_agent.engine import ConditionAgentEngine
    from web3_systemic_agent.mcp_server import _resolve_contract_bytecode
    from web3_systemic_agent.payments.gate import apply_receipt_headers, execute_paid_request
    from web3_systemic_agent.preflight_firewall import PreflightFirewall
    from web3_systemic_agent.schemas import (
        ConditionRulePayload,
        DeepAuditRequest,
        DeterministicCondition,
        FinalAgentResponse,
        PreflightRequest,
        PreflightVerdict,
        SemanticCondition,
        TokenCheckResponse,
    )
    from web3_systemic_agent.source_resolver import ContractSourceResolver
    from web3_systemic_agent.storage import AgentStorage
    from web3_systemic_agent.x402_payment import (
        MockX402Facilitator,
        QuickAuditRequest,
        TokenCheckRequest,
        X402Config,
        build_402_response,
    )
except ImportError:
    from chain_inspector import ChainInspector
    from engine import ConditionAgentEngine
    from mcp_server import _resolve_contract_bytecode
    from payments.gate import apply_receipt_headers, execute_paid_request
    from preflight_firewall import PreflightFirewall
    from schemas import (
        ConditionRulePayload,
        DeepAuditRequest,
        DeterministicCondition,
        FinalAgentResponse,
        PreflightRequest,
        PreflightVerdict,
        SemanticCondition,
        TokenCheckResponse,
    )
    from source_resolver import ContractSourceResolver
    from storage import AgentStorage
    from x402_payment import (
        MockX402Facilitator,
        QuickAuditRequest,
        TokenCheckRequest,
        X402Config,
        build_402_response,
    )

logger = logging.getLogger(__name__)
router = APIRouter()


def _gate_error_response(gate_res: Any, *, rpc_only_503: bool = False) -> JSONResponse:
    """Return the gatekeeper error response, preserving exact 503 RPC message where required."""
    if rpc_only_503 and gate_res.status_code == 503:
        return JSONResponse(
            status_code=503,
            content={
                "error": "ServiceUnavailable",
                "message": "Execution failed due to upstream RPC error. Payment was NOT settled.",
                "payment_settled": False,
            },
        )
    return gate_res.error_response


def _invalid_address_422(message: str, loc: List[str]) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content={
            "error": "RequestValidationError",
            "message": message,
            "details": [
                {
                    "loc": loc,
                    "msg": "Invalid or missing EVM hex address",
                    "type": "value_error",
                }
            ],
        },
    )


@router.post("/rules/validate", response_model=RuleValidationResponse, tags=["Rules"])
async def validate_rule(payload: ConditionRulePayload):
    """
    Performs static, non-blocking pre-validation of a ConditionRulePayload
    without incurring heavy on-chain I/O or LLM costs.
    Flags formatting anomalies, selector mismatches, and semantic policy oversights.
    """
    warnings: List[str] = []

    hex_selector_regex = re.compile(r"^0x[0-9a-fA-F]{8}$")
    if payload.deterministic.required_function_selectors:
        for selector in payload.deterministic.required_function_selectors:
            if not hex_selector_regex.match(selector):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        f"Invalid function selector format '{selector}'. "
                        f"Must be a 10-character hex string starting with '0x' (e.g., '0xa9059cbb')."
                    ),
                )

    calldata = str(payload.context_metadata.get("calldata", "")).strip()
    calldata_selector = None

    if calldata:
        if not calldata.startswith("0x"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Calldata must be a hexadecimal string prefixed with '0x'.",
            )
        inspector_cls = resolve_api_symbol("ChainInspector", ChainInspector)
        calldata_analysis = inspector_cls.inspect_calldata_selector(calldata)
        calldata_selector = calldata_analysis.get("selector")

        if payload.deterministic.required_function_selectors:
            normalized_required = [
                s.lower() for s in payload.deterministic.required_function_selectors
            ]
            if calldata_selector and calldata_selector.lower() not in normalized_required:
                warnings.append(
                    f"Calldata selector '{calldata_selector}' does not match required selectors "
                    f"{normalized_required}. The rule will short-circuit at Stage 1."
                )

    if (
        payload.deterministic.min_value_wei > 0
        and not payload.deterministic.check_native_balance
    ):
        tx_val = int(payload.context_metadata.get("tx_value_wei", 0))
        if tx_val < payload.deterministic.min_value_wei:
            warnings.append(
                f"tx_value_wei ({tx_val}) is below min_value_wei ({payload.deterministic.min_value_wei}). "
                f"The rule will short-circuit at Stage 1 unless target balance check is enabled."
            )

    if payload.semantic.enabled and not payload.semantic.policy_prompt.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Semantic evaluation is enabled but policy_prompt is empty.",
        )

    details = ValidationDetail(
        rule_id=payload.rule_id,
        chain_id=payload.chain_id.value,
        target_address=payload.deterministic.target_address,
        required_selectors=payload.deterministic.required_function_selectors,
        calldata_selector=calldata_selector,
        semantic_enabled=payload.semantic.enabled,
        risk_threshold=payload.semantic.risk_threshold,
        min_value_wei=payload.deterministic.min_value_wei,
    )

    return RuleValidationResponse(
        valid=True,
        message="Rule payload passed pre-validation successfully.",
        details=details,
        warnings=warnings,
    )


@router.get(
    "/evaluate",
    include_in_schema=False,
    tags=["Evaluation"],
    summary="x402 Payment & Bazaar Discovery Metadata",
)
async def evaluate_discovery(request: Request):
    """Returns HTTP 402 Payment Required discovery metadata for /evaluate."""
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    return build_402_response(
        x402_cfg,
        request.url.path,
        x402_cfg.price_per_eval_usdc,
    )


@router.post("/evaluate", response_model=FinalAgentResponse, tags=["Evaluation"])
async def evaluate_rule(
    payload: ConditionRulePayload,
    request: Request,
    response: Response,
):
    """
    Executes the two-stage autonomous agent pipeline for the given rule payload:
    Stage 1: Deterministic on-chain validation via AsyncWeb3.
    Stage 2: LLM semantic policy evaluation (if Stage 1 matches and semantic is enabled).
    """
    active_engine: ConditionAgentEngine = request.app.state.engine
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    storage_inst: Optional[AgentStorage] = getattr(request.app.state, "storage", None)

    screened_payload, injection_findings = _screen_rule_prompt_injection(payload)

    if not x402_cfg.enabled:
        try:
            agent_resp = await active_engine.process_rule(screened_payload, source="evaluate")
            return _apply_prompt_injection_guard(agent_resp, injection_findings)
        except Exception as exc:
            logger.exception(f"Error evaluating rule '{payload.rule_id}': {exc}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Execution error while processing rule '{payload.rule_id}': {str(exc)}",
            )

    facilitator = getattr(request.app.state, "facilitator", None) or MockX402Facilitator()
    gate_res = await execute_paid_request(
        payment_header=_extract_payment_header(request),
        config=x402_cfg,
        endpoint=request.url.path,
        required_usdc=x402_cfg.price_per_eval_usdc,
        handler=lambda: active_engine.process_rule(screened_payload, source="evaluate"),
        facilitator=facilitator,
        storage=storage_inst,
        rule_id=payload.rule_id,
        is_result_error=lambda resp: (
            resp.deterministic_check.error
            if resp.deterministic_check.error is not None
            else None
        ),
        error_context={"path": str(request.url.path)},
    )
    if not gate_res.ok:
        return gate_res.error_response

    apply_receipt_headers(response, gate_res)
    agent_resp = _apply_prompt_injection_guard(gate_res.result, injection_findings)
    agent_resp.payment = gate_res.receipt
    return agent_resp


@router.get(
    "/audit",
    response_model=FinalAgentResponse,
    tags=["Evaluation"],
    summary="x402 Quick Audit Discovery & Execution",
)
async def audit_discovery(
    request: Request,
    response: Response,
    address: Optional[str] = None,
    target_address: Optional[str] = None,
    contract_address: Optional[str] = None,
    chain_id: int = 8453,
    proposal_description: Optional[str] = None,
    calldata: str = "0x",
):
    """
    Executes a Quick Contract Audit when target address is passed via query parameters
    (and x402 is disabled or payment header is present), or returns HTTP 402
    Bazaar auto-discovery metadata when called without parameters/payment.
    """
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    raw_addr = address or target_address or contract_address
    has_payment = bool(_extract_payment_header(request))
    if raw_addr and (not x402_cfg.enabled or has_payment):
        req_kwargs: Dict[str, Any] = {
            "target_address": raw_addr,
            "address": address,
            "contract_address": contract_address,
            "chain_id": chain_id,
            "calldata": calldata,
        }
        if proposal_description is not None:
            req_kwargs["proposal_description"] = proposal_description
        audit_payload = QuickAuditRequest(**req_kwargs)
        return await quick_audit(payload=audit_payload, request=request, response=response)
    return build_402_response(
        x402_cfg,
        "/audit",
        x402_cfg.price_per_eval_usdc,
    )


@router.post("/audit", response_model=FinalAgentResponse, tags=["Evaluation"])
async def quick_audit(
    payload: QuickAuditRequest,
    request: Request,
    response: Response,
):
    """
    Simplified Smart Contract Audit endpoint for autonomous AI agents.
    Accepts QuickAuditRequest with target_address (or alias address/contract_address),
    resolves bytecode & function selectors, and executes the two-stage security audit under x402 micropayments.
    """
    raw_addr = payload.target_address or payload.address or payload.contract_address
    if not raw_addr or not isinstance(raw_addr, str) or not Web3.is_address(raw_addr):
        return _invalid_address_422(
            "Missing or invalid EVM target address in QuickAuditRequest.",
            ["body", "target_address"],
        )
    checksum_addr = Web3.to_checksum_address(raw_addr)
    cid = _resolve_supported_chain_id(payload.chain_id)

    calldata_str = payload.calldata if payload.calldata and payload.calldata.startswith("0x") else "0x"
    calldata_selector = calldata_str[:10].lower() if len(calldata_str) >= 10 else "0x"

    selectors_found = []
    try:
        chain_id_int = int(cid.value if hasattr(cid, "value") else cid)
        if _resolve_contract_bytecode is not None:
            code_bytes = await _resolve_contract_bytecode(checksum_addr, chain_id_int)
            if code_bytes and code_bytes not in (b"", b"\x00") and extract_selectors_from_bytecode is not None:
                selectors_found = extract_selectors_from_bytecode(code_bytes)
    except Exception as exc:
        logger.debug("Bytecode selector extraction in /audit skipped: %s", exc)

    inspector_cls = resolve_api_symbol("ChainInspector", ChainInspector)
    known_selectors = getattr(inspector_cls, "KNOWN_SELECTORS", ChainInspector.KNOWN_SELECTORS)

    rule_payload = ConditionRulePayload(
        rule_id=f"quick-audit-{checksum_addr.lower()[:8]}-{int(time.time())}",
        chain_id=cid,
        deterministic=DeterministicCondition(
            target_address=checksum_addr,
            min_value_wei=0,
            required_function_selectors=None,
            check_native_balance=False,
        ),
        semantic=SemanticCondition(
            enabled=True,
            policy_prompt=payload.policy_prompt,
            risk_threshold=payload.risk_threshold,
        ),
        context_metadata={
            "contract_address": checksum_addr,
            "proposal_description": payload.proposal_description,
            "calldata": calldata_str,
            "calldata_analysis": {
                "selector": calldata_selector,
                "signature": known_selectors.get(calldata_selector, "unknown_selector"),
            },
            "selectors_discovered": selectors_found,
            "source": "quick_audit",
        },
    )
    rule_payload, injection_findings = _screen_rule_prompt_injection(rule_payload)

    active_engine: ConditionAgentEngine = request.app.state.engine
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    storage_inst: Optional[AgentStorage] = getattr(request.app.state, "storage", None)

    if not x402_cfg.enabled:
        try:
            agent_resp = await active_engine.process_rule(rule_payload, source="quick_audit")
            return _apply_prompt_injection_guard(agent_resp, injection_findings)
        except Exception as exc:
            logger.exception(f"Error evaluating quick audit rule '{rule_payload.rule_id}': {exc}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Execution error while processing quick audit: {str(exc)}",
            )

    facilitator = getattr(request.app.state, "facilitator", None) or MockX402Facilitator()
    gate_res = await execute_paid_request(
        payment_header=_extract_payment_header(request),
        config=x402_cfg,
        endpoint=request.url.path,
        required_usdc=x402_cfg.price_per_eval_usdc,
        handler=lambda: active_engine.process_rule(rule_payload, source="quick_audit"),
        facilitator=facilitator,
        storage=storage_inst,
        rule_id=rule_payload.rule_id,
        is_result_error=lambda resp: (
            resp.deterministic_check.error
            if resp.deterministic_check.error is not None
            else None
        ),
        error_context={"path": str(request.url.path)},
    )
    if not gate_res.ok:
        return gate_res.error_response

    apply_receipt_headers(response, gate_res)
    agent_resp = _apply_prompt_injection_guard(gate_res.result, injection_findings)
    agent_resp.payment = gate_res.receipt
    return agent_resp


@router.get(
    "/preflight",
    response_model=PreflightVerdict,
    tags=["Evaluation"],
    summary="x402 Preflight Firewall Discovery & Execution",
)
async def preflight_discovery(
    request: Request,
    response: Response,
    to_address: Optional[str] = None,
    target_address: Optional[str] = None,
    from_address: Optional[str] = None,
    calldata: str = "0x",
    value_wei: int = 0,
    chain_id: int = 8453,
    run_simulation: bool = True,
):
    """
    Executes Preflight EVM Transaction Firewall screening when target/calldata query parameters
    are supplied (and x402 is disabled or payment header is present), or returns HTTP 402
    Bazaar auto-discovery metadata when called without parameters/payment.
    """
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    has_payment = bool(_extract_payment_header(request))
    has_target_or_calldata = bool(
        to_address or target_address or (calldata and calldata != "0x")
    )
    if has_target_or_calldata and (not x402_cfg.enabled or has_payment):
        try:
            preflight_payload = PreflightRequest(
                chain_id=chain_id,
                from_address=from_address,
                to_address=to_address,
                target_address=target_address,
                calldata=calldata,
                value_wei=value_wei,
                run_simulation=run_simulation,
            )
        except ValidationError as exc:
            return JSONResponse(
                status_code=422,
                content=jsonable_encoder({
                    "error": "RequestValidationError",
                    "message": "Invalid preflight query parameters.",
                    "details": exc.errors(),
                }),
            )
        return await preflight_tx(payload=preflight_payload, request=request, response=response)
    return build_402_response(
        x402_cfg,
        "/preflight",
        x402_cfg.price_per_preflight_usdc,
    )


@router.post("/preflight", response_model=PreflightVerdict, tags=["Evaluation"])
async def preflight_tx(
    payload: PreflightRequest,
    request: Request,
    response: Response,
):
    """
    Preflight EVM Transaction Security Firewall endpoint for autonomous AI agents.
    Evaluates transaction risks, function selector decoding, unlimited approvals,
    EIP-712 typed data phishing, and Indirect Prompt Injection under x402 micropayments.
    """
    firewall = getattr(request.app.state, "preflight_firewall", None) or PreflightFirewall()
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    storage_inst: Optional[AgentStorage] = getattr(request.app.state, "storage", None)

    if not x402_cfg.enabled:
        try:
            return await firewall.evaluate(payload)
        except Exception as exc:
            logger.exception(f"Error evaluating preflight firewall: {exc}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Execution error while processing preflight: {str(exc)}",
            )

    facilitator = getattr(request.app.state, "facilitator", None) or MockX402Facilitator()
    gate_res = await execute_paid_request(
        payment_header=_extract_payment_header(request),
        config=x402_cfg,
        endpoint="/preflight",
        required_usdc=x402_cfg.price_per_preflight_usdc,
        handler=lambda: firewall.evaluate(payload),
        facilitator=facilitator,
        storage=storage_inst,
        rule_id=f"preflight-{payload.to_address or payload.target_address or 'tx'}",
        is_result_error=lambda verdict: (
            verdict.simulation.rpc_error
            if (verdict.simulation and verdict.simulation.rpc_error is not None)
            else None
        ),
        error_context={"path": "/preflight"},
    )
    if not gate_res.ok:
        return _gate_error_response(gate_res, rpc_only_503=True)

    apply_receipt_headers(response, gate_res)
    verdict = gate_res.result
    verdict.payment = gate_res.receipt
    return verdict


@router.get(
    "/audit/deep",
    include_in_schema=False,
    tags=["Evaluation"],
    summary="x402 Deep Source & Proxy Audit Discovery Metadata",
)
async def deep_audit_discovery(request: Request):
    """Returns HTTP 402 discovery metadata for /audit/deep."""
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    return build_402_response(
        x402_cfg,
        "/audit/deep",
        x402_cfg.price_per_deep_audit_usdc,
    )


@router.post("/audit/deep", response_model=FinalAgentResponse, tags=["Evaluation"])
async def deep_audit_contract(
    payload: DeepAuditRequest,
    request: Request,
    response: Response,
):
    """
    Deep Smart Contract & Proxy Audit endpoint for autonomous AI agents.
    Resolves EIP-1967/1822 proxy storage slots on-chain, fetches verified Solidity source code
    from block explorers, and conducts deep two-stage LLM evaluation under x402 micropayments ($0.25 USDC).
    """
    raw_addr = payload.target_address or payload.address or payload.contract_address
    if not raw_addr or not isinstance(raw_addr, str) or not Web3.is_address(raw_addr):
        return _invalid_address_422(
            "Missing or invalid EVM target address in DeepAuditRequest.",
            ["body", "target_address"],
        )
    checksum_addr = Web3.to_checksum_address(raw_addr)

    cid = _resolve_supported_chain_id(payload.chain_id)
    cid_int = int(cid.value if hasattr(cid, "value") else cid)

    active_engine: ConditionAgentEngine = request.app.state.engine
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    storage_inst: Optional[AgentStorage] = getattr(request.app.state, "storage", None)
    resolver = getattr(request.app.state, "source_resolver", None) or ContractSourceResolver()

    async def _run_deep_audit(check_proxy_rpc_error: bool) -> Tuple[Optional[str], Optional[FinalAgentResponse], List[str]]:
        audit_ctx = await resolver.resolve_full_audit_context(
            chain_id=cid_int,
            target_address=checksum_addr,
            resolve_proxy=payload.resolve_proxy,
            fetch_source=payload.fetch_verified_source,
        )
        if check_proxy_rpc_error and audit_ctx.get("proxy_info", {}).get("rpc_error") is not None:
            return f"Proxy resolution RPC error: {audit_ctx['proxy_info']['rpc_error']}", None, []

        effective_audit_addr = audit_ctx.get("proxy_info", {}).get("effective_audit_address") or checksum_addr
        source_info = audit_ctx.get("source_info", {})
        verified_source = {
            "verified": source_info.get("verified", False),
            "provider": source_info.get("provider"),
            "contract_names": source_info.get("contract_names", []),
            "files_count": source_info.get("files_count", 0),
            "truncated": source_info.get("truncated", False),
            "source_code": source_info.get("source_code", ""),
        }
        calldata_str = payload.calldata if payload.calldata and payload.calldata.startswith("0x") else "0x"
        rule_payload = ConditionRulePayload(
            rule_id=f"deep-audit-{checksum_addr.lower()[:8]}-{int(time.time())}",
            chain_id=cid,
            deterministic=DeterministicCondition(
                target_address=effective_audit_addr,
                min_value_wei=0,
                required_function_selectors=None,
                check_native_balance=False,
            ),
            semantic=SemanticCondition(
                enabled=True,
                policy_prompt=payload.policy_prompt,
                risk_threshold=payload.risk_threshold,
            ),
            context_metadata={
                "target_address": checksum_addr,
                "effective_audit_address": effective_audit_addr,
                "proxy_info": audit_ctx.get("proxy_info", {}),
                "verified_source": verified_source,
                "security_warnings": audit_ctx.get("security_warnings", []),
                "selectors_found": audit_ctx.get("effective_selectors", []),
                "proposal_description": payload.proposal_description,
                "calldata": calldata_str,
                "source": "deep_audit",
            },
        )
        rule_payload, injection_findings = _screen_rule_prompt_injection(rule_payload)
        agent_resp = await active_engine.process_rule(rule_payload, source="deep_audit")
        if check_proxy_rpc_error and agent_resp.deterministic_check.error is not None:
            return f"Deterministic RPC error: {agent_resp.deterministic_check.error}", agent_resp, injection_findings
        return None, agent_resp, injection_findings

    if not x402_cfg.enabled:
        try:
            _, agent_resp, injection_findings = await _run_deep_audit(check_proxy_rpc_error=False)
            return _apply_prompt_injection_guard(agent_resp, injection_findings)
        except Exception as exc:
            logger.exception(f"Error evaluating deep audit for '{checksum_addr}': {exc}")
            if storage_inst is not None:
                await storage_inst.log_error(
                    stage="api",
                    error_type="ServiceUnavailableNoCharge",
                    message=f"Execution error while processing deep audit: {str(exc)}",
                    context={"path": "/audit/deep"},
                )
            return JSONResponse(
                status_code=503,
                content={
                    "error": "ServiceUnavailable",
                    "message": "Execution failed due to upstream RPC or internal error. Payment was NOT settled.",
                    "payment_settled": False,
                },
            )

    facilitator = getattr(request.app.state, "facilitator", None) or MockX402Facilitator()
    gate_res = await execute_paid_request(
        payment_header=_extract_payment_header(request),
        config=x402_cfg,
        endpoint="/audit/deep",
        required_usdc=x402_cfg.price_per_deep_audit_usdc,
        handler=lambda: _run_deep_audit(check_proxy_rpc_error=True),
        facilitator=facilitator,
        storage=storage_inst,
        rule_id=f"deep-audit-{checksum_addr.lower()[:8]}",
        is_result_error=lambda outcome: outcome[0],
        error_context={"path": "/audit/deep"},
    )
    if not gate_res.ok:
        return _gate_error_response(gate_res, rpc_only_503=True)

    apply_receipt_headers(response, gate_res)
    _, agent_resp, injection_findings = gate_res.result
    agent_resp = _apply_prompt_injection_guard(agent_resp, injection_findings)
    agent_resp.payment = gate_res.receipt
    return agent_resp


async def _handle_token_check(
    raw_addr: Optional[str],
    chain_id: int,
    include_source_status: bool,
    request: Request,
    response: Response,
    is_get: bool = False,
):
    """
    Unified handler for GET and POST /token/check ($0.005 USDC micro-tier).
    Performs zero-LLM deterministic bytecode honeypot detection, selector scanning,
    and optional Sourcify/proxy verification resolution with x402 no-charge-on-error guarantees.
    """
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    storage_inst: Optional[AgentStorage] = getattr(request.app.state, "storage", None)
    required_usdc = x402_cfg.price_per_token_check_usdc
    facilitator = getattr(request.app.state, "facilitator", None) or MockX402Facilitator()
    inspector_cls = resolve_api_symbol("ChainInspector", ChainInspector)

    def _validate_token_check_chain_id() -> int:
        try:
            return int(_resolve_supported_chain_id(chain_id).value)
        except HTTPException:
            default_rpcs = getattr(inspector_cls, "DEFAULT_RPCS", ChainInspector.DEFAULT_RPCS)
            if chain_id in default_rpcs:
                return int(chain_id)
            raise

    payment_header = _extract_payment_header(request)
    if x402_cfg.enabled:
        if not payment_header:
            return build_402_response(x402_cfg, "/token/check", required_usdc)
        if not raw_addr or not isinstance(raw_addr, str) or not Web3.is_address(raw_addr):
            return _invalid_address_422(
                "Missing or invalid EVM token address for /token/check.",
                ["query" if is_get else "body", "address"],
            )
        cid_int = _validate_token_check_chain_id()
    else:
        if is_get and (not raw_addr or not str(raw_addr).strip()):
            return build_402_response(x402_cfg, "/token/check", required_usdc)
        if not raw_addr or not isinstance(raw_addr, str) or not Web3.is_address(raw_addr):
            return _invalid_address_422(
                "Missing or invalid EVM token address for /token/check.",
                ["query" if is_get else "body", "address"],
            )
        cid_int = _validate_token_check_chain_id()

    checksum_addr = Web3.to_checksum_address(raw_addr)

    async def _run_token_check() -> Optional[TokenCheckResponse]:
        inspector = inspector_cls(chain_id=cid_int)
        cache_key = f"{cid_int}:{checksum_addr}"
        code_bytes: Optional[bytes] = None

        if cache_key in inspector._bytecode_cache:
            code_bytes = inspector._bytecode_cache[cache_key]
        else:
            for idx, url in enumerate(inspector.rpc_urls):
                w3 = (
                    inspector.w3
                    if idx == 0
                    else inspector._get_or_create_w3(cid_int, url, use_cache=inspector.use_cache)
                )
                try:
                    raw_code = await w3.eth.get_code(checksum_addr)
                    if isinstance(raw_code, str):
                        clean_hex = raw_code[2:] if raw_code.startswith("0x") else raw_code
                        code_bytes = bytes.fromhex(clean_hex) if clean_hex else b""
                    else:
                        code_bytes = bytes(raw_code) if raw_code else b""
                    inspector._set_bytecode_cache(cache_key, code_bytes)
                    break
                except Exception as exc:
                    logger.warning(
                        "TokenCheck RPC get_code failed for URL %s (chain %s): %s",
                        url,
                        cid_int,
                        exc,
                    )

            if code_bytes is None:
                return None

        if len(code_bytes) == 0:
            is_contract = False
            bytecode_size_bytes = 0
            verdict = "EOA"
            risk_score = 0.0
            is_honeypot = False
            threat_categories: List[str] = []
            honeypot_flags: List[str] = []
            selectors_found: List[Dict[str, Any]] = []
            high_risk_selectors: List[str] = []
            is_proxy = False
            implementation_address: Optional[str] = None
            source_verified = False
            source_provider: Optional[str] = None
            security_warnings: List[str] = []
            summary = (
                f"Address {checksum_addr} on chain {cid_int} is an Externally Owned Account (EOA) "
                f"with 0 bytes of deployed bytecode."
            )
        else:
            is_contract = True
            bytecode_size_bytes = len(code_bytes)

            if analyze_bytecode_honeypot is not None:
                hp_analysis = analyze_bytecode_honeypot(code_bytes)
            else:
                hp_analysis = {
                    "selectors": [],
                    "honeypot_flags": [],
                    "categories": {},
                    "is_honeypot": False,
                    "severity": "CLEAN",
                    "summary_display": "CLEAN",
                }

            if extract_selectors_from_bytecode is not None:
                selectors_found = extract_selectors_from_bytecode(code_bytes)
            else:
                selectors_found = list(hp_analysis.get("selectors", []))

            seen_sel_hex = {str(s.get("selector", "")).lower() for s in selectors_found}
            for hp_sel in hp_analysis.get("selectors", []):
                sel_hex = str(hp_sel.get("selector", "")).lower()
                if sel_hex and sel_hex not in seen_sel_hex:
                    selectors_found.append(hp_sel)
                    seen_sel_hex.add(sel_hex)

            high_risk_selectors = []
            if is_high_risk_signature is not None:
                for sel_item in selectors_found:
                    sig = str(sel_item.get("signature", ""))
                    if sig and is_high_risk_signature(sig) and sig not in high_risk_selectors:
                        high_risk_selectors.append(sig)

            is_honeypot = bool(hp_analysis.get("is_honeypot", False))
            honeypot_flags = list(hp_analysis.get("honeypot_flags", []))
            categories_map = hp_analysis.get("categories", {})
            threat_categories = [cat for cat, items in categories_map.items() if items]

            is_proxy = False
            implementation_address = None
            source_verified = False
            source_provider = None
            security_warnings = []

            if include_source_status:
                resolver = getattr(request.app.state, "source_resolver", None) or ContractSourceResolver()
                try:
                    audit_ctx = await resolver.resolve_full_audit_context(
                        chain_id=cid_int,
                        target_address=checksum_addr,
                        resolve_proxy=True,
                        fetch_source=True,
                    )
                    proxy_info = audit_ctx.get("proxy_info", {})
                    source_info = audit_ctx.get("source_info", {})
                    is_proxy = bool(proxy_info.get("is_proxy", False))
                    implementation_address = proxy_info.get("implementation_address")
                    source_verified = bool(source_info.get("verified", False))
                    source_provider = source_info.get("provider")
                    security_warnings = list(audit_ctx.get("security_warnings", []))
                except Exception as exc:
                    logger.warning(
                        "Source/proxy resolution failed in /token/check for %s: %s",
                        checksum_addr,
                        exc,
                    )
                    security_warnings.append(f"Source/proxy lookup unavailable: {exc}")

            severity = str(hp_analysis.get("severity", "CLEAN")).upper()
            if is_honeypot:
                base_score = 9.0 if severity == "CRITICAL" else 8.5
                risk_score = min(
                    10.0,
                    round(base_score + min(1.0, 0.25 * max(0, len(honeypot_flags) - 1)), 2),
                )
            else:
                score = 0.5
                if severity == "CRITICAL":
                    score = max(score, 8.5)
                elif severity == "HIGH":
                    score = max(score, 7.0)
                elif severity == "MEDIUM":
                    score = max(score, 5.0)
                if high_risk_selectors:
                    score = max(score, 4.5)
                    score = min(7.5, score + min(1.5, 0.5 * len(high_risk_selectors)))
                if is_proxy:
                    score = max(score, 4.0)
                    if high_risk_selectors:
                        score = min(7.5, score + 0.5)
                if include_source_status and not source_verified:
                    score = max(score, 4.0)
                    if high_risk_selectors or is_proxy:
                        score = min(7.5, score + 0.5)
                risk_score = round(min(10.0, score), 2)

            if is_honeypot or risk_score >= 8.0:
                verdict = "DANGEROUS"
            elif (
                high_risk_selectors
                or is_proxy
                or (include_source_status and not source_verified)
                or risk_score >= 4.0
            ):
                verdict = "CAUTION"
            else:
                verdict = "SAFE"

            summary_parts = [
                f"Token/contract {checksum_addr} on chain {cid_int} ({bytecode_size_bytes} bytes): "
                f"verdict={verdict}, risk_score={risk_score}/10.0."
            ]
            if honeypot_flags:
                summary_parts.append(f"Honeypot flags: {', '.join(honeypot_flags[:4])}.")
            if high_risk_selectors:
                summary_parts.append(f"Privileged selectors: {', '.join(high_risk_selectors[:4])}.")
            if is_proxy:
                summary_parts.append(
                    f"Upgradeable proxy -> implementation {implementation_address or 'unknown'}."
                )
            if include_source_status:
                summary_parts.append(
                    f"Source verified: {source_verified}"
                    + (f" ({source_provider})" if source_provider else "")
                    + "."
                )
            summary = " ".join(summary_parts)

        public_url = _get_public_url()
        return TokenCheckResponse(
            address=checksum_addr,
            chain_id=cid_int,
            is_contract=is_contract,
            bytecode_size_bytes=bytecode_size_bytes,
            verdict=verdict,
            risk_score=risk_score,
            is_honeypot_suspect=is_honeypot,
            threat_categories=threat_categories,
            honeypot_flags=honeypot_flags,
            selectors_found=selectors_found,
            high_risk_selectors=high_risk_selectors,
            is_proxy=is_proxy,
            implementation_address=implementation_address,
            source_verified=source_verified,
            source_provider=source_provider,
            security_warnings=security_warnings,
            summary=summary,
            deep_audit_url=f"{public_url}/audit/deep",
            report_url=f"{public_url}/report/{cid_int}/{checksum_addr}",
            llm_invoked=False,
            payment=None,
        )

    if not x402_cfg.enabled:
        token_resp = await _run_token_check()
        if token_resp is None:
            if storage_inst is not None:
                await storage_inst.log_error(
                    stage="api",
                    error_type="ServiceUnavailableNoCharge",
                    message=f"All RPCs failed fetching bytecode for {checksum_addr}",
                    context={"path": "/token/check"},
                )
            return JSONResponse(
                status_code=503,
                content={
                    "error": "ServiceUnavailable",
                    "message": "Execution failed due to upstream RPC error. Payment was NOT settled.",
                    "payment_settled": False,
                },
            )
        return token_resp

    gate_res = await execute_paid_request(
        payment_header=payment_header,
        config=x402_cfg,
        endpoint="/token/check",
        required_usdc=required_usdc,
        handler=_run_token_check,
        facilitator=facilitator,
        storage=storage_inst,
        rule_id=f"token-check-{checksum_addr.lower()[:10]}",
        is_result_error=lambda res: (
            f"All RPCs failed fetching bytecode for {checksum_addr}"
            if res is None
            else None
        ),
        error_context={"path": "/token/check"},
    )
    if not gate_res.ok:
        return _gate_error_response(gate_res, rpc_only_503=True)

    apply_receipt_headers(response, gate_res)
    token_resp = gate_res.result
    token_resp.payment = gate_res.receipt
    return token_resp


@router.get(
    "/token/check",
    response_model=TokenCheckResponse,
    tags=["Evaluation"],
    summary="Fast Micro-Tier Token & Honeypot Check (GET)",
)
async def token_check_get(
    request: Request,
    response: Response,
    address: Optional[str] = None,
    token: Optional[str] = None,
    token_address: Optional[str] = None,
    chain_id: int = 8453,
    include_source_status: bool = True,
):
    """
    Micro-tier ($0.005 USDC) fast deterministic token safety & honeypot scanner via GET query params.
    Returns HTTP 402 discovery metadata when called without address/payment.
    """
    raw_addr = address or token or token_address
    return await _handle_token_check(
        raw_addr=raw_addr,
        chain_id=chain_id,
        include_source_status=include_source_status,
        request=request,
        response=response,
        is_get=True,
    )


@router.post("/token/check", response_model=TokenCheckResponse, tags=["Evaluation"])
async def token_check_post(
    payload: TokenCheckRequest,
    request: Request,
    response: Response,
):
    """
    Micro-tier ($0.005 USDC) fast deterministic token safety & honeypot scanner via POST JSON.
    Zero LLM token cost (llm_invoked=False).
    """
    raw_addr = payload.address or payload.token_address or payload.target_address
    return await _handle_token_check(
        raw_addr=raw_addr,
        chain_id=payload.chain_id,
        include_source_status=payload.include_source_status,
        request=request,
        response=response,
        is_get=False,
    )


@router.post("/rules/evaluate-batch", response_model=List[FinalAgentResponse], tags=["Evaluation"])
async def evaluate_rules_batch(
    payloads: List[ConditionRulePayload],
    request: Request,
    response: Response,
):
    """
    Concurrently evaluates a batch of ConditionRulePayload items
    respecting semaphore limits and isolating individual execution errors.
    """
    max_batch = get_batch_max_items()
    storage_inst: Optional[AgentStorage] = getattr(request.app.state, "storage", None)
    if len(payloads) > max_batch:
        if storage_inst is not None:
            try:
                await storage_inst.log_error(
                    stage="validation",
                    error_type="BatchSizeLimitExceeded",
                    message=f"Batch size {len(payloads)} exceeds maximum allowed ({max_batch}).",
                )
            except Exception:
                pass
        return JSONResponse(
            status_code=422,
            content={
                "error": "BatchSizeLimitExceeded",
                "message": f"Batch size {len(payloads)} exceeds maximum allowed ({max_batch}).",
            },
        )

    if len(payloads) == 0:
        return []

    active_engine: ConditionAgentEngine = request.app.state.engine
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()

    if not x402_cfg.enabled:
        try:
            return await active_engine.process_rules_batch(payloads)
        except Exception as exc:
            logger.exception(f"Error evaluating batch of {len(payloads)} rules: {exc}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Execution error while processing rules batch: {str(exc)}",
            )

    required_usdc = round(x402_cfg.price_per_eval_usdc * len(payloads), 6)
    facilitator = getattr(request.app.state, "facilitator", None) or MockX402Facilitator()

    def _batch_error_reason(results: List[FinalAgentResponse]) -> Optional[str]:
        has_batch_error = any(
            (item.deterministic_check.error is not None)
            or (
                item.deterministic_check.reason
                and item.deterministic_check.reason.startswith("Execution error:")
            )
            for item in results
        )
        if has_batch_error:
            return "One or more batch items encountered RPC or execution error without settling payment"
        return None

    gate_res = await execute_paid_request(
        payment_header=_extract_payment_header(request),
        config=x402_cfg,
        endpoint=request.url.path,
        required_usdc=required_usdc,
        handler=lambda: active_engine.process_rules_batch(payloads),
        facilitator=facilitator,
        storage=storage_inst,
        is_result_error=_batch_error_reason,
        error_context={"path": str(request.url.path)},
    )
    if not gate_res.ok:
        return gate_res.error_response

    apply_receipt_headers(response, gate_res)
    for item in gate_res.result:
        item.payment = gate_res.receipt
    return gate_res.result
