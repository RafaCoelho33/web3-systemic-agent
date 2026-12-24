"""
MCP Tool Implementations and Shared Helpers for Web3 Systemic Agent.

Implements the 5 Free Stage 1 deterministic inspection tools and the 1 Paid Stage 2
x402-gated deep semantic LLM audit tool.
"""

import logging
import os
import sys
import time
from typing import Any, Callable, Dict, Optional

import httpx
from eth_account import Account

try:
    from web3_systemic_agent.chain_inspector import ChainInspector
    from web3_systemic_agent.engine import ConditionAgentEngine
    from web3_systemic_agent.evm_utils import (
        analyze_bytecode_honeypot,
        extract_selectors_from_bytecode,
        is_high_risk_signature,
        validate_chain_id as _evm_validate_chain_id,
        validate_checksum_address as _evm_validate_checksum_address,
    )
    from web3_systemic_agent.governance_connector import (
        SnapshotGovernanceConnector,
        get_curated_dao_proposals,
    )
    from web3_systemic_agent.payments.gate import PaymentGate
    from web3_systemic_agent.preflight_firewall import PreflightFirewall
    from web3_systemic_agent.schemas import (
        ChainId,
        ConditionRulePayload,
        DeterministicCondition,
        FinalAgentResponse,
        PreflightRequest,
        SemanticCondition,
    )
    from web3_systemic_agent.source_resolver import ContractSourceResolver
    from web3_systemic_agent.x402_payment import (
        DEFAULT_PAY_TO_ADDRESS,
        NETWORK_PROFILES,
        X402Config,
        create_eip3009_payment_header,
        get_network_profile,
        usdc_to_atomic,
    )
except ImportError:
    from chain_inspector import ChainInspector
    from engine import ConditionAgentEngine
    from evm_utils import (
        analyze_bytecode_honeypot,
        extract_selectors_from_bytecode,
        is_high_risk_signature,
        validate_chain_id as _evm_validate_chain_id,
        validate_checksum_address as _evm_validate_checksum_address,
    )
    from governance_connector import (
        SnapshotGovernanceConnector,
        get_curated_dao_proposals,
    )
    from payments.gate import PaymentGate
    from preflight_firewall import PreflightFirewall
    from schemas import (
        ChainId,
        ConditionRulePayload,
        DeterministicCondition,
        FinalAgentResponse,
        PreflightRequest,
        SemanticCondition,
    )
    from source_resolver import ContractSourceResolver
    from x402_payment import (
        DEFAULT_PAY_TO_ADDRESS,
        NETWORK_PROFILES,
        X402Config,
        create_eip3009_payment_header,
        get_network_profile,
        usdc_to_atomic,
    )

logger = logging.getLogger("mcp_server")


def _validate_checksum_address(address: str) -> str:
    """Validates an EVM hex address and returns its canonical EIP-55 checksum string."""
    return _evm_validate_checksum_address(address)


def _validate_chain_id(chain_id: int) -> ChainId:
    """Validates that chain_id is a supported ChainId enum member, raising ValueError otherwise."""
    supported = [c.value for c in ChainId]
    if isinstance(chain_id, (bool, float)):
        raise ValueError(f"Unsupported chain_id: {chain_id}. Supported chain IDs: {supported}")
    try:
        return _evm_validate_chain_id(chain_id)
    except (ValueError, TypeError) as exc:
        raise ValueError(
            f"Unsupported chain_id: {chain_id}. Supported chain IDs: {supported}"
        ) from exc


async def _resolve_contract_bytecode(
    checksum_addr: str,
    chain_id: int,
    bytecode_override: Optional[str] = None,
    raise_on_error: bool = False,
) -> bytes:
    """
    Resolves contract runtime bytecode with priority:
    1. Explicit bytecode_override (offline analysis / test fixture)
    2. ChainInspector FIFO memory cache
    3. On-chain EVM RPC query via ChainInspector
    """
    if bytecode_override is not None:
        raw = bytecode_override.strip()
        if raw.startswith("0x") or raw.startswith("0X"):
            raw = raw[2:]
        if not raw:
            return b""
        try:
            return bytes.fromhex(raw)
        except ValueError as exc:
            raise ValueError(f"Invalid bytecode_override hex string: {exc}")

    cache_key = f"{chain_id}:{checksum_addr}"
    cached = getattr(ChainInspector, "_bytecode_cache", {}).get(cache_key)
    if cached is not None:
        return cached

    try:
        inspector = ChainInspector(chain_id=chain_id)
        code = await inspector.w3.eth.get_code(checksum_addr)
        if isinstance(code, str):
            code_hex = code[2:] if code.startswith("0x") else code
            code_bytes = bytes.fromhex(code_hex) if code_hex else b""
        else:
            code_bytes = bytes(code) if code else b""
        ChainInspector._set_bytecode_cache(cache_key, code_bytes)
        return code_bytes
    except Exception as exc:
        logger.warning(f"Failed to fetch bytecode for {checksum_addr} on chain {chain_id}: {exc}")
        if raise_on_error:
            raise
        return b""


def _get_bytecode_resolver() -> Callable[..., Any]:
    """Resolves _resolve_contract_bytecode honoring patches on web3_systemic_agent.mcp_server / src.mcp_server."""
    for mod_name in ("web3_systemic_agent.mcp_server", "src.mcp_server", "mcp_server"):
        mod = sys.modules.get(mod_name)
        fn = getattr(mod, "_resolve_contract_bytecode", None) if mod is not None else None
        if fn is not None and fn is not _resolve_contract_bytecode:
            return fn
    return _resolve_contract_bytecode


def _get_eip3009_signer() -> Callable[..., Any]:
    """Resolves create_eip3009_payment_header honoring patches on web3_systemic_agent.mcp_server / src.mcp_server."""
    for mod_name in ("web3_systemic_agent.mcp_server", "src.mcp_server", "mcp_server"):
        mod = sys.modules.get(mod_name)
        fn = getattr(mod, "create_eip3009_payment_header", None) if mod is not None else None
        if fn is not None and fn is not create_eip3009_payment_header:
            return fn
    return create_eip3009_payment_header


def _build_mcp_402_dict(
    agent_url: str,
    payload: ConditionRulePayload,
    reason: Optional[str] = None,
    cfg: Optional[Any] = None,
    is_deep_tier: bool = False,
) -> Dict[str, Any]:
    """Builds a structured MCP HTTP 402 payment challenge payload for deep_semantic_audit."""
    net = cfg.network if cfg and getattr(cfg, "network", None) else "eip155:8453"
    if is_deep_tier:
        raw_price = getattr(cfg, "price_per_deep_audit_usdc", None) if cfg else None
        price = float(
            raw_price
            if raw_price is not None
            else os.getenv("X402_PRICE_DEEP_AUDIT", "0.25")
        )
        evaluate_endpoint = f"{agent_url}/audit/deep"
    else:
        raw_price = getattr(cfg, "price_per_eval_usdc", None) if cfg else None
        price = float(
            raw_price
            if raw_price is not None
            else os.getenv("X402_PRICE_EVALUATE", "0.015")
        )
        evaluate_endpoint = f"{agent_url}/evaluate"

    pay_to = (
        cfg.pay_to_address
        if cfg and getattr(cfg, "pay_to_address", None) and cfg.pay_to_address != DEFAULT_PAY_TO_ADDRESS
        else os.getenv("PAY_TO_ADDRESS", "0xC079bfeA2A72e4e94755a02f94CA7d221dc44f61")
    )
    price_label = f"${price:.3f}".rstrip("0").rstrip(".")
    return {
        "tool": "deep_semantic_audit",
        "stage": 2,
        "status": "payment_required",
        "status_code": 402,
        "protocol": "x402",
        "network": net,
        "price_usdc": price,
        "pay_to_address": pay_to,
        "evaluate_endpoint": evaluate_endpoint,
        "message": reason or f"Stage 2 Deep Semantic LLM Audit requires a {price_label} USDC x402 micropayment on Base Mainnet.",
        "reason": reason or "Payment Required",
        "instructions": "Provide 'x402_payment_header' (Base64 EIP-3009 authorization) or configure X402_BUYER_PRIVATE_KEY in the MCP environment.",
        "rule_payload": payload.model_dump(mode="json"),
    }


async def scan_contract_selectors(
    target_address: str,
    chain_id: int = 8453,
    bytecode_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Tool 1: Discovers 4-byte EVM function selectors and flags high-risk administrative capabilities."""
    checksum_addr = _validate_checksum_address(target_address)
    resolver_fn = _get_bytecode_resolver()
    try:
        code_bytes = await resolver_fn(
            checksum_addr,
            chain_id,
            bytecode_override,
            raise_on_error=True,
        )
    except Exception as exc:
        if isinstance(exc, ValueError) and bytecode_override is not None:
            raise
        return {
            "tool": "scan_contract_selectors",
            "stage": 1,
            "status": "error",
            "rpc_error": True,
            "error": str(exc),
            "target_address": checksum_addr,
            "chain_id": chain_id,
            "is_contract": None,
            "bytecode_size_bytes": 0,
            "selectors_found": [],
            "high_risk_selectors": [],
            "high_risk_signatures": [],
            "risk_level": "UNKNOWN",
            "recommendation": "RPC inspection failed — manual retry required; contract safety is UNKNOWN.",
            "llm_invoked": False,
            "cost_usd": 0.0,
            "upsell_recommendation": None,
        }

    is_contract = bool(code_bytes and code_bytes not in (b"", b"\x00"))
    bytecode_size = len(code_bytes) if is_contract else 0

    if is_contract:
        selectors = extract_selectors_from_bytecode(code_bytes)
        high_risk = [
            s["signature"]
            for s in selectors
            if is_high_risk_signature(s.get("signature", ""))
        ]
        risk_level = "HIGH" if high_risk else "LOW"
        upsell = (
            "High-risk administrative capabilities detected. "
            "Run 'deep_semantic_audit' for comprehensive Gemini LLM security evaluation."
            if high_risk
            else None
        )
    else:
        selectors = []
        high_risk = []
        risk_level = "EOA"
        upsell = None

    return {
        "tool": "scan_contract_selectors",
        "stage": 1,
        "target_address": checksum_addr,
        "chain_id": chain_id,
        "is_contract": is_contract,
        "bytecode_size_bytes": bytecode_size,
        "selectors_found": selectors,
        "high_risk_selectors": high_risk,
        "high_risk_signatures": high_risk,
        "risk_level": risk_level,
        "recommendation": upsell or "No high-risk administrative selectors detected.",
        "llm_invoked": False,
        "cost_usd": 0.0,
        "upsell_recommendation": upsell,
    }


async def check_token_honeypot(
    token_address: str,
    chain_id: int = 8453,
    bytecode_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Tool 2: Static bytecode analysis for DEX honeypots, transfer taxes, and blacklist traps."""
    checksum_addr = _validate_checksum_address(token_address)
    resolver_fn = _get_bytecode_resolver()
    try:
        code_bytes = await resolver_fn(
            checksum_addr,
            chain_id,
            bytecode_override,
            raise_on_error=True,
        )
    except Exception as exc:
        if isinstance(exc, ValueError) and bytecode_override is not None:
            raise
        return {
            "tool": "check_token_honeypot",
            "stage": 1,
            "status": "error",
            "rpc_error": True,
            "error": str(exc),
            "token_address": checksum_addr,
            "chain_id": chain_id,
            "is_contract": None,
            "bytecode_size_bytes": 0,
            "is_honeypot_suspect": None,
            "risk_score": None,
            "threat_categories": [],
            "risk_flags": [],
            "categories_detected": [],
            "recommendation": "RPC inspection failed — manual retry required; contract safety is UNKNOWN.",
            "llm_invoked": False,
            "cost_usd": 0.0,
            "upsell_recommendation": None,
        }

    if not code_bytes or code_bytes in (b"", b"\x00"):
        return {
            "tool": "check_token_honeypot",
            "stage": 1,
            "token_address": checksum_addr,
            "chain_id": chain_id,
            "is_contract": False,
            "bytecode_size_bytes": 0,
            "is_honeypot_suspect": False,
            "risk_score": 0.0,
            "threat_categories": [],
            "risk_flags": [],
            "categories_detected": [],
            "recommendation": "No static honeypot indicators detected.",
            "llm_invoked": False,
            "cost_usd": 0.0,
            "upsell_recommendation": None,
        }

    analysis = analyze_bytecode_honeypot(code_bytes)
    is_honeypot = bool(analysis.get("is_honeypot", False))
    categories = analysis.get("categories", {})
    active_cats = [k for k, v in categories.items() if v]
    severity = analysis.get("severity", "CLEAN")

    risk_score = (
        9.5
        if severity == "CRITICAL"
        else (7.5 if severity == "HIGH" else (5.0 if severity == "MEDIUM" else 1.0))
    )
    upsell = (
        "Critical honeypot indicators detected! Recommend executing 'deep_semantic_audit' before interacting."
        if is_honeypot
        else None
    )

    return {
        "tool": "check_token_honeypot",
        "stage": 1,
        "token_address": checksum_addr,
        "chain_id": chain_id,
        "is_contract": bool(code_bytes and code_bytes not in (b"", b"\x00")),
        "bytecode_size_bytes": len(code_bytes) if code_bytes and code_bytes not in (b"", b"\x00") else 0,
        "is_honeypot_suspect": is_honeypot,
        "risk_score": risk_score,
        "threat_categories": active_cats,
        "risk_flags": analysis.get("honeypot_flags", []),
        "categories_detected": active_cats,
        "recommendation": upsell or "No static honeypot indicators detected.",
        "llm_invoked": False,
        "cost_usd": 0.0,
        "upsell_recommendation": upsell,
    }


async def scan_dao_proposals(
    space_id: str = "arbitrumfoundation.eth",
    limit: int = 3,
    use_curated_offline: bool = False,
) -> Dict[str, Any]:
    """Tool 3: Ingests and summarizes recent Snapshot DAO governance proposals with on-chain execution payloads."""
    proposals = []
    if use_curated_offline:
        all_curated = get_curated_dao_proposals(limit=10)
        matched = [p for p in all_curated if p.space_id == space_id]
        proposals = (matched if matched else all_curated)[:limit]
    else:
        try:
            connector = SnapshotGovernanceConnector()
            proposals = await connector.fetch_proposals(spaces=[space_id], limit=limit)
        except Exception as exc:
            logger.warning(f"Snapshot query failed ({exc}), falling back to curated proposals.")
            all_curated = get_curated_dao_proposals(limit=10)
            matched = [p for p in all_curated if p.space_id == space_id]
            proposals = (matched if matched else all_curated)[:limit]

    formatted = [
        {
            "proposal_id": p.proposal_id,
            "title": p.title,
            "state": p.state,
            "target_address": p.target_address,
            "calldata": p.calldata,
            "onchain_hints": {
                "tx_value_wei": p.tx_value_wei,
                "chain_id": int(p.chain_id),
            },
        }
        for p in proposals
    ]

    return {
        "tool": "scan_dao_proposals",
        "stage": 1,
        "space_id": space_id,
        "proposals_count": len(formatted),
        "proposals": formatted,
        "recommendation": "Use 'deep_semantic_audit' on any proposal with suspicious calldata or target contract.",
        "llm_invoked": False,
        "cost_usd": 0.0,
        "upsell_recommendation": "Use 'deep_semantic_audit' on any proposal with suspicious calldata or target contract.",
    }


async def preflight_tx_firewall(
    to_address: Optional[str] = None,
    target_address: Optional[str] = None,
    from_address: Optional[str] = None,
    calldata: str = "0x",
    value_wei: int = 0,
    chain_id: int = 8453,
    eip712_typed_data: Optional[Dict[str, Any]] = None,
    untrusted_text: Optional[str] = None,
    run_simulation: bool = True,
    *,
    firewall: Optional[PreflightFirewall] = None,
) -> Dict[str, Any]:
    """Tool 4: Stage 1 Free pre-sign security firewall evaluating EVM tx risks, calldata, Permit2, EIP-712, prompt injection, and simulations."""
    cid = _validate_chain_id(chain_id)

    req = PreflightRequest(
        chain_id=cid,
        to_address=to_address,
        target_address=target_address,
        from_address=from_address,
        calldata=calldata,
        value_wei=value_wei,
        eip712_typed_data=eip712_typed_data,
        untrusted_text=untrusted_text,
        run_simulation=run_simulation,
    )
    active_firewall = firewall or PreflightFirewall()
    verdict = await active_firewall.evaluate(req)
    dumped = verdict.model_dump(mode="json")
    dumped["tool"] = "preflight_tx_firewall"
    dumped["stage"] = 1
    dumped["cost_usd"] = 0.0
    dumped["reasons"] = list(dumped.get("flagged_issues", []))
    return dumped


async def inspect_proxy_and_source(
    target_address: str,
    chain_id: int = 8453,
    fetch_verified_source: bool = True,
    offline_mode: bool = False,
    *,
    source_resolver: Optional[ContractSourceResolver] = None,
) -> Dict[str, Any]:
    """Tool 5: Stage 1 Free EIP-1967/Beacon proxy slot inspector and verified Solidity source resolver."""
    checksum_addr = _validate_checksum_address(target_address)

    if offline_mode:
        return {
            "tool": "inspect_proxy_and_source",
            "stage": 1,
            "cost_usd": 0.0,
            "llm_invoked": False,
            "target_address": checksum_addr,
            "chain_id": chain_id,
            "effective_audit_address": checksum_addr,
            "is_proxy": False,
            "implementation_address": None,
            "admin_address": None,
            "beacon_address": None,
            "owner_address": None,
            "is_paused": None,
            "source_verified": False,
            "source_provider": None,
            "contract_names": [],
            "security_warnings": [],
            "recommendation": "Offline mode: skipped on-chain proxy and block explorer source resolution.",
            "upsell_recommendation": None,
        }

    resolver = source_resolver or ContractSourceResolver()
    audit_ctx = await resolver.resolve_full_audit_context(
        chain_id=chain_id,
        target_address=checksum_addr,
        resolve_proxy=True,
        fetch_source=fetch_verified_source,
    )
    proxy_info = audit_ctx.get("proxy_info", {}) or {}
    source_info = audit_ctx.get("source_info", {}) or {}
    effective_audit_address = (
        audit_ctx.get("effective_audit_address")
        or proxy_info.get("effective_audit_address")
        or checksum_addr
    )
    is_proxy = bool(proxy_info.get("is_proxy", False))
    source_verified = bool(source_info.get("verified"))
    security_warnings = list(audit_ctx.get("security_warnings", []))

    if is_proxy or security_warnings or source_verified:
        upsell: Optional[str] = (
            "Proxy, verified source, or security warnings detected. Run 'deep_semantic_audit' "
            "with resolve_proxy=True and fetch_verified_source=True ($0.25 USDC via x402) for "
            "full implementation and Solidity LLM evaluation."
        )
        recommendation = upsell
    else:
        upsell = None
        recommendation = (
            "No EIP-1967 proxy slots or verified source detected. Run 'scan_contract_selectors' "
            "for static bytecode inspection."
        )

    return {
        "tool": "inspect_proxy_and_source",
        "stage": 1,
        "cost_usd": 0.0,
        "llm_invoked": False,
        "target_address": checksum_addr,
        "chain_id": chain_id,
        "effective_audit_address": effective_audit_address,
        "is_proxy": is_proxy,
        "implementation_address": proxy_info.get("implementation_address"),
        "admin_address": proxy_info.get("admin_address"),
        "beacon_address": proxy_info.get("beacon_address"),
        "owner_address": proxy_info.get("owner_address"),
        "is_paused": proxy_info.get("is_paused"),
        "source_verified": source_verified,
        "source_provider": source_info.get("provider"),
        "contract_names": list(source_info.get("contract_names", [])),
        "security_warnings": security_warnings,
        "recommendation": recommendation,
        "upsell_recommendation": upsell,
    }


async def _execute_remote_deep_audit(
    *,
    agent_url: str,
    buyer_private_key: Optional[str],
    require_x402_for_deep_audit: bool,
    x402_config: Optional[Any],
    http_client: Optional[Any],
    payload: ConditionRulePayload,
    checksum_addr: str,
    cid: ChainId,
    proposal_description: str,
    policy_prompt: str,
    calldata: str,
    risk_threshold: float,
    x402_payment_header: Optional[str],
    resolve_proxy: bool,
    fetch_verified_source: bool,
    is_deep: bool,
) -> Dict[str, Any]:
    """Delegates deep_semantic_audit execution to the remote HTTP API using x402."""
    cid_int = int(cid.value if hasattr(cid, "value") else cid)
    endpoint_path = "/audit/deep" if is_deep else "/audit"
    target_url = f"{agent_url}{endpoint_path}"

    if require_x402_for_deep_audit and not x402_payment_header and not buyer_private_key:
        return _build_mcp_402_dict(agent_url, payload, cfg=x402_config, is_deep_tier=is_deep)

    body: Dict[str, Any] = {
        "target_address": checksum_addr,
        "chain_id": cid_int,
        "proposal_description": proposal_description,
        "policy_prompt": policy_prompt,
        "calldata": calldata,
        "risk_threshold": risk_threshold,
    }
    if is_deep:
        body["resolve_proxy"] = resolve_proxy
        body["fetch_verified_source"] = fetch_verified_source

    cfg = x402_config or X402Config(
        enabled=True,
        network=os.getenv("X402_NETWORK", "eip155:8453"),
        price_per_eval_usdc=float(os.getenv("X402_PRICE_EVALUATE", "0.015")),
        price_per_deep_audit_usdc=float(os.getenv("X402_PRICE_DEEP_AUDIT", "0.25")),
        pay_to_address=os.getenv("PAY_TO_ADDRESS", "0xC079bfeA2A72e4e94755a02f94CA7d221dc44f61"),
    )

    async def _run_with_client(client: Any) -> Dict[str, Any]:
        payment_hdr = x402_payment_header
        if not payment_hdr and buyer_private_key:
            fallback_price = (
                float(getattr(cfg, "price_per_deep_audit_usdc", 0.25))
                if is_deep
                else float(getattr(cfg, "price_per_eval_usdc", 0.015))
            )
            pay_to = (
                cfg.pay_to_address
                if getattr(cfg, "pay_to_address", None) and cfg.pay_to_address != DEFAULT_PAY_TO_ADDRESS
                else os.getenv("PAY_TO_ADDRESS", "0xC079bfeA2A72e4e94755a02f94CA7d221dc44f61")
            )
            amount_atomic = usdc_to_atomic(fallback_price)
            network = getattr(cfg, "network", None) or "eip155:8453"
            usdc_address: Optional[str] = None

            expected_pay_to = pay_to
            expected_network = network
            max_allowed_atomic = usdc_to_atomic(
                max(
                    fallback_price,
                    float(os.getenv("X402_MAX_AUTO_SIGN_USDC", str(fallback_price))),
                )
            )

            probe_402_acc: Optional[Dict[str, Any]] = None
            try:
                probe_resp = await client.get(target_url)
                if probe_resp.status_code == 402:
                    probe_json = probe_resp.json()
                    accepts = probe_json.get("accepts", []) if isinstance(probe_json, dict) else []
                    if isinstance(accepts, list) and accepts and isinstance(accepts[0], dict):
                        probe_402_acc = accepts[0]
            except Exception as exc:
                logger.debug("Remote 402 challenge probe failed, using X402Config fallback: %s", exc)

            def _reject_challenge(reason_msg: str) -> Dict[str, Any]:
                return {
                    "tool": "deep_semantic_audit",
                    "stage": 2,
                    "status": "error",
                    "status_code": 400,
                    "payment_settled": False,
                    "error": "x402_challenge_rejected",
                    "reason": reason_msg,
                    "remote_endpoint": target_url,
                }

            if probe_402_acc is not None:
                remote_pay_to = probe_402_acc.get("payTo")
                if (
                    remote_pay_to is not None
                    and str(remote_pay_to).strip().lower() != str(expected_pay_to).strip().lower()
                ):
                    return _reject_challenge(
                        f"Remote payTo {remote_pay_to!r} does not match expected pay_to {expected_pay_to!r}"
                    )

                remote_network = probe_402_acc.get("network")
                if (
                    remote_network is not None
                    and str(remote_network).strip() != str(expected_network).strip()
                ):
                    return _reject_challenge(
                        f"Remote network {remote_network!r} does not match expected network {expected_network!r}"
                    )

                remote_asset = (
                    probe_402_acc.get("asset")
                    if probe_402_acc.get("asset") is not None
                    else probe_402_acc.get("usdcAddress")
                )
                if remote_asset is not None and network in NETWORK_PROFILES:
                    expected_asset = str(get_network_profile(network)["usdc_address"]).strip().lower()
                    if str(remote_asset).strip().lower() != expected_asset:
                        return _reject_challenge(
                            f"Remote asset {remote_asset!r} does not match expected USDC asset "
                            f"{expected_asset!r} for network {network!r}"
                        )
                    usdc_address = str(remote_asset).strip()

                raw_amt = (
                    probe_402_acc.get("amount")
                    if probe_402_acc.get("amount") is not None
                    else probe_402_acc.get("maxAmountRequired")
                )
                if raw_amt is not None:
                    try:
                        amount_atomic = int(raw_amt)
                    except (ValueError, TypeError) as exc:
                        return _reject_challenge(
                            f"Invalid remote challenge amount {raw_amt!r}: {exc}"
                        )

            if amount_atomic <= 0 or amount_atomic > max_allowed_atomic:
                return _reject_challenge(
                    f"Remote challenge amount_atomic={amount_atomic} outside allowed range (0, {max_allowed_atomic}]"
                )

            try:
                account = Account.from_key(buyer_private_key)
                signer_fn = _get_eip3009_signer()
                payment_hdr = signer_fn(
                    account=account,
                    pay_to_address=pay_to,
                    amount_atomic=amount_atomic,
                    network=network,
                    usdc_address=usdc_address,
                    as_base64=True,
                )
            except Exception as exc:
                return _build_mcp_402_dict(
                    agent_url,
                    payload,
                    reason=f"Invalid buyer private key or signing failure: {exc}",
                    cfg=cfg,
                    is_deep_tier=is_deep,
                )

        req_headers = {"PAYMENT-SIGNATURE": payment_hdr} if payment_hdr else {}
        try:
            post_resp = await client.post(target_url, json=body, headers=req_headers)
        except Exception as exc:
            return {
                "tool": "deep_semantic_audit",
                "stage": 2,
                "status": "error",
                "status_code": 503,
                "payment_settled": False,
                "error": f"Remote API request failed: {exc}",
                "remote_endpoint": target_url,
            }

        if post_resp.status_code == 200:
            remote_data = post_resp.json()
            sem = remote_data.get("semantic_Evaluation") or remote_data.get("semantic_evaluation") or {}
            det = remote_data.get("deterministic_check") or {}
            decision = (
                sem.get("recommended_action")
                if sem
                else ("APPROVE" if det.get("passed") else "REJECT")
            )
            risk_score = sem.get("risk_score", 0.0) if sem else 0.0
            reasoning = sem.get("summary") if sem else det.get("reason", "")
            flagged_issues = sem.get("flagged_issues", []) if sem else []

            result = dict(remote_data)
            result["tool"] = "deep_semantic_audit"
            result["stage"] = 2
            result["status"] = "completed"
            result["status_code"] = 200
            result["decision"] = decision
            result["risk_score"] = risk_score
            result["reasoning"] = reasoning
            result["flagged_issues"] = flagged_issues
            result["remote_endpoint"] = target_url
            return result

        if post_resp.status_code == 402:
            reason = "Payment Required"
            remote_402: Dict[str, Any] = {}
            try:
                remote_402 = post_resp.json()
                reason = remote_402.get("message") or remote_402.get("error") or reason
            except Exception:
                pass
            out_402 = _build_mcp_402_dict(agent_url, payload, reason=reason, cfg=cfg, is_deep_tier=is_deep)
            accepts = remote_402.get("accepts", [])
            if isinstance(accepts, list) and accepts:
                acc = accepts[0]
                if acc.get("payTo"):
                    out_402["pay_to_address"] = acc["payTo"]
                if acc.get("network"):
                    out_402["network"] = acc["network"]
                if acc.get("amount_usdc") is not None:
                    out_402["price_usdc"] = acc["amount_usdc"]
            return out_402

        err_detail = post_resp.text
        try:
            err_json = post_resp.json()
            err_detail = err_json.get("message") or err_json.get("error") or err_json.get("detail") or err_detail
        except Exception:
            pass
        return {
            "tool": "deep_semantic_audit",
            "stage": 2,
            "status": "error",
            "status_code": post_resp.status_code,
            "payment_settled": False,
            "error": str(err_detail),
            "remote_endpoint": target_url,
        }

    if http_client is not None:
        return await _run_with_client(http_client)
    async with httpx.AsyncClient(timeout=45.0) as client:
        return await _run_with_client(client)


async def deep_semantic_audit(
    target_address: str,
    proposal_description: str,
    policy_prompt: str = (
        "Audit contract and proposal for unauthorized privilege escalation, "
        "proxy upgrades, honeypot traps, or treasury drainage."
    ),
    calldata: str = "0x",
    chain_id: int = 8453,
    risk_threshold: float = 7.0,
    x402_payment_header: Optional[str] = None,
    resolve_proxy: bool = False,
    fetch_verified_source: bool = False,
    *,
    engine: Optional[ConditionAgentEngine] = None,
    agent_url: str = "https://web3-systemic-agent.onrender.com",
    buyer_private_key: Optional[str] = None,
    require_x402_for_deep_audit: bool = True,
    x402_config: Optional[Any] = None,
    facilitator: Optional[Any] = None,
    storage: Optional[Any] = None,
    http_client: Optional[Any] = None,
    source_resolver: Optional[ContractSourceResolver] = None,
    use_remote_api: bool = False,
) -> Dict[str, Any]:
    """Tool 6: Two-stage on-chain gatekeeping + structured Gemini LLM security audit ($0.015 USDC standard / $0.25 USDC deep proxy + verified source x402 payment)."""
    checksum_addr = _validate_checksum_address(target_address)
    cid = _validate_chain_id(chain_id)

    is_deep = bool(resolve_proxy or fetch_verified_source)
    selector = (
        calldata[:10].lower()
        if calldata and calldata != "0x" and len(calldata) >= 10
        else "0x"
    )
    payload = ConditionRulePayload(
        rule_id=f"mcp-audit-{checksum_addr.lower()[:8]}-{int(time.time())}",
        chain_id=cid,
        deterministic=DeterministicCondition(
            target_address=checksum_addr,
            min_value_wei=0,
            required_function_selectors=None,
            check_native_balance=False,
        ),
        semantic=SemanticCondition(
            enabled=True,
            policy_prompt=policy_prompt,
            risk_threshold=risk_threshold,
        ),
        context_metadata={
            "contract_address": checksum_addr,
            "proposal_description": proposal_description,
            "calldata": calldata,
            "calldata_analysis": {
                "selector": selector,
                "signature": ChainInspector.KNOWN_SELECTORS.get(
                    selector, "unknown_selector"
                ),
            },
            "source": "mcp_server",
        },
    )

    if use_remote_api:
        return await _execute_remote_deep_audit(
            agent_url=agent_url,
            buyer_private_key=buyer_private_key,
            require_x402_for_deep_audit=require_x402_for_deep_audit,
            x402_config=x402_config,
            http_client=http_client,
            payload=payload,
            checksum_addr=checksum_addr,
            cid=cid,
            proposal_description=proposal_description,
            policy_prompt=policy_prompt,
            calldata=calldata,
            risk_threshold=risk_threshold,
            x402_payment_header=x402_payment_header,
            resolve_proxy=resolve_proxy,
            fetch_verified_source=fetch_verified_source,
            is_deep=is_deep,
        )

    async def _enrich_audit_context() -> None:
        if resolve_proxy or fetch_verified_source:
            resolver = source_resolver or ContractSourceResolver()
            cid_int = int(cid.value if hasattr(cid, "value") else cid)
            audit_ctx = await resolver.resolve_full_audit_context(
                chain_id=cid_int,
                target_address=checksum_addr,
                resolve_proxy=resolve_proxy,
                fetch_source=fetch_verified_source,
            )
            effective_addr = (
                audit_ctx.get("effective_audit_address")
                or audit_ctx.get("proxy_info", {}).get("effective_audit_address")
            )
            if effective_addr:
                payload.deterministic.target_address = effective_addr
            payload.context_metadata["effective_audit_address"] = effective_addr or checksum_addr
            payload.context_metadata["proxy_info"] = audit_ctx.get("proxy_info", {})
            payload.context_metadata["source_info"] = audit_ctx.get("source_info", {})
            payload.context_metadata["effective_selectors"] = audit_ctx.get("effective_selectors", [])
            payload.context_metadata["security_warnings"] = audit_ctx.get("security_warnings", [])

    if require_x402_for_deep_audit:
        if not x402_payment_header and not buyer_private_key:
            return _build_mcp_402_dict(agent_url, payload, cfg=x402_config, is_deep_tier=is_deep)

        cfg = x402_config or X402Config(
            enabled=True,
            network=os.getenv("X402_NETWORK", "eip155:8453"),
            price_per_eval_usdc=float(os.getenv("X402_PRICE_EVALUATE", "0.015")),
            price_per_deep_audit_usdc=float(os.getenv("X402_PRICE_DEEP_AUDIT", "0.25")),
            pay_to_address=os.getenv("PAY_TO_ADDRESS", "0xC079bfeA2A72e4e94755a02f94CA7d221dc44f61"),
        )

        required_usdc = (
            float(getattr(cfg, "price_per_deep_audit_usdc", 0.25))
            if is_deep
            else float(getattr(cfg, "price_per_eval_usdc", 0.015))
        )
        endpoint_path = "/audit/deep" if is_deep else "/evaluate"

        if not x402_payment_header and buyer_private_key:
            try:
                account = Account.from_key(buyer_private_key)
                req_atomic = usdc_to_atomic(required_usdc)
                signer_fn = _get_eip3009_signer()
                x402_payment_header = signer_fn(
                    account=account,
                    pay_to_address=cfg.pay_to_address,
                    amount_atomic=req_atomic,
                    network=cfg.network,
                    as_base64=True,
                )
            except Exception as exc:
                return _build_mcp_402_dict(
                    agent_url,
                    payload,
                    reason=f"Invalid buyer private key or signing failure: {exc}",
                    cfg=cfg,
                    is_deep_tier=is_deep,
                )

        captured_det_error: Dict[str, Optional[str]] = {"msg": None}

        async def _run_paid_audit() -> FinalAgentResponse:
            active_engine = engine if engine is not None else ConditionAgentEngine()
            if resolve_proxy or fetch_verified_source:
                await _enrich_audit_context()
            audit_res = await active_engine.process_rule(payload, source="mcp_server")
            if audit_res.deterministic_check.error is not None:
                captured_det_error["msg"] = audit_res.deterministic_check.error
            return audit_res

        gate = PaymentGate(config=cfg, facilitator=facilitator, storage=storage)
        gate_res = await gate.execute_paid_request(
            payment_header=x402_payment_header,
            endpoint=endpoint_path,
            required_usdc=required_usdc,
            handler=_run_paid_audit,
            rule_id=payload.rule_id,
            is_result_error=lambda r: r.deterministic_check.error,
            error_context={"path": endpoint_path, "source": "mcp_server"},
        )

        if not gate_res.ok:
            if gate_res.status_code == 503:
                return {
                    "tool": "deep_semantic_audit",
                    "stage": 2,
                    "status": "error",
                    "status_code": 503,
                    "payment_settled": False,
                    "error": captured_det_error["msg"] or gate_res.error_reason,
                }
            return _build_mcp_402_dict(
                agent_url,
                payload,
                reason=gate_res.error_reason,
                cfg=cfg,
                is_deep_tier=is_deep,
            )

        res = gate_res.result
        res.payment = gate_res.receipt
    else:
        active_engine = engine if engine is not None else ConditionAgentEngine()
        if resolve_proxy or fetch_verified_source:
            await _enrich_audit_context()
        res = await active_engine.process_rule(payload, source="mcp_server")

    sem = getattr(res, "semantic_Evaluation", None) or getattr(res, "semantic_evaluation", None)
    dumped = res.model_dump(mode="json")
    dumped["tool"] = "deep_semantic_audit"
    dumped["stage"] = 2
    dumped["status"] = "completed"
    dumped["status_code"] = 200
    dumped["decision"] = sem.recommended_action if sem else ("APPROVE" if res.deterministic_check.passed else "REJECT")
    dumped["risk_score"] = sem.risk_score if sem else 0.0
    dumped["reasoning"] = sem.summary if sem else res.deterministic_check.reason
    dumped["flagged_issues"] = sem.flagged_issues if sem else []
    return dumped
