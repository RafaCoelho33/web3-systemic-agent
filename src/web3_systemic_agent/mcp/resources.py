"""
MCP Resource Readers and Prompt Template Renderers for Web3 Systemic Agent.
"""

import os
from typing import Any, Dict, List, Optional

try:
    from web3_systemic_agent.governance_connector import get_curated_dao_proposals
    from web3_systemic_agent.x402_payment import DEFAULT_PAY_TO_ADDRESS, X402Config
except ImportError:
    from governance_connector import get_curated_dao_proposals
    from x402_payment import DEFAULT_PAY_TO_ADDRESS, X402Config

try:
    from scripts.block_contract_scanner import (
        HIGH_RISK_KEYWORDS,
        KNOWN_SELECTORS as SCANNER_KNOWN_SELECTORS,
    )
    from scripts.dex_pool_monitor import HONEYPOT_SELECTORS
except ImportError:
    try:
        from block_contract_scanner import (
            HIGH_RISK_KEYWORDS,
            KNOWN_SELECTORS as SCANNER_KNOWN_SELECTORS,
        )
        from dex_pool_monitor import HONEYPOT_SELECTORS
    except ImportError:
        from web3_systemic_agent.evm_utils import (
            HIGH_RISK_KEYWORDS,
            HONEYPOT_SELECTORS,
            KNOWN_SELECTORS as SCANNER_KNOWN_SELECTORS,
        )


async def read_resource(
    uri: str,
    *,
    x402_config: Optional[Any] = None,
    storage: Optional[Any] = None,
) -> Dict[str, Any]:
    """Reads and returns the JSON payload for a known MCP resource URI."""
    if uri == "web3://x402/pricing":
        cfg = x402_config or X402Config(
            enabled=True,
            network=os.getenv("X402_NETWORK", "eip155:8453"),
            price_per_token_check_usdc=float(os.getenv("X402_PRICE_TOKEN_CHECK", "0.005")),
            price_per_preflight_usdc=float(os.getenv("X402_PRICE_PREFLIGHT", "0.01")),
            price_per_eval_usdc=float(os.getenv("X402_PRICE_EVALUATE", "0.015")),
            price_per_deep_audit_usdc=float(os.getenv("X402_PRICE_DEEP_AUDIT", "0.25")),
            pay_to_address=os.getenv("PAY_TO_ADDRESS", "0xC079bfeA2A72e4e94755a02f94CA7d221dc44f61"),
        )
        pay_to = (
            cfg.pay_to_address
            if getattr(cfg, "pay_to_address", None) and cfg.pay_to_address != DEFAULT_PAY_TO_ADDRESS
            else os.getenv("PAY_TO_ADDRESS", "0xC079bfeA2A72e4e94755a02f94CA7d221dc44f61")
        )
        return {
            "protocol": "x402",
            "asset": getattr(cfg, "asset", "USDC"),
            "network": getattr(cfg, "network", "eip155:8453"),
            "pay_to_address": pay_to,
            "stage_1_free_mcp_tools": [
                "scan_contract_selectors",
                "check_token_honeypot",
                "scan_dao_proposals",
                "preflight_tx_firewall",
                "inspect_proxy_and_source",
            ],
            "tiers": {
                "token_check": {
                    "endpoint": "/token/check",
                    "price_usdc": float(getattr(cfg, "price_per_token_check_usdc", 0.005)),
                },
                "preflight": {
                    "endpoint": "/preflight",
                    "price_usdc": float(getattr(cfg, "price_per_preflight_usdc", 0.01)),
                },
                "standard_audit": {
                    "endpoint": "/audit",
                    "mcp_tool": "deep_semantic_audit",
                    "price_usdc": float(getattr(cfg, "price_per_eval_usdc", 0.015)),
                },
                "deep_audit": {
                    "endpoint": "/audit/deep",
                    "mcp_tool": "deep_semantic_audit (resolve_proxy=True or fetch_verified_source=True)",
                    "price_usdc": float(getattr(cfg, "price_per_deep_audit_usdc", 0.25)),
                },
            },
        }

    if uri == "web3://security/selectors-catalog":
        return {
            "known_selectors": dict(SCANNER_KNOWN_SELECTORS),
            "high_risk_keywords": list(HIGH_RISK_KEYWORDS),
            "honeypot_selectors": dict(HONEYPOT_SELECTORS),
        }

    if uri == "web3://feed/dao-curated-proposals":
        proposals = get_curated_dao_proposals(limit=10)
        return {
            "count": len(proposals),
            "proposals": [p.model_dump(mode="json") for p in proposals],
        }

    if uri == "web3://feed/recent-audits":
        evaluations: List[Dict[str, Any]] = []
        if storage is not None and hasattr(storage, "get_recent_feed_evaluations"):
            rows = await storage.get_recent_feed_evaluations(limit=10)
            if isinstance(rows, list):
                evaluations = rows
        return {
            "count": len(evaluations),
            "evaluations": evaluations,
        }

    raise ValueError(f"Resource not found: {uri}")


def get_prompt(name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Renders a named MCP prompt template with validated arguments."""
    args = arguments if isinstance(arguments, dict) else {}

    if name == "audit-token-before-swap":
        token_address = str(args.get("token_address") or "").strip()
        if not token_address:
            raise ValueError("Missing required prompt argument: 'token_address'")
        chain_id = args.get("chain_id", 8453)
        prompt_text = (
            f"Perform a pre-swap security audit for token `{token_address}` on chain_id={chain_id}:\n"
            f"1. Call `check_token_honeypot(token_address='{token_address}', chain_id={chain_id})` (Free Stage 1).\n"
            f"2. Call `scan_contract_selectors(target_address='{token_address}', chain_id={chain_id})` (Free Stage 1).\n"
            f"3. Call `inspect_proxy_and_source(target_address='{token_address}', chain_id={chain_id})` (Free Stage 1).\n"
            "4. If honeypot traps, privileged backdoors (mint/setTax/upgradeTo), or unverified proxy risks are flagged, "
            "escalate to `deep_semantic_audit` with `resolve_proxy=True` and `fetch_verified_source=True` before swapping."
        )
        return {
            "description": "Pre-swap ERC-20 token security audit workflow",
            "messages": [
                {
                    "role": "user",
                    "content": {"type": "text", "text": prompt_text},
                }
            ],
        }

    if name == "pre-sign-transaction-firewall":
        to_address = str(args.get("to_address") or "").strip()
        if not to_address:
            raise ValueError("Missing required prompt argument: 'to_address'")
        calldata = str(args.get("calldata") or "0x").strip()
        prompt_text = (
            f"Run a pre-sign firewall check before signing a transaction to `{to_address}` with calldata `{calldata}`:\n"
            f"1. Call `preflight_tx_firewall(to_address='{to_address}', calldata='{calldata}', run_simulation=True)` (Free Stage 1).\n"
            f"2. Call `inspect_proxy_and_source(target_address='{to_address}')` to verify whether the destination is an upgradeable proxy.\n"
            "3. Block execution immediately if `verdict == 'BLOCK'`, unlimited approval risks, EIP-712 phishing, or prompt injection are detected."
        )
        return {
            "description": "Pre-sign transaction security firewall inspection",
            "messages": [
                {
                    "role": "user",
                    "content": {"type": "text", "text": prompt_text},
                }
            ],
        }

    if name == "audit-dao-governance-space":
        space_id = str(args.get("space_id") or "arbitrumfoundation.eth").strip()
        prompt_text = (
            f"Audit recent governance proposals for Snapshot DAO space `{space_id}`:\n"
            f"1. Call `scan_dao_proposals(space_id='{space_id}', limit=5)` (Free Stage 1).\n"
            "2. For any proposal containing an on-chain `target_address` and non-empty `calldata`, run "
            "`preflight_tx_firewall` and `inspect_proxy_and_source`.\n"
            "3. Escalate suspicious or high-impact treasury/upgrade payloads to `deep_semantic_audit`."
        )
        return {
            "description": "Snapshot DAO governance security audit workflow",
            "messages": [
                {
                    "role": "user",
                    "content": {"type": "text", "text": prompt_text},
                }
            ],
        }

    raise ValueError(f"Prompt not found: {name}")
