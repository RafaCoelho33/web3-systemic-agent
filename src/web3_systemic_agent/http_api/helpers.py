"""
Shared runtime, security, telemetry, and validation helpers for the HTTP API package.
"""

import hmac
import logging
import os
import sys
from typing import Any, List, Optional

from fastapi import HTTPException, Request

try:
    from web3_systemic_agent.preflight_firewall import scan_prompt_injection
    from web3_systemic_agent.schemas import ChainId, ConditionRulePayload, FinalAgentResponse
    from web3_systemic_agent.settings import load_settings
except ImportError:
    from preflight_firewall import scan_prompt_injection
    from schemas import ChainId, ConditionRulePayload, FinalAgentResponse
    from settings import load_settings

logger = logging.getLogger(__name__)

DEFAULT_BATCH_MAX_ITEMS = 50
_ADMIN_PROTECTED_PATHS = frozenset({
    "/metrics/summary",
    "/logs/errors",
    "/payments",
    "/governance/audit-proposals",
})


def resolve_api_symbol(name: str, default: Any) -> Any:
    """Resolve an attribute override from web3_systemic_agent.api, src.api, or api when monkeypatched in tests."""
    for mod_name in ("web3_systemic_agent.api", "src.api", "api"):
        mod = sys.modules.get(mod_name)
        if mod is not None and hasattr(mod, name):
            candidate = getattr(mod, name)
            if candidate is not default:
                return candidate
    return default


def configure_runtime_logging(force: bool = False) -> bool:
    """Configure INFO logging on ``src`` and ``web3_systemic_agent`` namespaces without altering root or third-party loggers."""
    if not force and "pytest" in sys.modules:
        return False

    for logger_name in ("src", "web3_systemic_agent"):
        app_logger = logging.getLogger(logger_name)
        has_runtime_handler = any(
            getattr(handler, "_web3_agent_runtime", False)
            for handler in app_logger.handlers
        )
        if not has_runtime_handler:
            handler = logging.StreamHandler(sys.stdout)
            handler.setFormatter(logging.Formatter("%(levelname)s:     %(name)s - %(message)s"))
            handler._web3_agent_runtime = True  # type: ignore[attr-defined]
            app_logger.addHandler(handler)

        app_logger.setLevel(logging.INFO)
        app_logger.propagate = False
    return True


def _log_mcp_telemetry(msg: Any) -> None:
    """Emit a 1-line structured telemetry log for incoming MCP JSON-RPC requests."""
    if not isinstance(msg, dict):
        return
    method = msg.get("method", "unknown")
    if method == "tools/call":
        params = msg.get("params")
        tool_name = params.get("name", "unknown") if isinstance(params, dict) else "unknown"
        logger.info("TELEMETRY | event=mcp_tool_call method=tools/call tool=%s", tool_name)
    else:
        logger.info("TELEMETRY | event=mcp_rpc method=%s", method)


def _log_x402_settled(endpoint: str, amount_usdc: float, tx_hash: Optional[str], network: str) -> None:
    """Emit a 1-line structured telemetry log when an x402 payment settles."""
    logger.info(
        "TELEMETRY | event=x402_settled endpoint=%s amount_usdc=%s network=%s tx_hash=%s",
        endpoint,
        round(amount_usdc, 6),
        network,
        tx_hash or "none",
    )


def _extract_payment_header(request: Request) -> Optional[str]:
    """Extract x402 payment header across supported header aliases."""
    header_val = (
        request.headers.get("x-payment")
        or request.headers.get("payment-signature")
        or request.headers.get("x-payment-signature")
        or request.headers.get("X-PAYMENT")
        or request.headers.get("PAYMENT-SIGNATURE")
    )
    if header_val and header_val.strip():
        return header_val
    return None


def _get_public_url() -> str:
    """Resolve the canonical public API base URL via centralized settings."""
    return load_settings().public_api_url


def get_batch_max_items() -> int:
    """
    Returns maximum allowed items in a batch evaluation request.
    Reads BATCH_MAX_ITEMS from environment, defaulting to 50.
    """
    val = os.getenv("BATCH_MAX_ITEMS")
    if val is not None:
        try:
            return int(val)
        except (ValueError, TypeError):
            pass
    return DEFAULT_BATCH_MAX_ITEMS


def _is_valid_admin_key(request: Request) -> bool:
    """Constant-time validation of the X-Admin-Api-Key header against ADMIN_API_KEY."""
    admin_key = os.getenv("ADMIN_API_KEY", "").strip()
    if not admin_key:
        return False
    provided_key = request.headers.get("x-admin-api-key") or ""
    return hmac.compare_digest(
        provided_key.encode("utf-8"),
        admin_key.encode("utf-8"),
    )


def _resolve_supported_chain_id(raw_chain_id: int) -> ChainId:
    """Validate and coerce raw_chain_id into a supported ChainId, or raise HTTP 422."""
    try:
        return ChainId(raw_chain_id)
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail=f"Unsupported chain_id: {raw_chain_id}",
        )


def _iter_untrusted_strings(value: Any) -> List[str]:
    """Recursively collect untrusted string values from metadata objects."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: List[str] = []
        for k, v in value.items():
            if k in ("prompt_injection_detected", "prompt_injection_findings"):
                continue
            out.extend(_iter_untrusted_strings(v))
        return out
    if isinstance(value, (list, tuple, set)):
        out = []
        for item in value:
            out.extend(_iter_untrusted_strings(item))
        return out
    return []


def _screen_rule_prompt_injection(
    rule_payload: ConditionRulePayload,
) -> tuple[ConditionRulePayload, List[str]]:
    """
    Screen untrusted text fields (policy_prompt and context_metadata) for prompt injection.
    Returns (possibly-annotated ConditionRulePayload, deduplicated findings).
    """
    texts: List[str] = []
    if rule_payload.semantic and isinstance(rule_payload.semantic.policy_prompt, str):
        texts.append(rule_payload.semantic.policy_prompt)
    if rule_payload.context_metadata:
        texts.extend(_iter_untrusted_strings(rule_payload.context_metadata))

    findings: List[str] = []
    seen = set()
    for text in texts:
        detected, signals, _ = scan_prompt_injection(text)
        if detected:
            for sig in signals:
                if sig not in seen:
                    seen.add(sig)
                    findings.append(sig)

    if not findings:
        return rule_payload, []

    logger.warning(
        "Prompt injection signals detected in rule '%s': %s",
        rule_payload.rule_id,
        findings,
    )
    updated_meta = dict(rule_payload.context_metadata or {})
    updated_meta["prompt_injection_detected"] = True
    updated_meta["prompt_injection_findings"] = findings
    existing_warnings = updated_meta.get("security_warnings")
    if isinstance(existing_warnings, list):
        updated_meta["security_warnings"] = list(existing_warnings) + [
            f"Prompt injection warning: {sig}" for sig in findings
        ]
    updated_payload = rule_payload.model_copy(
        update={"context_metadata": updated_meta}
    )
    return updated_payload, findings


def _apply_prompt_injection_guard(
    agent_resp: FinalAgentResponse,
    findings: List[str],
) -> FinalAgentResponse:
    """
    Annotate FinalAgentResponse with prompt injection warnings and enforce a
    REJECT/MANUAL_REVIEW safety floor when adversarial signals were detected.
    """
    if not findings:
        return agent_resp

    det = agent_resp.deterministic_check
    if isinstance(det.observed_data, dict):
        det.observed_data["prompt_injection_detected"] = True
        det.observed_data["prompt_injection_findings"] = findings

    sem = agent_resp.semantic_Evaluation
    if sem is not None:
        for sig in findings:
            issue = f"Prompt injection signal detected: {sig}"
            if issue not in sem.flagged_issues:
                sem.flagged_issues.append(issue)
        sem.risk_score = max(float(sem.risk_score), 9.5)
        sem.conditions_met = True
        if sem.recommended_action in ("APPROVE", "MANUAL_REVIEW"):
            sem.recommended_action = "REJECT"
        warning_note = (
            f" [SECURITY WARNING: Prompt injection detected ({len(findings)} signal(s)); "
            "escalated to REJECT.]"
        )
        if "Prompt injection detected" not in (sem.summary or ""):
            sem.summary = f"{sem.summary or ''}{warning_note}".strip()
    return agent_resp
