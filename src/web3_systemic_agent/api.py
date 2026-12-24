"""
HTTP API Service Layer for Web3 Condition-Action Trigger Agent (thin backwards-compatible facade).
Delegates implementation to ``src.http_api`` while preserving all module-level symbols and
monkeypatch targets expected by ``api.py``, ``uvicorn api:app``, and existing test suites.
"""

import asyncio  # noqa: F401 - exposed for test monkeypatching (src.api.asyncio.*)
import os
import sys

# Ensure module search paths support running directly or as a package
_CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
_PARENT_DIR = os.path.abspath(os.path.join(_CURRENT_DIR, ".."))
_SRC_DIR = _PARENT_DIR if os.path.basename(_CURRENT_DIR) == "web3_systemic_agent" else _CURRENT_DIR
_ROOT_DIR = (
    os.path.abspath(os.path.join(_SRC_DIR, ".."))
    if os.path.basename(_SRC_DIR) == "src"
    else _SRC_DIR
)
_SCRIPTS_DIR = os.path.join(_ROOT_DIR, "scripts")
for _p in (_ROOT_DIR, _SRC_DIR, _SCRIPTS_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from web3 import AsyncWeb3  # noqa: F401 - exposed for test monkeypatching (src.api.AsyncWeb3)

try:
    from scripts.block_contract_scanner import (  # noqa: F401
        audit_discovered_contracts,
        get_latest_block_number,
        scan_recent_blocks,
    )
except ImportError:
    try:
        from block_contract_scanner import (  # noqa: F401
            audit_discovered_contracts,
            get_latest_block_number,
            scan_recent_blocks,
        )
    except ImportError:
        get_latest_block_number = None
        scan_recent_blocks = None
        audit_discovered_contracts = None

try:
    from web3_systemic_agent.chain_inspector import ChainInspector  # noqa: F401
    from web3_systemic_agent.engine import ConditionAgentEngine  # noqa: F401
    from web3_systemic_agent.governance_connector import (  # noqa: F401
        GovernanceAuditReport,
        GovernanceProposal,
        GovernanceScanRequest,
        SnapshotGovernanceConnector,
        get_curated_dao_proposals,
    )
    from web3_systemic_agent.http_api import (  # noqa: F401
        ICON_SVG_CONTENT,
        LLMS_FULL_TXT_CONTENT,
        LLMS_TXT_CONTENT,
        ROBOTS_TXT_CONTENT,
        SECURITY_TXT_CONTENT,
        ContractReportResponse,
        EnqueueJobResponse,
        HealthCheckResponse,
        JobStatusResponse,
        MCPDiscoveryResponse,
        RecentFeedResponse,
        RuleValidationResponse,
        ServiceDiscoveryResponse,
        SimpleHealthResponse,
        ValidationDetail,
        _ADMIN_PROTECTED_PATHS,
        _apply_prompt_injection_guard,
        _background_scanner_worker,
        _build_contract_report_context,
        _build_feed_item,
        _build_landing_html,
        _build_report_html,
        _build_report_svg,
        _chain_display_name,
        _enrich_openapi_schema,
        _extract_payment_header,
        _extract_target_address_from_row,
        _get_public_url,
        _is_valid_admin_key,
        _log_mcp_telemetry,
        _log_x402_settled,
        _normalize_required_query_param,
        _normalize_required_schema_field,
        _resolve_report_badge,
        _resolve_supported_chain_id,
        _screen_rule_prompt_injection,
        _short_address,
        _wants_html_response,
        configure_runtime_logging,
        create_app,
        get_batch_max_items,
    )
    from web3_systemic_agent.mcp_server import Web3SystemicMCPServer  # noqa: F401
    from web3_systemic_agent.preflight_firewall import PreflightFirewall  # noqa: F401
    from web3_systemic_agent.schemas import PaymentReceipt  # noqa: F401
    from web3_systemic_agent.semantic_evaluator import (  # noqa: F401
        GeminiSemanticEvaluator,
        MockSemanticEvaluator,
        OpenAISemanticEvaluator,
        get_semantic_evaluator,
    )
    from web3_systemic_agent.source_resolver import ContractSourceResolver  # noqa: F401
    from web3_systemic_agent.storage import AgentStorage  # noqa: F401
    from web3_systemic_agent.task_worker import AgentWorkerPool, JobRecord, JobStatus, JobStore  # noqa: F401
    from web3_systemic_agent.x402_payment import (  # noqa: F401
        NETWORK_PROFILES,
        HTTPX402Facilitator,
        MockX402Facilitator,
        X402Config,
        get_network_profile,
        get_x402_facilitator,
    )
except ImportError:
    from chain_inspector import ChainInspector  # noqa: F401
    from engine import ConditionAgentEngine  # noqa: F401
    from governance_connector import (  # noqa: F401
        GovernanceAuditReport,
        GovernanceProposal,
        GovernanceScanRequest,
        SnapshotGovernanceConnector,
        get_curated_dao_proposals,
    )
    from http_api import (  # noqa: F401
        ICON_SVG_CONTENT,
        LLMS_FULL_TXT_CONTENT,
        LLMS_TXT_CONTENT,
        ROBOTS_TXT_CONTENT,
        SECURITY_TXT_CONTENT,
        ContractReportResponse,
        EnqueueJobResponse,
        HealthCheckResponse,
        JobStatusResponse,
        MCPDiscoveryResponse,
        RecentFeedResponse,
        RuleValidationResponse,
        ServiceDiscoveryResponse,
        SimpleHealthResponse,
        ValidationDetail,
        _ADMIN_PROTECTED_PATHS,
        _apply_prompt_injection_guard,
        _background_scanner_worker,
        _build_contract_report_context,
        _build_feed_item,
        _build_landing_html,
        _build_report_html,
        _build_report_svg,
        _chain_display_name,
        _enrich_openapi_schema,
        _extract_payment_header,
        _extract_target_address_from_row,
        _get_public_url,
        _is_valid_admin_key,
        _log_mcp_telemetry,
        _log_x402_settled,
        _normalize_required_query_param,
        _normalize_required_schema_field,
        _resolve_report_badge,
        _resolve_supported_chain_id,
        _screen_rule_prompt_injection,
        _short_address,
        _wants_html_response,
        configure_runtime_logging,
        create_app,
        get_batch_max_items,
    )
    from mcp_server import Web3SystemicMCPServer  # noqa: F401
    from preflight_firewall import PreflightFirewall  # noqa: F401
    from schemas import PaymentReceipt  # noqa: F401
    from semantic_evaluator import (  # noqa: F401
        GeminiSemanticEvaluator,
        MockSemanticEvaluator,
        OpenAISemanticEvaluator,
        get_semantic_evaluator,
    )
    from source_resolver import ContractSourceResolver  # noqa: F401
    from storage import AgentStorage  # noqa: F401
    from task_worker import AgentWorkerPool, JobRecord, JobStatus, JobStore  # noqa: F401
    from x402_payment import (  # noqa: F401
        NETWORK_PROFILES,
        HTTPX402Facilitator,
        MockX402Facilitator,
        X402Config,
        get_network_profile,
        get_x402_facilitator,
    )

# Module-level default application instance
app = create_app()
