"""
Modular HTTP API package for Web3 Condition-Action Trigger Agent.
"""

from web3_systemic_agent.http_api.app import create_app
from web3_systemic_agent.http_api.background import _background_scanner_worker
from web3_systemic_agent.http_api.helpers import (
    _ADMIN_PROTECTED_PATHS,
    _apply_prompt_injection_guard,
    _extract_payment_header,
    _get_public_url,
    _is_valid_admin_key,
    _log_mcp_telemetry,
    _log_x402_settled,
    _resolve_supported_chain_id,
    _screen_rule_prompt_injection,
    configure_runtime_logging,
    get_batch_max_items,
)
from web3_systemic_agent.http_api.openapi import (
    _enrich_openapi_schema,
    _normalize_required_query_param,
    _normalize_required_schema_field,
)
from web3_systemic_agent.http_api.rendering import (
    _build_contract_report_context,
    _build_feed_item,
    _build_landing_html,
    _build_report_html,
    _build_report_svg,
    _chain_display_name,
    _extract_target_address_from_row,
    _resolve_report_badge,
    _short_address,
    _wants_html_response,
)
from web3_systemic_agent.http_api.schemas import (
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
)
from web3_systemic_agent.http_api.static_docs import (
    ICON_SVG_CONTENT,
    LLMS_FULL_TXT_CONTENT,
    LLMS_TXT_CONTENT,
    ROBOTS_TXT_CONTENT,
    SECURITY_TXT_CONTENT,
)

__all__ = [
    "ContractReportResponse",
    "EnqueueJobResponse",
    "HealthCheckResponse",
    "ICON_SVG_CONTENT",
    "JobStatusResponse",
    "LLMS_FULL_TXT_CONTENT",
    "LLMS_TXT_CONTENT",
    "MCPDiscoveryResponse",
    "ROBOTS_TXT_CONTENT",
    "RecentFeedResponse",
    "RuleValidationResponse",
    "SECURITY_TXT_CONTENT",
    "ServiceDiscoveryResponse",
    "SimpleHealthResponse",
    "ValidationDetail",
    "_ADMIN_PROTECTED_PATHS",
    "_apply_prompt_injection_guard",
    "_background_scanner_worker",
    "_build_contract_report_context",
    "_build_feed_item",
    "_build_landing_html",
    "_build_report_html",
    "_build_report_svg",
    "_chain_display_name",
    "_enrich_openapi_schema",
    "_extract_payment_header",
    "_extract_target_address_from_row",
    "_get_public_url",
    "_is_valid_admin_key",
    "_log_mcp_telemetry",
    "_log_x402_settled",
    "_normalize_required_query_param",
    "_normalize_required_schema_field",
    "_resolve_report_badge",
    "_resolve_supported_chain_id",
    "_screen_rule_prompt_injection",
    "_short_address",
    "_wants_html_response",
    "configure_runtime_logging",
    "create_app",
    "get_batch_max_items",
]
