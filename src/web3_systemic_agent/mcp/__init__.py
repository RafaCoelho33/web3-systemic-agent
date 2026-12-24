"""
Modular Model Context Protocol (MCP) Package for Web3 Systemic Agent.
"""

try:
    from web3_systemic_agent.mcp.dry_run import run_dry_run
    from web3_systemic_agent.mcp.manifests import (
        MCP_PROTOCOL_VERSION,
        MCP_SERVER_NAME,
        MCP_SERVER_VERSION,
        SUPPORTED_MCP_VERSIONS,
        get_prompts_manifest,
        get_resources_manifest,
        get_tools_manifest,
    )
    from web3_systemic_agent.mcp.resources import get_prompt, read_resource
    from web3_systemic_agent.mcp.rpc import handle_jsonrpc, run_stdio_server
    from web3_systemic_agent.mcp.tools import (
        _build_mcp_402_dict,
        _execute_remote_deep_audit,
        _resolve_contract_bytecode,
        _validate_chain_id,
        _validate_checksum_address,
        check_token_honeypot,
        deep_semantic_audit,
        inspect_proxy_and_source,
        preflight_tx_firewall,
        scan_contract_selectors,
        scan_dao_proposals,
    )
except ImportError:
    from mcp.dry_run import run_dry_run
    from mcp.manifests import (
        MCP_PROTOCOL_VERSION,
        MCP_SERVER_NAME,
        MCP_SERVER_VERSION,
        SUPPORTED_MCP_VERSIONS,
        get_prompts_manifest,
        get_resources_manifest,
        get_tools_manifest,
    )
    from mcp.resources import get_prompt, read_resource
    from mcp.rpc import handle_jsonrpc, run_stdio_server
    from mcp.tools import (
        _build_mcp_402_dict,
        _execute_remote_deep_audit,
        _resolve_contract_bytecode,
        _validate_chain_id,
        _validate_checksum_address,
        check_token_honeypot,
        deep_semantic_audit,
        inspect_proxy_and_source,
        preflight_tx_firewall,
        scan_contract_selectors,
        scan_dao_proposals,
    )

__all__ = [
    "MCP_PROTOCOL_VERSION",
    "SUPPORTED_MCP_VERSIONS",
    "MCP_SERVER_NAME",
    "MCP_SERVER_VERSION",
    "get_tools_manifest",
    "get_resources_manifest",
    "get_prompts_manifest",
    "read_resource",
    "get_prompt",
    "_validate_checksum_address",
    "_validate_chain_id",
    "_resolve_contract_bytecode",
    "_build_mcp_402_dict",
    "_execute_remote_deep_audit",
    "scan_contract_selectors",
    "check_token_honeypot",
    "scan_dao_proposals",
    "preflight_tx_firewall",
    "inspect_proxy_and_source",
    "deep_semantic_audit",
    "handle_jsonrpc",
    "run_stdio_server",
    "run_dry_run",
]
