"""
Model Context Protocol (MCP) Server for Web3 Condition-Action Trigger Agent.

Thin facade delegating protocol manifests, tools, resources, JSON-RPC dispatch,
and dry-run verification to the modular ``src.mcp`` package.

Usage:
  # 1. Run MCP Server in stdio mode (Claude Desktop / Cursor / Smithery / Glama):
  python -m src.mcp_server

  # 2. Offline verification and self-test:
  python src/mcp_server.py --dry-run
"""

import argparse
import asyncio
import logging
import os
import sys
from typing import Any, Dict, List, Optional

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

try:
    import web3_systemic_agent.mcp as _mcp
    from web3_systemic_agent.engine import ConditionAgentEngine
    from web3_systemic_agent.schemas import ChainId, ConditionRulePayload
    from web3_systemic_agent.x402_payment import create_eip3009_payment_header
except ImportError:
    import mcp as _mcp  # type: ignore[no-redef]
    from engine import ConditionAgentEngine
    from schemas import ChainId, ConditionRulePayload
    from x402_payment import create_eip3009_payment_header

logger = logging.getLogger("mcp_server")

MCP_PROTOCOL_VERSION = _mcp.MCP_PROTOCOL_VERSION
SUPPORTED_MCP_VERSIONS = _mcp.SUPPORTED_MCP_VERSIONS
MCP_SERVER_NAME = _mcp.MCP_SERVER_NAME
MCP_SERVER_VERSION = _mcp.MCP_SERVER_VERSION

_validate_checksum_address = _mcp._validate_checksum_address
_validate_chain_id = _mcp._validate_chain_id
_resolve_contract_bytecode = _mcp._resolve_contract_bytecode
run_stdio_server = _mcp.run_stdio_server
run_dry_run = _mcp.run_dry_run


class Web3SystemicMCPServer:
    """
    Model Context Protocol (MCP) Server exposing Web3 Condition-Action Trigger Agent capabilities.
    Serves 5 Free Stage 1 Deterministic Inspection Tools and 1 Paid Stage 2 Semantic Audit Tool,
    plus MCP Resources and Prompts.
    """

    def __init__(
        self,
        engine: Optional[ConditionAgentEngine] = None,
        agent_url: Optional[str] = None,
        buyer_private_key: Optional[str] = None,
        require_x402_for_deep_audit: bool = True,
        x402_config: Optional[Any] = None,
        facilitator: Optional[Any] = None,
        storage: Optional[Any] = None,
        remote_mode: Optional[bool] = None,
        http_client: Optional[Any] = None,
    ):
        self.engine = engine
        self.agent_url = (
            agent_url
            or os.getenv("WEB3_AGENT_URL")
            or os.getenv("PUBLIC_API_URL")
            or "https://web3-systemic-agent.onrender.com"
        ).rstrip("/")
        self.buyer_private_key = buyer_private_key or os.getenv("X402_BUYER_PRIVATE_KEY")
        self.require_x402_for_deep_audit = require_x402_for_deep_audit
        self.x402_config = x402_config
        self.facilitator = facilitator
        self.storage = storage
        self.remote_mode = remote_mode
        self.http_client = http_client

    def _should_use_remote_api(self) -> bool:
        """Determines whether paid deep_semantic_audit calls should proxy to the remote HTTP API."""
        if self.remote_mode is not None:
            return bool(self.remote_mode)
        mode_env = os.getenv("MCP_EXECUTION_MODE", "").strip().lower()
        if mode_env == "remote":
            return True
        if mode_env == "local":
            return False
        if self.engine is not None or self.facilitator is not None or "pytest" in sys.modules:
            return False
        has_llm_key = bool(
            os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or os.getenv("OPENAI_API_KEY")
        )
        return not has_llm_key

    def get_tools_manifest(self, include_extended: bool = True) -> List[Dict[str, Any]]:
        """Returns the canonical MCP tools manifest defining all available tools and their schemas."""
        return _mcp.get_tools_manifest(include_extended=include_extended)

    async def scan_contract_selectors(
        self, target_address: str, chain_id: int = 8453, bytecode_override: Optional[str] = None
    ) -> Dict[str, Any]:
        """Tool 1: Discovers 4-byte EVM function selectors and flags high-risk administrative capabilities."""
        return await _mcp.scan_contract_selectors(target_address, chain_id=chain_id, bytecode_override=bytecode_override)

    async def check_token_honeypot(
        self, token_address: str, chain_id: int = 8453, bytecode_override: Optional[str] = None
    ) -> Dict[str, Any]:
        """Tool 2: Static bytecode analysis for DEX honeypots, transfer taxes, and blacklist traps."""
        return await _mcp.check_token_honeypot(token_address, chain_id=chain_id, bytecode_override=bytecode_override)

    async def scan_dao_proposals(
        self, space_id: str = "arbitrumfoundation.eth", limit: int = 3, use_curated_offline: bool = False
    ) -> Dict[str, Any]:
        """Tool 3: Ingests and summarizes recent Snapshot DAO governance proposals with on-chain execution payloads."""
        return await _mcp.scan_dao_proposals(space_id=space_id, limit=limit, use_curated_offline=use_curated_offline)

    def _build_mcp_402_dict(
        self,
        payload: ConditionRulePayload,
        reason: Optional[str] = None,
        cfg: Optional[Any] = None,
        is_deep_tier: bool = False,
    ) -> Dict[str, Any]:
        return _mcp._build_mcp_402_dict(self.agent_url, payload, reason=reason, cfg=cfg, is_deep_tier=is_deep_tier)

    async def preflight_tx_firewall(
        self,
        to_address: Optional[str] = None,
        target_address: Optional[str] = None,
        from_address: Optional[str] = None,
        calldata: str = "0x",
        value_wei: int = 0,
        chain_id: int = 8453,
        eip712_typed_data: Optional[Dict[str, Any]] = None,
        untrusted_text: Optional[str] = None,
        run_simulation: bool = True,
    ) -> Dict[str, Any]:
        """Tool 4: Stage 1 Free pre-sign security firewall evaluating EVM tx risks, calldata, Permit2, EIP-712, prompt injection, and simulations."""
        return await _mcp.preflight_tx_firewall(
            to_address=to_address, target_address=target_address, from_address=from_address,
            calldata=calldata, value_wei=value_wei, chain_id=chain_id,
            eip712_typed_data=eip712_typed_data, untrusted_text=untrusted_text,
            run_simulation=run_simulation, firewall=getattr(self, "preflight_firewall", None),
        )

    async def inspect_proxy_and_source(
        self, target_address: str, chain_id: int = 8453, fetch_verified_source: bool = True, offline_mode: bool = False
    ) -> Dict[str, Any]:
        """Tool 5: Stage 1 Free EIP-1967/Beacon proxy slot inspector and verified Solidity source resolver."""
        return await _mcp.inspect_proxy_and_source(
            target_address=target_address, chain_id=chain_id, fetch_verified_source=fetch_verified_source,
            offline_mode=offline_mode, source_resolver=getattr(self, "source_resolver", None),
        )

    async def _execute_remote_deep_audit(
        self,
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
        return await _mcp._execute_remote_deep_audit(
            agent_url=self.agent_url, buyer_private_key=self.buyer_private_key,
            require_x402_for_deep_audit=self.require_x402_for_deep_audit,
            x402_config=self.x402_config, http_client=self.http_client, payload=payload,
            checksum_addr=checksum_addr, cid=cid, proposal_description=proposal_description,
            policy_prompt=policy_prompt, calldata=calldata, risk_threshold=risk_threshold,
            x402_payment_header=x402_payment_header, resolve_proxy=resolve_proxy,
            fetch_verified_source=fetch_verified_source, is_deep=is_deep,
        )

    async def deep_semantic_audit(
        self,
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
    ) -> Dict[str, Any]:
        """Tool 6: Two-stage on-chain gatekeeping + structured Gemini LLM security audit ($0.015 USDC standard / $0.25 USDC deep proxy + verified source x402 payment)."""
        return await _mcp.deep_semantic_audit(
            target_address=target_address, proposal_description=proposal_description,
            policy_prompt=policy_prompt, calldata=calldata, chain_id=chain_id,
            risk_threshold=risk_threshold, x402_payment_header=x402_payment_header,
            resolve_proxy=resolve_proxy, fetch_verified_source=fetch_verified_source,
            engine=self.engine, agent_url=self.agent_url, buyer_private_key=self.buyer_private_key,
            require_x402_for_deep_audit=self.require_x402_for_deep_audit,
            x402_config=self.x402_config, facilitator=self.facilitator, storage=self.storage,
            http_client=self.http_client, source_resolver=getattr(self, "source_resolver", None),
            use_remote_api=self._should_use_remote_api(),
        )

    def get_resources_manifest(self) -> List[Dict[str, Any]]:
        """Returns the canonical MCP resources manifest defining all readable agent resources."""
        return _mcp.get_resources_manifest()

    async def read_resource(self, uri: str) -> Dict[str, Any]:
        """Reads and returns the JSON payload for a known MCP resource URI."""
        return await _mcp.read_resource(uri, x402_config=self.x402_config, storage=self.storage)

    def get_prompts_manifest(self) -> List[Dict[str, Any]]:
        """Returns the canonical MCP prompts manifest defining all reusable security audit workflows."""
        return _mcp.get_prompts_manifest()

    def get_prompt(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Renders a named MCP prompt template with validated arguments."""
        return _mcp.get_prompt(name, arguments)

    async def handle_jsonrpc(self, request_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Handles a single JSON-RPC 2.0 request or notification according to MCP specifications."""
        return await _mcp.handle_jsonrpc(self, request_data)


def main() -> None:
    parser = argparse.ArgumentParser(description="Web3 Systemic Agent MCP Server")
    parser.add_argument("--dry-run", action="store_true", help="Run offline self-test verification without starting stdio loop")
    args = parser.parse_args()

    if args.dry_run:
        sys.exit(asyncio.run(run_dry_run()))
    asyncio.run(run_stdio_server(Web3SystemicMCPServer()))


if __name__ == "__main__":
    main()
