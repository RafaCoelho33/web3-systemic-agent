"""
Offline Self-Test Dry-Run Runner for the Web3 Systemic Agent MCP Server.
"""

import json
from typing import Any, Optional


async def run_dry_run(server_cls: Optional[Any] = None) -> int:
    """Executes an offline self-test verifying all 6 MCP tools, resources, prompts, and protocol conformance."""
    if server_cls is None:
        try:
            from web3_systemic_agent.mcp_server import Web3SystemicMCPServer
        except ImportError:
            from mcp_server import Web3SystemicMCPServer
        server_cls = Web3SystemicMCPServer

    print("=== Web3 Systemic Agent MCP Server Self-Test ===")
    server = server_cls(require_x402_for_deep_audit=True)
    manifest = server.get_tools_manifest()
    tool_names = [t["name"] for t in manifest]
    print(f"[1/9] Registered {len(manifest)} MCP tools: {', '.join(tool_names)}")
    assert len(manifest) == 6, f"Expected 6 tools, got {len(manifest)}"

    # 1. scan_contract_selectors
    benign_bytecode = "0x608060405234801561001057600080fd5b508063a9059cbb14"
    r1 = await server.scan_contract_selectors(
        target_address="0x3333333333333333333333333333333333333333",
        bytecode_override=benign_bytecode,
    )
    print(
        f"[2/9] Tool 'scan_contract_selectors' OK: risk_level={r1['risk_level']}, "
        f"selectors={len(r1['selectors_found'])}, cost=${r1['cost_usd']:.2f}"
    )
    assert r1["is_contract"] is True
    assert r1["cost_usd"] == 0.0

    # 2. check_token_honeypot
    honeypot_bytecode = "0x6080604052631e3dd19f14"  # setTax(uint256)
    r2 = await server.check_token_honeypot(
        token_address="0x4444444444444444444444444444444444444444",
        bytecode_override=honeypot_bytecode,
    )
    print(
        f"[3/9] Tool 'check_token_honeypot' OK: is_honeypot={r2['is_honeypot_suspect']}, "
        f"score={r2['risk_score']}, cost=${r2['cost_usd']:.2f}"
    )
    assert r2["cost_usd"] == 0.0

    # 3. scan_dao_proposals
    r3 = await server.scan_dao_proposals(use_curated_offline=True, limit=2)
    print(
        f"[4/9] Tool 'scan_dao_proposals' OK: count={r3['proposals_count']}, "
        f"cost=${r3['cost_usd']:.2f}"
    )
    assert r3["proposals_count"] >= 1
    assert r3["cost_usd"] == 0.0

    # 4. preflight_tx_firewall (offline without eth_call)
    r4_pf = await server.preflight_tx_firewall(
        to_address="0x4200000000000000000000000000000000000006",
        calldata="0x095ea7b30000000000000000000000001111111111111111111111111111111111111111ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        run_simulation=False,
    )
    print(
        f"[5/9] Tool 'preflight_tx_firewall' OK: verdict={r4_pf['verdict']}, "
        f"risk_score={r4_pf['risk_score']}, cost=${r4_pf['cost_usd']:.2f}"
    )
    assert r4_pf["verdict"] in ("BLOCK", "MANUAL_REVIEW")
    assert r4_pf["risk_score"] >= 7.0
    assert r4_pf["reasons"] == r4_pf["flagged_issues"]
    assert r4_pf["cost_usd"] == 0.0

    # 5. inspect_proxy_and_source (offline_mode=True)
    r5_proxy = await server.inspect_proxy_and_source(
        target_address="0x4200000000000000000000000000000000000006",
        offline_mode=True,
    )
    print(
        f"[6/9] Tool 'inspect_proxy_and_source' OK: is_proxy={r5_proxy['is_proxy']}, "
        f"source_verified={r5_proxy['source_verified']}, cost=${r5_proxy['cost_usd']:.2f}"
    )
    assert r5_proxy["tool"] == "inspect_proxy_and_source"
    assert r5_proxy["is_proxy"] is False
    assert r5_proxy["source_verified"] is False
    assert r5_proxy["cost_usd"] == 0.0
    assert r5_proxy["llm_invoked"] is False

    # 6. deep_semantic_audit (expecting 402 payment required)
    r6 = await server.deep_semantic_audit(
        target_address="0x4200000000000000000000000000000000000006",
        proposal_description="Test proposal",
    )
    print(
        f"[7/9] Tool 'deep_semantic_audit' OK: status={r6.get('status')}, "
        f"status_code={r6.get('status_code')}, price_usdc={r6.get('price_usdc')}"
    )
    assert r6.get("status") == "payment_required"
    assert r6.get("status_code") == 402

    # 7. MCP resources/list & resources/read
    res_list = await server.handle_jsonrpc({"jsonrpc": "2.0", "id": "res-list", "method": "resources/list"})
    resources = res_list["result"]["resources"]
    assert len(resources) == 4, f"Expected 4 resources, got {len(resources)}"
    for res_item in resources:
        res_read = await server.handle_jsonrpc({
            "jsonrpc": "2.0",
            "id": f"read-{res_item['uri']}",
            "method": "resources/read",
            "params": {"uri": res_item["uri"]},
        })
        assert "result" in res_read and len(res_read["result"]["contents"]) == 1
        parsed = json.loads(res_read["result"]["contents"][0]["text"])
        assert isinstance(parsed, dict)
    print(f"[8/9] MCP resources/list & resources/read OK: {len(resources)} resources verified")

    # 8. MCP prompts/list & prompts/get
    prm_list = await server.handle_jsonrpc({"jsonrpc": "2.0", "id": "prm-list", "method": "prompts/list"})
    prompts = prm_list["result"]["prompts"]
    assert len(prompts) == 3, f"Expected 3 prompts, got {len(prompts)}"
    sample_args = {
        "audit-token-before-swap": {"token_address": "0x4200000000000000000000000000000000000006"},
        "pre-sign-transaction-firewall": {"to_address": "0x4200000000000000000000000000000000000006", "calldata": "0x"},
        "audit-dao-governance-space": {"space_id": "arbitrumfoundation.eth"},
    }
    for prm_item in prompts:
        prm_get = await server.handle_jsonrpc({
            "jsonrpc": "2.0",
            "id": f"get-{prm_item['name']}",
            "method": "prompts/get",
            "params": {"name": prm_item["name"], "arguments": sample_args[prm_item["name"]]},
        })
        assert "result" in prm_get and len(prm_get["result"]["messages"]) >= 1
    print(f"[9/9] MCP prompts/list & prompts/get OK: {len(prompts)} prompts verified")

    print("=== All MCP self-tests PASSED successfully ===")
    return 0
