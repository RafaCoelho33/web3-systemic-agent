"""
Static crawler discovery, agent-teaching documentation, and icon constants.
"""

ROBOTS_TXT_CONTENT = """User-agent: *
Allow: /
Allow: /openapi.json
Allow: /mcp
Allow: /evaluate
Allow: /audit
Allow: /preflight
Allow: /audit/deep
Allow: /token/check
Allow: /feed/recent
Allow: /report/
Allow: /rules/validate
Allow: /llms.txt
Allow: /llms-full.txt
Allow: /.well-known/
Allow: /.well-known/x402
Disallow: /metrics/
Disallow: /logs/
Disallow: /payments
Disallow: /jobs/

User-agent: GPTBot
Allow: /
Allow: /openapi.json
Allow: /mcp
Allow: /evaluate
Allow: /audit
Allow: /preflight
Allow: /audit/deep
Allow: /token/check
Allow: /feed/recent
Allow: /report/
Allow: /rules/validate
Allow: /llms.txt
Allow: /llms-full.txt
Allow: /.well-known/
Allow: /.well-known/x402
Disallow: /metrics/
Disallow: /logs/
Disallow: /payments
Disallow: /jobs/

User-agent: ClaudeBot
Allow: /
Allow: /openapi.json
Allow: /mcp
Allow: /evaluate
Allow: /audit
Allow: /preflight
Allow: /audit/deep
Allow: /token/check
Allow: /feed/recent
Allow: /report/
Allow: /rules/validate
Allow: /llms.txt
Allow: /llms-full.txt
Allow: /.well-known/
Allow: /.well-known/x402
Disallow: /metrics/
Disallow: /logs/
Disallow: /payments
Disallow: /jobs/

User-agent: PerplexityBot
Allow: /
Allow: /openapi.json
Allow: /mcp
Allow: /evaluate
Allow: /audit
Allow: /preflight
Allow: /audit/deep
Allow: /token/check
Allow: /feed/recent
Allow: /report/
Allow: /rules/validate
Allow: /llms.txt
Allow: /llms-full.txt
Allow: /.well-known/
Allow: /.well-known/x402
Disallow: /metrics/
Disallow: /logs/
Disallow: /payments
Disallow: /jobs/

User-agent: Google-Extended
Allow: /
Allow: /openapi.json
Allow: /mcp
Allow: /evaluate
Allow: /audit
Allow: /preflight
Allow: /audit/deep
Allow: /token/check
Allow: /feed/recent
Allow: /report/
Allow: /rules/validate
Allow: /llms.txt
Allow: /llms-full.txt
Allow: /.well-known/
Allow: /.well-known/x402
Disallow: /metrics/
Disallow: /logs/
Disallow: /payments
Disallow: /jobs/
"""

SECURITY_TXT_CONTENT = """Contact: https://github.com/RafaCoelho33/web3-systemic-agent/issues
Expires: 2027-12-31T23:59:59.000Z
Preferred-Languages: en, pt
Canonical: https://web3-systemic-agent.onrender.com/.well-known/security.txt
Policy: https://github.com/RafaCoelho33/web3-systemic-agent/blob/main/README.md
"""

ICON_SVG_CONTENT = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">
  <defs>
    <linearGradient id="shieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0052FF" />
      <stop offset="100%" stop-color="#1652F0" />
    </linearGradient>
    <linearGradient id="glowGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#00D2FF" />
      <stop offset="100%" stop-color="#0052FF" />
    </linearGradient>
  </defs>
  <rect width="128" height="128" rx="28" fill="#0A0B0D"/>
  <path d="M64 16 L104 32 C104 76 74 104 64 112 C54 104 24 76 24 32 Z" fill="url(#shieldGrad)" stroke="#1E2025" stroke-width="2"/>
  <path d="M64 24 L96 38 C96 72 72 96 64 103 C56 96 32 72 32 38 Z" fill="none" stroke="url(#glowGrad)" stroke-width="2.5" opacity="0.8"/>
  <circle cx="64" cy="64" r="16" fill="#00D2FF" opacity="0.9"/>
  <path d="M58 64 L62 68 L70 58" fill="none" stroke="#FFFFFF" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""

LLMS_TXT_CONTENT = """# Web3 Systemic Agent (io.github.RafaCoelho33/web3-systemic-agent)
> Autonomous Web3 Security & Governance Auditor with Two-Stage Hybrid LLM Pipeline & x402 Bazaar Micropayments.

- **Version:** `1.0.2`
- **Public API URL:** `https://web3-systemic-agent.onrender.com`
- **Supported Chains:** Base Mainnet (`eip155:8453`), Base Sepolia (`eip155:84532`), Arbitrum One (`eip155:42161`)
- **Full Documentation:** `/llms-full.txt`

## MCP Streamable-HTTP (`POST /mcp`) — 6 Tools, 4 Resources, 3 Prompts
- `scan_contract_selectors` (Free): Extracts 4-byte EVM selectors and flags admin backdoors.
- `check_token_honeypot` (Free): Static bytecode scanner for honeypots, sell-tax modifiers, and blacklists.
- `scan_dao_proposals` (Free): Ingests Snapshot DAO proposals and extracts on-chain execution payloads.
- `preflight_tx_firewall` (Free): Pre-sign EVM transaction firewall inspecting calldata, approvals, EIP-712 phishing, prompt injection, and `eth_call` simulation.
- `inspect_proxy_and_source` (Free): EIP-1967/1822/Beacon proxy slot inspector and verified Solidity source resolver (Sourcify / Etherscan v2).
- `deep_semantic_audit` (Paid via x402: `$0.015` USDC standard / `$0.25` USDC deep proxy + verified source): Two-stage deterministic gatekeeping + Gemini LLM semantic audit.
- **MCP Resources (`resources/list`, `resources/read`):** `web3://x402/pricing`, `web3://security/selectors-catalog`, `web3://feed/dao-curated-proposals`, `web3://feed/recent-audits`.
- **MCP Prompts (`prompts/list`, `prompts/get`):** `audit-token-before-swap`, `pre-sign-transaction-firewall`, `audit-dao-governance-space`.

## REST API & x402 Pricing (Base Mainnet USDC)
- `POST /rules/validate` (Free): Static payload pre-validation.
- `GET` / `POST /token/check` (`$0.005` USDC via x402): Fast deterministic token safety & honeypot check (bytecode honeypot, proxy & Sourcify verification).
- `GET` / `POST /preflight` (`$0.01` USDC via x402): Pre-sign EVM transaction firewall, simulation & prompt injection defense.
- `POST /evaluate` (`$0.015` USDC via x402): Full rule evaluation with Stage 1 gatekeeping + Stage 2 Gemini LLM.
- `GET` / `POST /audit` (`$0.015` USDC via x402): Quick contract & calldata audit.
- `POST /audit/deep` (`$0.25` USDC via x402): Deep EIP-1967/1822 proxy resolution & verified Solidity source audit.

## Discovery & Ownership
- `GET /.well-known/x402` | `GET /.well-known/mcp/server-card.json` | `GET /.well-known/agent.json` | `GET /.well-known/owners.json` | `GET /.well-known/glama.json` | `GET /.well-known/security.txt`
- **Contact:** https://github.com/RafaCoelho33/web3-systemic-agent/issues
"""

LLMS_FULL_TXT_CONTENT = """# Web3 Systemic Agent (io.github.RafaCoelho33/web3-systemic-agent)
> Autonomous Web3 Security & Governance Auditor with Two-Stage Hybrid LLM Pipeline & x402 Bazaar Micropayments.

## System Overview
- **System Identifier:** `io.github.RafaCoelho33/web3-systemic-agent`
- **Name:** Web3 Systemic Agent
- **Version:** `1.0.2`
- **Public API URL:** `https://web3-systemic-agent.onrender.com`
- **Supported Chains:** Base Mainnet (`eip155:8453`), Base Sepolia (`eip155:84532`), Arbitrum One (`eip155:42161`)

## Two-Stage Hybrid Architecture
1. **Stage 1: Deterministic On-Chain Gatekeeping (Zero LLM Token Cost / Free)**
   - High-throughput EVM bytecode and calldata analysis using `ChainInspector` with local FIFO caching.
   - Extracts 4-byte function selectors, inspects target contract bytecode existence, verifies native balances, resolves EIP-1967/Beacon proxy slots, and evaluates DEX honeypot signatures.
   - Short-circuits non-matching or benign conditions with `llm_invoked=False` ($0.00 LLM token cost).
2. **Stage 2: Deep Semantic LLM Governance & Security Audit ($0.015 USDC standard / $0.25 USDC deep proxy + verified source via x402)**
   - Triggered only when Stage 1 deterministic conditions pass or high-risk administrative capabilities are detected.
   - Leverages Google Gemini (`gemini-3.5-flash-lite` with automatic cooldown failover to `gemini-3.1-flash-lite`, `gemini-2.5-flash-lite`, and `gemini-2.0-flash`).
   - Evaluates natural language claims against actual on-chain bytecode, native balance, and execution calldata.
   - Enforces deterministic policy escalation (`APPROVE`, `MANUAL_REVIEW`, `REJECT`) via `enforce_decision_policy`.

## Model Context Protocol (MCP) Streamable-HTTP (`POST /mcp`)
Connect using MCP specification (`2024-11-05`, `2025-03-26`, `2025-06-18`) via HTTP POST:
- **Endpoint:** `POST https://web3-systemic-agent.onrender.com/mcp`
- **Headers:** `Content-Type: application/json`

### JSON-RPC 2.0 Examples

#### 1. Initialize Request
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "protocolVersion": "2024-11-05",
    "capabilities": {},
    "clientInfo": {"name": "autonomous-client", "version": "1.0.2"}
  }
}
```

#### 2. Tools List Request
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/list"
}
```

#### 3. Tools Call Request (scan_contract_selectors)
```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "tools/call",
  "params": {
    "name": "scan_contract_selectors",
    "arguments": {
      "target_address": "0x4200000000000000000000000000000000000006",
      "chain_id": 8453
    }
  }
}
```

## Available MCP Tools (6 Tools)

### 1. `scan_contract_selectors` (Stage 1 Free)
- **Description:** Deterministic inspection of smart contract bytecode to discover 4-byte EVM selectors and detect high-risk administrative backdoors (`transferOwnership`, `upgradeTo`, `mint`, `selfdestruct`).
- **Arguments:**
  - `target_address` (string, required): Hex EVM address of smart contract.
  - `chain_id` (integer, default 8453): EVM Chain ID (8453 for Base Mainnet, 84532 for Base Sepolia, 42161 for Arbitrum One).
  - `bytecode_override` (string, optional): Raw contract runtime hex bytecode for offline analysis.

### 2. `check_token_honeypot` (Stage 1 Free)
- **Description:** Static bytecode analysis for DEX honeypots, rugpull traps, and malicious token contracts: blacklist manipulation (`isBlacklisted`, `setBlacklist`), arbitrary transfer taxes (`setTax`, `setFee`), pause backdoors (`pause`, `setTrading`), and `selfdestruct` (opcode `0xff`).
- **Arguments:**
  - `token_address` (string, required): Hex EVM address of token contract.
  - `chain_id` (integer, default 8453): EVM Chain ID.
  - `bytecode_override` (string, optional): Raw token runtime hex bytecode for offline analysis.

### 3. `scan_dao_proposals` (Stage 1 Free)
- **Description:** Ingests recent Snapshot DAO governance proposals (Arbitrum, Aave, ENS). Extracts on-chain target addresses, Wei transfers, and calldata execution payloads to flag governance discrepancies.
- **Arguments:**
  - `space_id` (string, default "arbitrumfoundation.eth"): Snapshot space ENS domain.
  - `limit` (integer, default 3): Number of proposals to fetch.
  - `use_curated_offline` (boolean, default false): If true, returns verified offline curated proposals.

### 4. `preflight_tx_firewall` (Stage 1 Free)
- **Description:** Pre-sign EVM transaction security firewall inspecting calldata decoding, unlimited ERC-20/721/1155 approvals, Permit2 signatures, EIP-712 typed data phishing, Indirect Prompt Injection in untrusted text, and `eth_call` state simulation.
- **Arguments:**
  - `to_address` (string, optional): Target contract or recipient EVM address (alias: `target_address`).
  - `from_address` (string, optional): Sender EVM address.
  - `calldata` (string, default "0x"): Hex transaction calldata.
  - `value_wei` (integer, default 0): Transaction value in Wei.
  - `chain_id` (integer, default 8453): EVM Chain ID.
  - `eip712_typed_data` (object, optional): EIP-712 typed data dictionary to inspect before signing.
  - `untrusted_text` (string, optional): Untrusted text or proposal description to scan for prompt injection.
  - `run_simulation` (boolean, default true): Whether to run `eth_call` simulation on chain.

### 5. `inspect_proxy_and_source` (Stage 1 Free)
- **Description:** EIP-1967/1822/Beacon proxy storage slot inspector and verified Solidity source resolver. Probes implementation, admin, beacon, `owner()`, and `paused()` states via `AsyncWeb3` and retrieves verified source metadata from Sourcify / Etherscan v2 without invoking any LLM.
- **Arguments:**
  - `target_address` (string, required): Hex EVM address of smart contract or proxy.
  - `chain_id` (integer, default 8453): EVM Chain ID.
  - `fetch_verified_source` (boolean, default true): Query Sourcify / Etherscan v2 for verified Solidity source metadata.
  - `offline_mode` (boolean, default false): Return deterministic offline output without RPC or HTTP calls.

### 6. `deep_semantic_audit` (Stage 2 Paid - $0.015 USDC standard / $0.25 USDC deep proxy + verified source via x402)
- **Description:** Two-stage security audit crossing natural language proposal text with on-chain bytecode and calldata. Returns risk scores (0.0 to 10.0), flagged issues, and deterministic policy action (`APPROVE`, `MANUAL_REVIEW`, `REJECT`).
- **Arguments:**
  - `target_address` (string, required): Smart contract address under evaluation.
  - `proposal_description` (string, required): Claim or governance proposal intent.
  - `policy_prompt` (string, optional): Custom policy prompt.
  - `calldata` (string, default "0x"): Hex calldata being executed.
  - `chain_id` (integer, default 8453): EVM Chain ID.
  - `risk_threshold` (number, default 7.0): Risk threshold.
  - `resolve_proxy` (boolean, default false): Resolve EIP-1967/1822 proxy implementation ($0.25 tier).
  - `fetch_verified_source` (boolean, default false): Fetch verified Solidity source code ($0.25 tier).
  - `x402_payment_header` (string, optional): Base64 EIP-3009 transfer authorization (or pass `X-PAYMENT` / `PAYMENT-SIGNATURE` HTTP header).
- **Payment Requirement:** If called without `x402_payment_header` or configured buyer key, returns HTTP 402 with recipient address `0xC079bfeA2A72e4e94755a02f94CA7d221dc44f61` on Base Mainnet (`eip155:8453`).

## MCP Resources (`resources/list`, `resources/read`)
- `web3://x402/pricing`: Current x402 USDC micropayment pricing tiers, supported EVM networks, and tool tier mapping.
- `web3://security/selectors-catalog`: Known 4-byte EVM administrative selectors, high-risk keywords, and DEX honeypot signatures.
- `web3://feed/dao-curated-proposals`: Curated dataset of Snapshot DAO governance proposals with target contracts and calldata.
- `web3://feed/recent-audits`: Recent autonomous contract and governance security evaluations recorded in storage.

## MCP Prompts (`prompts/list`, `prompts/get`)
- `audit-token-before-swap`: Guided pre-swap ERC-20 security workflow (`token_address`, optional `chain_id`).
- `pre-sign-transaction-firewall`: Pre-sign transaction firewall workflow (`to_address`, optional `calldata`).
- `audit-dao-governance-space`: Governance security workflow scanning recent Snapshot DAO proposals (optional `space_id`).

## REST API Integration

### Static Rule Validation (Free)
- **Endpoint:** `POST https://web3-systemic-agent.onrender.com/rules/validate`
- Validates payload structure and parameters before submission.

### Token Safety Check ($0.005 USDC via x402)
- **Endpoint:** `GET` or `POST https://web3-systemic-agent.onrender.com/token/check`
- **Headers:** `X-PAYMENT: <base64_eip3009_auth>`
- **Request Body / Query Params:** `TokenCheckRequest` (`address` / `token` / `token_address`, `chain_id`, `include_source_status`) -> returns `TokenCheckResponse` (`verdict`, `risk_score`, `is_honeypot_suspect`, `honeypot_flags`, `selectors_found`, `high_risk_selectors`, `is_proxy`, `source_verified`) with zero LLM cost (`llm_invoked: false`).

### Preflight Transaction Security Firewall ($0.01 USDC via x402)
- **Endpoint:** `GET` or `POST https://web3-systemic-agent.onrender.com/preflight`
- **Headers:** `X-PAYMENT: <base64_eip3009_auth>`
- **Request Body:** `PreflightRequest` (`to_address`, `calldata`, `value_wei`, `chain_id`, `eip712_typed_data`, `untrusted_text`, `run_simulation`)

### Deep Evaluation Execution ($0.015 USDC via x402)
- **Endpoint:** `POST https://web3-systemic-agent.onrender.com/evaluate`
- **Headers:** `X-PAYMENT: <base64_eip3009_auth>`

#### Example Request Payload:
```json
{
  "rule_id": "rule-audit-001",
  "chain_id": 8453,
  "deterministic": {
    "target_address": "0x4200000000000000000000000000000000000006",
    "min_value_wei": 0,
    "required_function_selectors": null,
    "check_native_balance": false
  },
  "semantic": {
    "enabled": true,
    "policy_prompt": "Audit contract for unauthorized ownership transfer or backdoor drainage.",
    "risk_threshold": 7.0
  },
  "context_metadata": {
    "proposal_description": "Routine parameter update without audit",
    "calldata": "0xf2fde38b000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
  }
}
```

### Simplified Quick Contract Audit ($0.015 USDC via x402)
- **Endpoint:** `GET` or `POST https://web3-systemic-agent.onrender.com/audit`
- **Headers:** `X-PAYMENT: <base64_eip3009_auth>`
- **Request Body:** `QuickAuditRequest` (`target_address`, `chain_id`, `proposal_description`, `calldata`, `policy_prompt`, `risk_threshold`)

#### Example Quick Audit Payload:
```json
{
  "target_address": "0x4200000000000000000000000000000000000006",
  "chain_id": 8453,
  "proposal_description": "Audit smart contract for administrative backdoors, honeypot traps, or unauthorized privilege escalation.",
  "calldata": "0x"
}
```

### Deep Source & Proxy Smart Contract Audit ($0.25 USDC via x402)
- **Endpoint:** `POST https://web3-systemic-agent.onrender.com/audit/deep`
- **Headers:** `X-PAYMENT: <base64_eip3009_auth>`
- **Request Body:** `DeepAuditRequest` (`target_address`, `chain_id`, `proposal_description`, `resolve_proxy`, `fetch_verified_source`)

### x402 Bazaar Protocol Discovery
- **Endpoint:** `GET https://web3-systemic-agent.onrender.com/.well-known/x402`
- Returns official x402 v2 service discovery metadata and resource specifications for `/evaluate`, `/audit`, `/preflight`, `/audit/deep`, and `/token/check`.

## Security & Transparency
- **Security Policy:** `/.well-known/security.txt`
- **MCP Server Card:** `/.well-known/mcp/server-card.json`
- **Agent Card:** `/.well-known/agent.json`
- **Owners Manifest:** `/.well-known/owners.json`
- **Glama Manifest:** `/.well-known/glama.json`
- **Contact:** https://github.com/RafaCoelho33/web3-systemic-agent/issues
"""

_STATIC_DISCOVERY_EXEMPT_PATHS = frozenset({
    "/openapi.json",
    "/robots.txt",
    "/llms.txt",
    "/llms-full.txt",
    "/icon.svg",
    "/favicon.svg",
    "/favicon.ico",
    "/security.txt",
    "/mcp/server-card",
    "/mcp/server-card.json",
})

_PAID_X402_PATHS = frozenset({
    "/evaluate",
    "/audit",
    "/preflight",
    "/audit/deep",
    "/token/check",
    "/rules/enqueue",
    "/rules/evaluate-batch",
})
