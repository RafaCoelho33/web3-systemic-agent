"""
x402 Bazaar Auto-Discovery Extension and Request Schemas.
"""

import logging
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field, field_validator
from web3 import Web3

from web3_systemic_agent.payments._sdk import (
    ConditionRulePayload,
    DeepAuditRequest,
    FinalAgentResponse,
    HAS_X402_BAZAAR,
    HAS_X402_SDK,
    OutputConfig,
    PreflightRequest,
    PreflightVerdict,
    declare_discovery_extension,
    resolve_facade_symbol,
)

logger = logging.getLogger(__name__)


class QuickAuditRequest(BaseModel):
    """Simplified payload schema for automated agent queries to /audit."""

    target_address: Optional[str] = Field(default=None, description="Hex EVM smart contract address to audit")
    address: Optional[str] = Field(default=None, description="Alias for target_address")
    contract_address: Optional[str] = Field(default=None, description="Alias for target_address")
    chain_id: int = Field(
        default=8453,
        description="EVM Chain ID (8453 Base Mainnet, 84532 Base Sepolia, 42161 Arbitrum One)",
    )
    proposal_description: str = Field(
        default="Audit smart contract for administrative backdoors, honeypot traps, or unauthorized privilege escalation.",
        description="Natural language intent or audit context",
    )
    policy_prompt: str = Field(
        default="Audit contract and calldata for unauthorized privilege escalation, proxy upgrades, honeypot traps, or treasury drainage.",
        description="Security policy prompt",
    )
    calldata: str = Field(default="0x", description="Optional transaction hex calldata")
    risk_threshold: float = Field(default=7.0, ge=0.0, le=10.0, description="Risk score threshold")


class TokenCheckRequest(BaseModel):
    """Simplified payload schema for fast token/honeypot checks on /token/check."""

    address: Optional[str] = Field(default=None, description="Hex EVM token contract address to check")
    token_address: Optional[str] = Field(default=None, description="Alias for address")
    target_address: Optional[str] = Field(default=None, description="Alias for address")
    chain_id: int = Field(
        default=8453,
        description="EVM Chain ID (8453 Base Mainnet, 84532 Base Sepolia, 42161 Arbitrum One)",
    )
    include_source_status: bool = Field(default=True, description="Whether to check verified source status")

    @field_validator("address", "token_address", "target_address")
    @classmethod
    def validate_and_normalize_address(cls, v: Optional[str]) -> Optional[str]:
        if v is None or v == "":
            return None
        if not Web3.is_address(v):
            raise ValueError(f"Invalid Ethereum address: {v}")
        return Web3.to_checksum_address(v)


def build_bazaar_discovery_extension(endpoint: str = "/evaluate", method: str = "POST") -> Dict[str, Any]:
    """
    Constructs an x402 Bazaar auto-discovery extension declaring input/output JSON schemas
    and sample payloads for Agent-to-Agent discovery.
    """
    clean_ep = str(endpoint or "/evaluate").rstrip("/")
    http_method = (method or "POST").strip().upper()
    default_rule_sample = {
        "rule_id": "example-audit-01",
        "chain_id": 8453,
        "deterministic": {
            "target_address": "0x4200000000000000000000000000000000000006",
            "min_value_wei": 0,
            "required_function_selectors": ["0xf2fde38b"],
            "check_native_balance": False,
        },
        "semantic": {
            "enabled": True,
            "policy_prompt": "Audit transaction calldata and governance proposal for security risks",
            "risk_threshold": 7.0,
        },
        "context_metadata": {
            "calldata": "0xf2fde38b000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "proposal_description": "DAO Governance yield optimization parameter update",
            "tx_value_wei": 0,
        },
    }
    if clean_ep.endswith("/token/check"):
        sample_input = {
            "address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "chain_id": 8453,
        }
        sample_output_example = {
            "address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "chain_id": 8453,
            "is_contract": True,
            "is_honeypot": False,
            "severity": "CLEAN",
            "llm_invoked": False,
        }
        input_schema = TokenCheckRequest.model_json_schema()
        output_schema = {
            "type": "object",
            "properties": {
                "address": {"type": "string"},
                "chain_id": {"type": "integer"},
                "is_contract": {"type": "boolean"},
                "is_honeypot": {"type": "boolean"},
                "severity": {"type": "string"},
                "honeypot_flags": {"type": "array", "items": {"type": "string"}},
                "llm_invoked": {"type": "boolean"},
            },
        }
    elif clean_ep.endswith("/preflight"):
        sample_input = {
            "chain_id": 8453,
            "to_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "calldata": "0x095ea7b30000000000000000000000001111111111111111111111111111111111111111ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "value_wei": 0,
            "run_simulation": True,
        }
        sample_output_example = {
            "verdict": "BLOCK",
            "risk_score": 7.5,
            "chain_id": 8453,
            "llm_invoked": False,
        }
        input_schema = PreflightRequest.model_json_schema()
        output_schema = PreflightVerdict.model_json_schema()
    elif clean_ep.endswith("/audit/deep"):
        sample_input = {
            "target_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "chain_id": 8453,
            "proposal_description": "Deep audit of EIP-1967 proxy implementation and verified Solidity source code.",
            "resolve_proxy": True,
            "fetch_verified_source": True,
        }
        sample_output_example = {
            "rule_id": "deep-audit-01",
            "chain_id": 8453,
            "llm_invoked": True,
        }
        input_schema = DeepAuditRequest.model_json_schema()
        output_schema = FinalAgentResponse.model_json_schema()
    elif clean_ep.endswith("/audit"):
        sample_input = {
            "target_address": "0x4200000000000000000000000000000000000006",
            "chain_id": 8453,
            "proposal_description": "Audit smart contract for administrative backdoors, honeypot traps, or unauthorized privilege escalation.",
            "calldata": "0x",
        }
        sample_output_example = {
            "rule_id": "example-audit-01",
            "chain_id": 8453,
            "llm_invoked": True,
        }
        input_schema = QuickAuditRequest.model_json_schema()
        output_schema = FinalAgentResponse.model_json_schema()
    elif clean_ep.endswith("/rules/evaluate-batch"):
        sample_input = [default_rule_sample]
        sample_output_example = [{"rule_id": "example-audit-01", "chain_id": 8453, "llm_invoked": True}]
        input_schema = {
            "type": "array",
            "items": ConditionRulePayload.model_json_schema(),
            "minItems": 1,
            "maxItems": 50,
        }
        output_schema = {
            "type": "array",
            "items": FinalAgentResponse.model_json_schema(),
        }
    elif clean_ep.endswith("/rules/enqueue"):
        sample_input = default_rule_sample
        sample_output_example = {"job_id": "job-example-01", "status": "QUEUED"}
        input_schema = ConditionRulePayload.model_json_schema()
        output_schema = {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "status": {"type": "string"},
                "payment": {"type": "object"},
            },
            "required": ["job_id", "status"],
        }
    else:
        sample_input = default_rule_sample
        sample_output_example = {
            "rule_id": "example-audit-01",
            "chain_id": 8453,
            "llm_invoked": True,
        }
        input_schema = ConditionRulePayload.model_json_schema()
        output_schema = FinalAgentResponse.model_json_schema()

    has_sdk = resolve_facade_symbol("HAS_X402_SDK", HAS_X402_SDK)
    has_bazaar = resolve_facade_symbol("HAS_X402_BAZAAR", HAS_X402_BAZAAR)
    declare_fn = resolve_facade_symbol("declare_discovery_extension", declare_discovery_extension)
    output_cfg_cls = resolve_facade_symbol("OutputConfig", OutputConfig)

    if has_sdk and has_bazaar and declare_fn is not None and output_cfg_cls is not None:
        try:
            res = declare_fn(
                input=sample_input,
                input_schema=input_schema,
                body_type="json",
                output=output_cfg_cls(
                    example=sample_output_example,
                    schema=output_schema,
                ),
            )
            if isinstance(res, dict) and "bazaar" in res:
                if isinstance(res["bazaar"], dict) and "info" in res["bazaar"]:
                    if isinstance(res["bazaar"]["info"], dict) and "input" in res["bazaar"]["info"]:
                        if isinstance(res["bazaar"]["info"]["input"], dict):
                            res["bazaar"]["info"]["input"]["method"] = http_method
            return res
        except Exception as exc:
            logger.warning("Failed to generate bazaar discovery extension via SDK: %s", exc)

    return {
        "bazaar": {
            "info": {
                "input": {
                    "type": "http",
                    "method": http_method,
                    "bodyType": "json",
                    "body": sample_input,
                },
                "output": {
                    "type": "json",
                    "example": sample_output_example,
                },
            },
            "schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "input": {
                        "type": "object",
                        "properties": {
                            "type": {"type": "string", "const": "http"},
                            "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
                            "bodyType": {"type": "string", "enum": ["json", "form-data", "text"]},
                            "body": input_schema,
                        },
                        "required": ["type", "method", "bodyType", "body"],
                        "additionalProperties": False,
                    },
                    "output": {
                        "type": "object",
                        "properties": {
                            "type": {"type": "string"},
                            "example": output_schema,
                        },
                        "required": ["type"],
                    },
                },
                "required": ["input"],
                "input": input_schema,
                "output": output_schema,
            },
        }
    }
