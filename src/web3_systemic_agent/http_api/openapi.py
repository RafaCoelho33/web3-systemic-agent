"""
OpenAPI schema normalization and x402scan enrichment helpers.
"""

import os
from typing import Any, Dict, Optional

from fastapi import FastAPI

from web3_systemic_agent.http_api.helpers import get_batch_max_items

try:
    from web3_systemic_agent.x402_payment import X402Config
except ImportError:
    from x402_payment import X402Config


def _normalize_required_query_param(op: Dict[str, Any], param_name: str, fallback_desc: str) -> None:
    """Mark an OpenAPI query parameter as required with a non-nullable string schema."""
    for param in op.get("parameters", []):
        if isinstance(param, dict) and param.get("in") == "query" and param.get("name") == param_name:
            param["required"] = True
            old_schema = param.get("schema") if isinstance(param.get("schema"), dict) else {}
            desc = param.get("description") or old_schema.get("description") or fallback_desc
            new_schema: Dict[str, Any] = {"type": "string", "description": desc}
            if "title" in old_schema:
                new_schema["title"] = old_schema["title"]
            param["schema"] = new_schema


def _normalize_required_schema_field(
    schemas: Dict[str, Any],
    schema_name: str,
    field_name: str,
) -> None:
    """Mark a component schema field as required with a clean non-nullable string type."""
    schema_obj = schemas.get(schema_name)
    if not isinstance(schema_obj, dict):
        return
    required = schema_obj.get("required")
    if not isinstance(required, list) or not required:
        schema_obj["required"] = [field_name]
    elif field_name not in required:
        required.append(field_name)

    props = schema_obj.get("properties")
    if isinstance(props, dict) and isinstance(props.get(field_name), dict):
        field_schema = props[field_name]
        cleaned: Dict[str, Any] = {"type": "string"}
        if "title" in field_schema:
            cleaned["title"] = field_schema["title"]
        if "description" in field_schema:
            cleaned["description"] = field_schema["description"]
        props[field_name] = cleaned


def _enrich_openapi_schema(
    openapi_schema: Dict[str, Any],
    app_instance: FastAPI,
    base_contact: Dict[str, str],
    explicit_contact_email: Optional[str],
) -> None:
    """Enrich generated OpenAPI 3.1 schema for x402scan discovery and MCP/agent interoperability."""
    info = openapi_schema.setdefault("info", {})
    contact_dict = dict(base_contact)
    if explicit_contact_email is None:
        env_email = os.getenv("CONTACT_EMAIL", "").strip()
        if env_email:
            contact_dict["email"] = env_email
        else:
            contact_dict.pop("email", None)
    info["contact"] = contact_dict
    info["x-guidance"] = (
        "Web3 Systemic Agent provides EVM security firewalls, smart contract audits, and honeypot detection. "
        "Paid x402 endpoints: POST /token/check & GET /token/check ($0.005) for fast deterministic token/honeypot scan; "
        "POST /preflight & GET /preflight ($0.01) for EVM transaction firewall screening; "
        "POST /audit, GET /audit, POST /evaluate, and POST /rules/enqueue ($0.015) for two-stage contract & governance audits; "
        "POST /audit/deep ($0.25) for proxy slot & verified Solidity source audits; "
        "POST /rules/evaluate-batch for batch rule audits. "
        "Free endpoints: GET /mcp & POST /mcp (Model Context Protocol JSON-RPC tools), GET /feed/recent (live security feed), "
        "GET /report/{chain_id}/{address} (cached contract reports), POST /rules/validate (dry-run rule syntax validation), "
        "GET /jobs/{job_id} (async job polling), and GET /health. "
        "To pay via x402 v2: call any paid endpoint without a payment header to receive HTTP 402 with a base64 Payment-Required header, "
        "then retry with a signed EIP-3009 USDC authorization in PAYMENT-SIGNATURE or X-PAYMENT."
    )

    components = openapi_schema.setdefault("components", {})

    x402_cfg: X402Config = getattr(app_instance.state, "x402_config", None) or X402Config()
    paths = openapi_schema.get("paths", {})

    fixed_paid_ops: Dict[tuple[str, str], float] = {
        ("/token/check", "get"): x402_cfg.price_per_token_check_usdc,
        ("/token/check", "post"): x402_cfg.price_per_token_check_usdc,
        ("/preflight", "get"): x402_cfg.price_per_preflight_usdc,
        ("/preflight", "post"): x402_cfg.price_per_preflight_usdc,
        ("/audit", "get"): x402_cfg.price_per_eval_usdc,
        ("/audit", "post"): x402_cfg.price_per_eval_usdc,
        ("/evaluate", "post"): x402_cfg.price_per_eval_usdc,
        ("/rules/enqueue", "post"): x402_cfg.price_per_eval_usdc,
        ("/audit/deep", "post"): x402_cfg.price_per_deep_audit_usdc,
    }
    dynamic_paid_ops: Dict[tuple[str, str], tuple[str, str]] = {
        ("/rules/evaluate-batch", "post"): (
            f"{x402_cfg.price_per_eval_usdc:.6f}",
            f"{x402_cfg.price_per_eval_usdc * get_batch_max_items():.6f}",
        ),
    }
    gate_gov = os.getenv("X402_GATE_GOVERNANCE", "false").strip().lower() in ("true", "1", "yes")
    if gate_gov and "/governance/audit-proposals" in paths:
        dynamic_paid_ops[("/governance/audit-proposals", "post")] = (
            f"{x402_cfg.price_per_eval_usdc:.6f}",
            f"{x402_cfg.price_per_eval_usdc * 20:.6f}",
        )

    for path_key, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method in ("get", "post", "put", "delete", "patch"):
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            op_key = (path_key, method)
            if op_key in fixed_paid_ops:
                price = fixed_paid_ops[op_key]
                op.pop("security", None)
                op["x-payment-info"] = {
                    "price": {
                        "mode": "fixed",
                        "currency": "USD",
                        "amount": f"{price:.6f}",
                    },
                    "protocols": [{"x402": {}}],
                }
                op.setdefault("responses", {})["402"] = {
                    "description": "Payment Required — x402 v2 payment challenge returned in Payment-Required header and JSON body."
                }
            elif op_key in dynamic_paid_ops:
                min_str, max_str = dynamic_paid_ops[op_key]
                op.pop("security", None)
                op["x-payment-info"] = {
                    "price": {
                        "mode": "dynamic",
                        "currency": "USD",
                        "min": min_str,
                        "max": max_str,
                    },
                    "protocols": [{"x402": {}}],
                }
                op.setdefault("responses", {})["402"] = {
                    "description": "Payment Required — x402 v2 payment challenge returned in Payment-Required header and JSON body."
                }
            else:
                op["security"] = []

    token_check_get_op = paths.get("/token/check", {}).get("get")
    if isinstance(token_check_get_op, dict):
        _normalize_required_query_param(
            token_check_get_op,
            "address",
            "Hex EVM token contract address to check",
        )

    audit_get_op = paths.get("/audit", {}).get("get")
    if isinstance(audit_get_op, dict):
        _normalize_required_query_param(
            audit_get_op,
            "address",
            "Hex EVM smart contract address to audit",
        )

    preflight_get_op = paths.get("/preflight", {}).get("get")
    if isinstance(preflight_get_op, dict):
        _normalize_required_query_param(
            preflight_get_op,
            "to_address",
            "Target EVM contract or recipient address",
        )

    schemas = components.setdefault("schemas", {})
    _normalize_required_schema_field(schemas, "QuickAuditRequest", "target_address")
    _normalize_required_schema_field(schemas, "DeepAuditRequest", "target_address")
    _normalize_required_schema_field(schemas, "TokenCheckRequest", "address")
    _normalize_required_schema_field(schemas, "PreflightRequest", "to_address")

    svg_get_op = paths.get("/report/{chain_id}/{address}/card.svg", {}).get("get")
    if isinstance(svg_get_op, dict):
        svg_get_op.setdefault("responses", {})["200"] = {
            "description": "Successful Response",
            "content": {
                "image/svg+xml": {
                    "schema": {
                        "type": "string",
                        "description": "SVG OpenGraph security badge card",
                    }
                }
            },
        }

    mcp_post_op = paths.get("/mcp", {}).get("post")
    if isinstance(mcp_post_op, dict):
        mcp_post_op["requestBody"] = {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "jsonrpc": {"type": "string", "default": "2.0"},
                            "id": {
                                "anyOf": [
                                    {"type": "string"},
                                    {"type": "integer"},
                                    {"type": "null"},
                                ]
                            },
                            "method": {
                                "type": "string",
                                "description": "MCP JSON-RPC method (e.g. initialize, tools/list, tools/call, ping)",
                            },
                            "params": {"type": "object", "additionalProperties": True},
                        },
                        "required": ["jsonrpc", "method"],
                    }
                }
            },
        }
        mcp_post_op.setdefault("responses", {})["200"] = {
            "description": "Successful JSON-RPC 2.0 Response",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "jsonrpc": {"type": "string", "default": "2.0"},
                            "id": {
                                "anyOf": [
                                    {"type": "string"},
                                    {"type": "integer"},
                                    {"type": "null"},
                                ]
                            },
                            "result": {"type": "object", "additionalProperties": True},
                            "error": {"type": "object", "additionalProperties": True},
                        },
                        "required": ["jsonrpc"],
                    }
                }
            },
        }
