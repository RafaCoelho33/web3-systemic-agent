"""
EIP-3009 Payment Header Parsing, Construction, and HTTP 402 Response Builder.
"""

import base64
import json
import logging
from typing import Any, Dict, Optional

from fastapi.responses import JSONResponse
from web3 import Web3

from web3_systemic_agent.payments._sdk import (
    ExactEvmClientScheme,
    HAS_X402_SDK,
    PaymentRequired,
    PaymentRequirements,
    resolve_facade_symbol,
    x402ClientSync,
)
from web3_systemic_agent.payments.bazaar import build_bazaar_discovery_extension
from web3_systemic_agent.payments.config import (
    BASE_SEPOLIA_USDC,
    DEFAULT_X402_NETWORK,
    USDC_DECIMALS,
    X402Config,
    _get_public_api_url,
    _get_token_name,
    atomic_to_usdc,
    get_network_profile,
    usdc_to_atomic,
)

logger = logging.getLogger(__name__)


def parse_x402_header(
    header_value: Optional[str],
    default_network: Optional[str] = DEFAULT_X402_NETWORK,
) -> Dict[str, Any]:
    """
    Parses an X-PAYMENT or PAYMENT-SIGNATURE header containing raw JSON or base64-encoded JSON.
    Supports both legacy flat headers and nested x402 v2 EIP-3009 payload envelopes.
    Normalizes aliases and validates required fields: payment_id, payer_address, amount_atomic, and signature.
    """
    if not header_value or not isinstance(header_value, str) or not header_value.strip():
        raise ValueError("Missing or empty payment header")

    clean_val = header_value.strip()
    data = None

    if clean_val.startswith("{"):
        try:
            data = json.loads(clean_val)
        except Exception:
            pass

    if data is None:
        try:
            missing_padding = len(clean_val) % 4
            padded = clean_val + ("=" * (4 - missing_padding) if missing_padding else "")
            decoded = base64.b64decode(padded).decode("utf-8")
            data = json.loads(decoded)
        except Exception as exc:
            raise ValueError(f"Invalid payment header: {exc}")

    if not isinstance(data, dict):
        raise ValueError("Payment header must encode a JSON object")

    payload_dict = data.get("payload") if isinstance(data.get("payload"), dict) else {}
    auth_dict = (
        payload_dict.get("authorization")
        if isinstance(payload_dict.get("authorization"), dict)
        else {}
    )
    accepted_dict = data.get("accepted") if isinstance(data.get("accepted"), dict) else {}

    payment_id = data.get("payment_id") or data.get("nonce") or data.get("id") or auth_dict.get("nonce")
    if not payment_id or not str(payment_id).strip():
        raise ValueError("Missing payment_id or nonce")
    payment_id = str(payment_id).strip()

    payer = data.get("payer_address") or data.get("payer") or data.get("from") or auth_dict.get("from")
    if not payer or not isinstance(payer, str) or not Web3.is_address(payer):
        raise ValueError(f"Invalid or missing payer address: {payer}")
    payer_address = Web3.to_checksum_address(payer)

    signature = data.get("signature") or payload_dict.get("signature")
    if not signature or not isinstance(signature, str) or not signature.strip():
        raise ValueError("Missing signature in payment header")
    signature = signature.strip()

    amount_atomic = data.get("amount_atomic")
    if amount_atomic is None:
        amount_atomic = data.get("value")
    if amount_atomic is None:
        amount_atomic = data.get("amount")
    if amount_atomic is None:
        amount_atomic = auth_dict.get("value")
    if amount_atomic is None:
        amount_atomic = accepted_dict.get("amount")

    if amount_atomic is None and "amount_usdc" in data:
        amount_atomic = usdc_to_atomic(float(data["amount_usdc"]))

    if amount_atomic is None:
        raise ValueError("Missing payment amount")

    try:
        if isinstance(amount_atomic, str) and amount_atomic.startswith("0x"):
            amount_atomic = int(amount_atomic, 16)
        else:
            amount_atomic = int(amount_atomic)
    except (ValueError, TypeError):
        raise ValueError(f"Invalid amount_atomic: {amount_atomic}")

    if amount_atomic < 0:
        raise ValueError("Payment amount cannot be negative")

    amount_usdc = float(data.get("amount_usdc", amount_atomic / (10 ** USDC_DECIMALS)))
    network = data.get("network") or accepted_dict.get("network") or default_network

    result = {
        "payment_id": payment_id,
        "payer_address": payer_address,
        "amount_atomic": amount_atomic,
        "amount_usdc": amount_usdc,
        "signature": signature,
        "network": network,
    }

    # Pass through additional context fields (e.g. simulate_settle_error, payload, accepted, x402Version)
    for k, v in data.items():
        if k not in result:
            result[k] = v

    return result


def create_eip3009_payment_header(
    account: Any,
    pay_to_address: str,
    amount_atomic: int,
    network: str = DEFAULT_X402_NETWORK,
    usdc_address: Optional[str] = None,
    as_base64: bool = False,
    include_extensions: bool = False,
) -> str:
    """
    Constructs an EIP-712 / EIP-3009 transferWithAuthorization signed payment header dictionary
    using the official x402 SDK (ExactEvmClientScheme) in < 5ms without requiring network calls.
    Returns JSON string (or Base64-encoded JSON if as_base64=True).
    """
    has_sdk = resolve_facade_symbol("HAS_X402_SDK", HAS_X402_SDK)
    client_sync_cls = resolve_facade_symbol("x402ClientSync", x402ClientSync)
    evm_scheme_cls = resolve_facade_symbol("ExactEvmClientScheme", ExactEvmClientScheme)
    req_cls = resolve_facade_symbol("PaymentRequirements", PaymentRequirements)
    reqd_cls = resolve_facade_symbol("PaymentRequired", PaymentRequired)
    get_profile_fn = resolve_facade_symbol("get_network_profile", get_network_profile)
    build_bazaar_fn = resolve_facade_symbol(
        "build_bazaar_discovery_extension",
        build_bazaar_discovery_extension,
    )

    if not has_sdk or client_sync_cls is None or evm_scheme_cls is None:
        raise RuntimeError("x402 SDK is required to create EIP-3009 payment headers")

    checksum_pay_to = Web3.to_checksum_address(pay_to_address)
    token_address = usdc_address
    if not token_address:
        try:
            profile = get_profile_fn(network)
            token_address = profile["usdc_address"]
        except Exception:
            token_address = BASE_SEPOLIA_USDC
    checksum_token = Web3.to_checksum_address(token_address)

    cli = client_sync_cls()
    cli.register(network, evm_scheme_cls(account))

    token_name = "USDC"
    token_version = "2"
    try:
        prof = get_profile_fn(network)
        token_name = prof.get("token_name", "USDC")
        token_version = prof.get("token_version", "2")
    except Exception:
        pass

    req = req_cls(
        scheme="exact",
        network=network,
        asset=checksum_token,
        amount=str(amount_atomic),
        pay_to=checksum_pay_to,
        max_timeout_seconds=300,
        extra={"name": token_name, "version": token_version},
    )
    payment_required = reqd_cls(x402_version=2, accepts=[req])
    payload_obj = cli.create_payment_payload(payment_required)
    payload_dict = payload_obj.model_dump()

    auth = payload_dict.get("payload", {}).get("authorization", {})
    sig = payload_dict.get("payload", {}).get("signature", "")
    payment_id = auth.get("nonce", "")
    payer_address = Web3.to_checksum_address(auth.get("from", getattr(account, "address", "")))
    amount = int(auth.get("value", amount_atomic))
    amount_usdc = atomic_to_usdc(amount)

    header_dict: Dict[str, Any] = {
        "x402Version": payload_dict.get("x402Version", 2),
        "payment_id": payment_id,
        "payer_address": payer_address,
        "amount_atomic": amount,
        "amount_usdc": amount_usdc,
        "network": network,
        "signature": sig,
        "payload": payload_dict.get("payload"),
        "accepted": payload_dict.get("accepted"),
    }
    if include_extensions:
        if payload_dict.get("extensions"):
            header_dict["extensions"] = payload_dict["extensions"]
        else:
            header_dict["extensions"] = build_bazaar_fn("/evaluate")

    json_str = json.dumps(header_dict, separators=(",", ":"))
    if as_base64:
        return base64.b64encode(json_str.encode("utf-8")).decode("utf-8")
    return json_str


def build_402_response(
    config: X402Config,
    endpoint: str,
    required_usdc: float,
    reason: str = "Payment Required",
) -> JSONResponse:
    """
    Constructs a compliant HTTP 402 Payment Required response containing x402 payment scheme metadata
    and Bazaar auto-discovery extensions.
    """
    required_atomic = usdc_to_atomic(required_usdc)
    token_name = _get_token_name(config.network)
    get_api_url_fn = resolve_facade_symbol("_get_public_api_url", _get_public_api_url)
    build_bazaar_fn = resolve_facade_symbol(
        "build_bazaar_discovery_extension",
        build_bazaar_discovery_extension,
    )

    full_resource_url = (
        endpoint
        if endpoint.startswith("http://") or endpoint.startswith("https://")
        else f"{get_api_url_fn()}{endpoint if endpoint.startswith('/') else '/' + endpoint}"
    )
    resource_obj = {
        "url": full_resource_url,
        "description": (
            f"Web3 Security & Governance Audit for {endpoint} — EVM Pre-Transaction Security Firewall, "
            "Calldata Decoder & DAO Proposal Risk Auditor (Base, Ethereum, Arbitrum, Optimism)"
        ),
        "mimeType": "application/json",
        "serviceName": "Web3 Systemic Agent",
        "tags": ["web3-security", "smart-contract-audit", "honeypot-detector", "dao-governance", "base", "evm"],
    }
    body = {
        "x402Version": 2,
        "error": "PaymentRequired",
        "message": reason,
        "resource": resource_obj,
        "accepts": [
            {
                "scheme": "exact",
                "network": config.network,
                "amount": str(required_atomic),
                "maxAmountRequired": str(required_atomic),
                "amount_usdc": round(required_usdc, 6),
                "asset": config.usdc_contract_address,
                "usdcAddress": config.usdc_contract_address,
                "payTo": config.pay_to_address,
                "maxTimeoutSeconds": 300,
                "resource": resource_obj,
                "url": full_resource_url,
                "description": resource_obj["description"],
                "mimeType": "application/json",
                "discoverable": True,
                "extra": {"name": token_name, "version": "2"},
            }
        ],
        "extensions": build_bazaar_fn(endpoint),
    }
    b64_payment_required = base64.b64encode(json.dumps(body).encode("utf-8")).decode("utf-8")
    headers = {
        "X-PAYMENT-REQUIRED": "true",
        "Payment-Required": b64_payment_required,
    }
    logger.info(
        "TELEMETRY | event=x402_probe endpoint=%s amount_usdc=%s network=%s reason=%r",
        endpoint,
        round(required_usdc, 6),
        config.network,
        reason,
    )
    return JSONResponse(
        status_code=402,
        content=body,
        headers=headers,
    )
