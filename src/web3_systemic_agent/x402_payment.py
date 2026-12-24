"""
x402 Protocol Integration and Payment Gatekeeper Facade Module.

Thin backwards-compatible facade re-exporting symbols from ``src.payments``.
"""

import os
import sys

_CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
_PARENT_DIR = os.path.abspath(os.path.join(_CURRENT_DIR, ".."))
_SRC_DIR = _PARENT_DIR if os.path.basename(_CURRENT_DIR) == "web3_systemic_agent" else _CURRENT_DIR
_ROOT_DIR = (
    os.path.abspath(os.path.join(_SRC_DIR, ".."))
    if os.path.basename(_SRC_DIR) == "src"
    else _SRC_DIR
)
for _p in (_ROOT_DIR, _SRC_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import httpx  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from web3 import Web3  # noqa: E402

from web3_systemic_agent.payments._sdk import (  # noqa: E402
    AuthHeaders,
    ConditionRulePayload,
    DeepAuditRequest,
    ExactEvmClientScheme,
    ExactEvmServerScheme,
    FacilitatorConfig,
    FinalAgentResponse,
    HAS_X402_BAZAAR,
    HAS_X402_SDK,
    HTTPFacilitatorClientSync,
    HTTPFacilitatorConfig,
    OutputConfig,
    PaymentPayload,
    PaymentReceipt,
    PaymentRequired,
    PaymentRequirements,
    PreflightRequest,
    PreflightVerdict,
    ResourceConfig,
    bazaar_resource_server_extension,
    declare_discovery_extension,
    x402ClientSync,
    x402ResourceServerSync,
)
from web3_systemic_agent.payments.bazaar import (  # noqa: E402
    QuickAuditRequest,
    TokenCheckRequest,
    build_bazaar_discovery_extension,
)
from web3_systemic_agent.payments.cdp_auth import CDPFacilitatorAuthProvider  # noqa: E402
from web3_systemic_agent.payments.config import (  # noqa: E402
    ARBITRUM_ONE_USDC,
    BASE_MAINNET_USDC,
    BASE_SEPOLIA_USDC,
    CDP_MAINNET_FACILITATOR_URL,
    DEFAULT_FACILITATOR_URL,
    DEFAULT_PAY_TO_ADDRESS,
    DEFAULT_X402_NETWORK,
    DEFAULT_X402_PRICE_DEEP_AUDIT_USDC,
    DEFAULT_X402_PRICE_PREFLIGHT_USDC,
    DEFAULT_X402_PRICE_TOKEN_CHECK_USDC,
    DEFAULT_X402_PRICE_USDC,
    NETWORK_PROFILES,
    USDC_DECIMALS,
    X402Config,
    _get_public_api_url,
    _get_token_name,
    atomic_to_usdc,
    get_network_profile,
    usdc_to_atomic,
)
from web3_systemic_agent.payments.eip3009 import (  # noqa: E402
    build_402_response,
    create_eip3009_payment_header,
    parse_x402_header,
)
from web3_systemic_agent.payments.facilitator import (  # noqa: E402
    HTTPX402Facilitator,
    MockX402Facilitator,
    SettlementResult,
    VerificationResult,
    _build_sdk_facilitator_client,
    get_x402_facilitator,
)
from web3_systemic_agent.payments.gate import (  # noqa: E402
    PaymentGate,
    PaymentGateResult,
    apply_receipt_headers,
    execute_paid_request,
)

__all__ = [
    "ARBITRUM_ONE_USDC",
    "BASE_MAINNET_USDC",
    "BASE_SEPOLIA_USDC",
    "CDPFacilitatorAuthProvider",
    "CDP_MAINNET_FACILITATOR_URL",
    "DEFAULT_FACILITATOR_URL",
    "DEFAULT_PAY_TO_ADDRESS",
    "DEFAULT_X402_NETWORK",
    "DEFAULT_X402_PRICE_DEEP_AUDIT_USDC",
    "DEFAULT_X402_PRICE_PREFLIGHT_USDC",
    "DEFAULT_X402_PRICE_TOKEN_CHECK_USDC",
    "DEFAULT_X402_PRICE_USDC",
    "HAS_X402_BAZAAR",
    "HAS_X402_SDK",
    "HTTPX402Facilitator",
    "MockX402Facilitator",
    "NETWORK_PROFILES",
    "PaymentGate",
    "PaymentGateResult",
    "QuickAuditRequest",
    "SettlementResult",
    "TokenCheckRequest",
    "USDC_DECIMALS",
    "VerificationResult",
    "X402Config",
    "apply_receipt_headers",
    "atomic_to_usdc",
    "build_402_response",
    "build_bazaar_discovery_extension",
    "create_eip3009_payment_header",
    "execute_paid_request",
    "get_network_profile",
    "get_x402_facilitator",
    "parse_x402_header",
    "usdc_to_atomic",
]
