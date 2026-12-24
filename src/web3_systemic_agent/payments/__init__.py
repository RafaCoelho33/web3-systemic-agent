"""
Modular x402 Payments Package.

Provides configuration, CDP authentication, Bazaar discovery schemas,
EIP-3009 header handling, facilitator adapters, and payment gate orchestration.
"""

from web3_systemic_agent.payments._sdk import HAS_X402_BAZAAR, HAS_X402_SDK
from web3_systemic_agent.payments.bazaar import (
    QuickAuditRequest,
    TokenCheckRequest,
    build_bazaar_discovery_extension,
)
from web3_systemic_agent.payments.cdp_auth import CDPFacilitatorAuthProvider
from web3_systemic_agent.payments.config import (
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
    atomic_to_usdc,
    get_network_profile,
    usdc_to_atomic,
)
from web3_systemic_agent.payments.eip3009 import (
    build_402_response,
    create_eip3009_payment_header,
    parse_x402_header,
)
from web3_systemic_agent.payments.facilitator import (
    HTTPX402Facilitator,
    MockX402Facilitator,
    SettlementResult,
    VerificationResult,
    get_x402_facilitator,
)
from web3_systemic_agent.payments.gate import (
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
