"""
x402 Network Profiles, Unit Conversions, and Configuration Model.
"""

import os
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field, field_validator
from web3 import Web3

# Protocol Constants
USDC_DECIMALS: int = 6
DEFAULT_X402_PRICE_TOKEN_CHECK_USDC: float = 0.005
DEFAULT_X402_PRICE_PREFLIGHT_USDC: float = 0.01
DEFAULT_X402_PRICE_USDC: float = 0.015
DEFAULT_X402_PRICE_DEEP_AUDIT_USDC: float = 0.25
DEFAULT_X402_NETWORK: str = "eip155:84532"  # Base Sepolia
DEFAULT_PAY_TO_ADDRESS: str = "0x0000000000000000000000000000000000000001"
DEFAULT_FACILITATOR_URL: str = "https://x402.org/facilitator"
CDP_MAINNET_FACILITATOR_URL: str = "https://api.cdp.coinbase.com/platform/v2/x402"
BASE_SEPOLIA_USDC: str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
BASE_MAINNET_USDC: str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
ARBITRUM_ONE_USDC: str = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"

NETWORK_PROFILES: Dict[str, Dict[str, Any]] = {
    "eip155:84532": {
        "chain_id": 84532,
        "name": "Base Sepolia",
        "is_testnet": True,
        "usdc_address": BASE_SEPOLIA_USDC,
        "default_rpc": "https://sepolia.base.org",
        "token_name": "USDC",
        "token_version": "2",
    },
    "eip155:8453": {
        "chain_id": 8453,
        "name": "Base Mainnet",
        "is_testnet": False,
        "usdc_address": BASE_MAINNET_USDC,
        "default_rpc": "https://mainnet.base.org",
        "token_name": "USD Coin",
        "token_version": "2",
    },
    "eip155:42161": {
        "chain_id": 42161,
        "name": "Arbitrum One",
        "is_testnet": False,
        "usdc_address": ARBITRUM_ONE_USDC,
        "default_rpc": "https://arb1.arbitrum.io/rpc",
        "token_name": "USD Coin",
        "token_version": "2",
    },
}


def get_network_profile(network: str) -> Dict[str, Any]:
    """
    Looks up CAIP-2 network identifier in NETWORK_PROFILES.
    Raises ValueError if unsupported. Returns a copy of the profile dictionary.
    """
    key = str(network or "").strip()
    if key not in NETWORK_PROFILES:
        raise ValueError(f"Unsupported CAIP-2 network: {network}")
    return dict(NETWORK_PROFILES[key])


def _get_public_api_url() -> str:
    """Resolves the public API base URL from environment variables with Render fallback."""
    return (
        os.getenv("PUBLIC_API_URL")
        or os.getenv("WEB3_AGENT_URL")
        or "https://web3-systemic-agent.onrender.com"
    ).rstrip("/")


def _get_token_name(network: str) -> str:
    """Resolves the EIP-712 token domain name for a CAIP-2 network identifier."""
    return str(NETWORK_PROFILES.get(network, {}).get("token_name", "USDC"))


def usdc_to_atomic(amount_usdc: float) -> int:
    """Converts a floating-point USDC amount into integer atomic units (6 decimals)."""
    return int(round(amount_usdc * (10 ** USDC_DECIMALS)))


def atomic_to_usdc(amount_atomic: int) -> float:
    """Converts atomic USDC units into a floating-point amount rounded to 6 decimal places."""
    return round(amount_atomic / (10 ** USDC_DECIMALS), USDC_DECIMALS)


class X402Config(BaseModel):
    """
    Configuration for x402 payment gatekeeper, resolved from environment variables or explicit kwargs.
    """

    enabled: bool = Field(default=False, description="Whether x402 payment gatekeeper is active")
    price_per_token_check_usdc: float = Field(
        default=DEFAULT_X402_PRICE_TOKEN_CHECK_USDC,
        ge=0.0,
        description="Price per fast token/honeypot check in USDC",
    )
    price_per_eval_usdc: float = Field(
        default=DEFAULT_X402_PRICE_USDC,
        ge=0.0,
        description="Price per evaluation in USDC",
    )
    price_per_preflight_usdc: float = Field(
        default=DEFAULT_X402_PRICE_PREFLIGHT_USDC,
        ge=0.0,
        description="Price per preflight check in USDC",
    )
    price_per_deep_audit_usdc: float = Field(
        default=DEFAULT_X402_PRICE_DEEP_AUDIT_USDC,
        ge=0.0,
        description="Price per deep source/proxy audit in USDC",
    )
    network: str = Field(default=DEFAULT_X402_NETWORK, description="CAIP-2 network identifier")
    pay_to_address: str = Field(default=DEFAULT_PAY_TO_ADDRESS, description="Recipient EVM address")
    facilitator_url: str = Field(default=DEFAULT_FACILITATOR_URL, description="Facilitator service URL")
    asset: str = Field(default="USDC", description="Token symbol or contract address")
    use_live_facilitator: bool = Field(
        default=False,
        description="Whether to route micropayments to a live HTTP facilitator",
    )
    cdp_api_key_id: Optional[str] = Field(default=None, description="Coinbase CDP API Key ID")
    cdp_api_key_secret: Optional[str] = Field(default=None, description="Coinbase CDP API Key Secret")

    def __init__(self, **data: Any):
        if "enabled" not in data:
            env_val = os.getenv("X402_ENABLED", "false").strip().lower()
            data["enabled"] = env_val in ("true", "1", "yes")
        if "price_per_token_check_usdc" not in data:
            env_val = os.getenv("X402_PRICE_TOKEN_CHECK")
            if env_val:
                try:
                    data["price_per_token_check_usdc"] = float(env_val)
                except (ValueError, TypeError):
                    pass
        if "price_per_eval_usdc" not in data:
            env_val = os.getenv("X402_PRICE_EVALUATE")
            if env_val:
                try:
                    data["price_per_eval_usdc"] = float(env_val)
                except (ValueError, TypeError):
                    pass
        if "price_per_preflight_usdc" not in data:
            env_val = os.getenv("X402_PRICE_PREFLIGHT")
            if env_val:
                try:
                    data["price_per_preflight_usdc"] = float(env_val)
                except (ValueError, TypeError):
                    pass
        if "price_per_deep_audit_usdc" not in data:
            env_val = os.getenv("X402_PRICE_DEEP_AUDIT")
            if env_val:
                try:
                    data["price_per_deep_audit_usdc"] = float(env_val)
                except (ValueError, TypeError):
                    pass
        if "network" not in data:
            data["network"] = os.getenv("X402_NETWORK", DEFAULT_X402_NETWORK)
        if "pay_to_address" not in data:
            data["pay_to_address"] = os.getenv("PAY_TO_ADDRESS", DEFAULT_PAY_TO_ADDRESS)
        if "asset" not in data:
            data["asset"] = os.getenv("X402_ASSET", "USDC")
        if "use_live_facilitator" not in data:
            env_live = os.getenv("X402_USE_LIVE_FACILITATOR", "false").strip().lower()
            data["use_live_facilitator"] = env_live in ("true", "1", "yes")

        if "cdp_api_key_id" not in data:
            raw_id = os.getenv("CDP_API_KEY_ID")
            data["cdp_api_key_id"] = raw_id.strip() if raw_id and raw_id.strip() else None
        elif not data["cdp_api_key_id"] or not str(data["cdp_api_key_id"]).strip():
            data["cdp_api_key_id"] = None
        else:
            data["cdp_api_key_id"] = str(data["cdp_api_key_id"]).strip()

        if "cdp_api_key_secret" not in data:
            raw_secret = os.getenv("CDP_API_KEY_SECRET")
            data["cdp_api_key_secret"] = raw_secret.strip() if raw_secret and raw_secret.strip() else None
        elif not data["cdp_api_key_secret"] or not str(data["cdp_api_key_secret"]).strip():
            data["cdp_api_key_secret"] = None
        else:
            data["cdp_api_key_secret"] = str(data["cdp_api_key_secret"]).strip()

        is_mainnet_cdp = (
            data.get("network") == "eip155:8453"
            and bool(data.get("cdp_api_key_id"))
            and bool(data.get("cdp_api_key_secret"))
        )

        if "facilitator_url" not in data:
            env_fac = os.getenv("FACILITATOR_URL")
            if is_mainnet_cdp:
                if not env_fac or env_fac.rstrip("/") == DEFAULT_FACILITATOR_URL.rstrip("/"):
                    data["facilitator_url"] = CDP_MAINNET_FACILITATOR_URL
                else:
                    data["facilitator_url"] = env_fac
            elif env_fac:
                data["facilitator_url"] = env_fac
            else:
                data["facilitator_url"] = DEFAULT_FACILITATOR_URL
        else:
            if (
                is_mainnet_cdp
                and str(data.get("facilitator_url", "")).rstrip("/") == DEFAULT_FACILITATOR_URL.rstrip("/")
            ):
                data["facilitator_url"] = CDP_MAINNET_FACILITATOR_URL

        raw_addr = data.get("pay_to_address", DEFAULT_PAY_TO_ADDRESS)
        if Web3.is_address(raw_addr):
            data["pay_to_address"] = Web3.to_checksum_address(raw_addr)

        super().__init__(**data)

    @field_validator("pay_to_address")
    @classmethod
    def normalize_pay_to(cls, v: str) -> str:
        if Web3.is_address(v):
            return Web3.to_checksum_address(v)
        return v

    def has_cdp_credentials(self) -> bool:
        """Returns True if both CDP API key ID and secret are configured."""
        return bool(self.cdp_api_key_id and self.cdp_api_key_secret)

    def validate_payout_address(self) -> None:
        """
        Validates that `pay_to_address` is a non-empty, valid, non-zero, non-burn EVM address
        when x402 payments are enabled. Raises ValueError on invalid payout configuration.
        """
        if not self.enabled:
            return
        addr = str(self.pay_to_address or "").strip()
        if not addr or not Web3.is_address(addr):
            raise ValueError(
                "PAY_TO_ADDRESS must be a valid non-empty EVM address when X402_ENABLED=true."
            )
        normalized = Web3.to_checksum_address(addr).lower()
        if normalized in ("0x" + "0" * 40, DEFAULT_PAY_TO_ADDRESS.lower()):
            raise ValueError(
                f"PAY_TO_ADDRESS cannot be the zero or placeholder burn address ({addr}) when X402_ENABLED=true."
            )

    @property
    def price_atomic(self) -> int:
        """Returns price_per_eval_usdc converted to atomic USDC units (6 decimals)."""
        return usdc_to_atomic(self.price_per_eval_usdc)

    @property
    def chain_id(self) -> int:
        """Returns numeric EVM chain ID resolved from network CAIP-2 profile or string."""
        if self.network in NETWORK_PROFILES:
            return int(NETWORK_PROFILES[self.network]["chain_id"])
        if self.network.startswith("eip155:"):
            try:
                return int(self.network.split(":")[1])
            except (ValueError, IndexError):
                pass
        return 84532

    @property
    def usdc_contract_address(self) -> str:
        """Returns active USDC contract address for the configured network."""
        if self.network in NETWORK_PROFILES:
            return str(NETWORK_PROFILES[self.network]["usdc_address"])
        return BASE_SEPOLIA_USDC

    @property
    def is_testnet(self) -> bool:
        """Returns whether the active network profile is a testnet."""
        if self.network in NETWORK_PROFILES:
            return bool(NETWORK_PROFILES[self.network]["is_testnet"])
        return True
