"""
Centralized typed settings helper for Web3 Condition-Action Trigger Agent.

Reads environment variables dynamically in ``load_settings()`` so test monkeypatches
always take effect without stale module-level state.
"""

from dataclasses import dataclass
import os
from typing import Optional

DEFAULT_PUBLIC_EVALUATE_ONLY: bool = True
DEFAULT_X402_PRICE_EVALUATE: float = 0.015
DEFAULT_X402_PRICE_TOKEN_CHECK: float = 0.005
DEFAULT_X402_PRICE_PREFLIGHT: float = 0.01
DEFAULT_X402_PRICE_DEEP_AUDIT: float = 0.25
DEFAULT_TRUST_PROXY_HEADERS: bool = False
DEFAULT_RATE_LIMIT_PER_MINUTE: int = 300
DEFAULT_PUBLIC_API_URL: str = "https://web3-systemic-agent.onrender.com"
DEFAULT_X402_NETWORK: str = "eip155:84532"


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    cleaned = raw.strip().lower()
    if not cleaned:
        return default
    if cleaned in ("true", "1", "yes"):
        return True
    if cleaned in ("false", "0", "no"):
        return False
    return default


def _parse_float_env(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except (ValueError, TypeError):
        return default


def _parse_int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except (ValueError, TypeError):
        return default


def _parse_str_env(name: str, default: str, fallback_name: Optional[str] = None) -> str:
    raw = os.getenv(name)
    if (raw is None or not raw.strip()) and fallback_name:
        raw = os.getenv(fallback_name)
    if raw is None or not raw.strip():
        return default
    return raw.strip()


@dataclass
class AppSettings:
    """Typed runtime configuration resolved from environment variables."""

    public_evaluate_only: bool = DEFAULT_PUBLIC_EVALUATE_ONLY
    x402_price_evaluate: float = DEFAULT_X402_PRICE_EVALUATE
    x402_price_token_check: float = DEFAULT_X402_PRICE_TOKEN_CHECK
    x402_price_preflight: float = DEFAULT_X402_PRICE_PREFLIGHT
    x402_price_deep_audit: float = DEFAULT_X402_PRICE_DEEP_AUDIT
    trust_proxy_headers: bool = DEFAULT_TRUST_PROXY_HEADERS
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE
    public_api_url: str = DEFAULT_PUBLIC_API_URL
    x402_network: str = DEFAULT_X402_NETWORK


def load_settings() -> AppSettings:
    """Dynamically loads ``AppSettings`` from current environment variables."""
    return AppSettings(
        public_evaluate_only=_parse_bool_env("PUBLIC_EVALUATE_ONLY", DEFAULT_PUBLIC_EVALUATE_ONLY),
        x402_price_evaluate=_parse_float_env("X402_PRICE_EVALUATE", DEFAULT_X402_PRICE_EVALUATE),
        x402_price_token_check=_parse_float_env("X402_PRICE_TOKEN_CHECK", DEFAULT_X402_PRICE_TOKEN_CHECK),
        x402_price_preflight=_parse_float_env("X402_PRICE_PREFLIGHT", DEFAULT_X402_PRICE_PREFLIGHT),
        x402_price_deep_audit=_parse_float_env("X402_PRICE_DEEP_AUDIT", DEFAULT_X402_PRICE_DEEP_AUDIT),
        trust_proxy_headers=_parse_bool_env("TRUST_PROXY_HEADERS", DEFAULT_TRUST_PROXY_HEADERS),
        rate_limit_per_minute=_parse_int_env("RATE_LIMIT_PER_MINUTE", DEFAULT_RATE_LIMIT_PER_MINUTE),
        public_api_url=_parse_str_env(
            "PUBLIC_API_URL", DEFAULT_PUBLIC_API_URL, fallback_name="WEB3_AGENT_URL"
        ).rstrip("/"),
        x402_network=_parse_str_env("X402_NETWORK", DEFAULT_X402_NETWORK),
    )
