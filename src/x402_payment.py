"""
x402 Protocol Integration and Payment Gatekeeper Module.

Provides micropayment gatekeeping for Agent-to-Agent (A2A) and machine-to-machine
interactions using the x402 payment protocol, supporting Base Sepolia and Base Mainnet
USDC settlement with local mock simulation and HTTP facilitator adapters.

Usage:
    from src.x402_payment import (
        X402Config,
        MockX402Facilitator,
        HTTPX402Facilitator,
        get_x402_facilitator,
        NETWORK_PROFILES,
        get_network_profile,
        parse_x402_header,
        create_eip3009_payment_header,
        QuickAuditRequest,
        build_402_response,
        build_bazaar_discovery_extension,
        CDPFacilitatorAuthProvider,
        CDP_MAINNET_FACILITATOR_URL,
        usdc_to_atomic,
    )

    config = X402Config(enabled=True, price_per_eval_usdc=0.01)
    facilitator = MockX402Facilitator()
"""

import asyncio
import base64
import hashlib
import json
import logging
import os
import secrets
import sys
import threading
import time
from typing import Dict, Any, Optional, Union
import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator
from web3 import Web3

# Ensure module search paths support running directly or as a package
_CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT_DIR = os.path.abspath(os.path.join(_CURRENT_DIR, "..")) if os.path.basename(_CURRENT_DIR) == "src" else _CURRENT_DIR
_SRC_DIR = os.path.join(_ROOT_DIR, "src")
for _p in (_ROOT_DIR, _SRC_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

logger = logging.getLogger(__name__)

try:
    from src.schemas import (
        PaymentReceipt,
        ConditionRulePayload,
        FinalAgentResponse,
        PreflightRequest,
        PreflightVerdict,
        DeepAuditRequest,
    )
except ImportError:
    from schemas import (
        PaymentReceipt,
        ConditionRulePayload,
        FinalAgentResponse,
        PreflightRequest,
        PreflightVerdict,
        DeepAuditRequest,
    )

try:
    from x402 import (
        x402ClientSync,
        x402ResourceServerSync,
        ResourceConfig,
        FacilitatorConfig,
        PaymentRequirements,
        PaymentRequired,
        PaymentPayload,
    )
    from x402.http import HTTPFacilitatorClientSync
    try:
        from x402.http.facilitator_client import FacilitatorConfig as HTTPFacilitatorConfig
    except ImportError:
        HTTPFacilitatorConfig = FacilitatorConfig  # type: ignore[misc, assignment]
    from x402.http.facilitator_client_base import AuthHeaders
    from x402.mechanisms.evm.exact import (
        ExactEvmClientScheme,
        ExactEvmServerScheme,
    )
    HAS_X402_SDK = True
except ImportError as exc:
    HAS_X402_SDK = False
    HTTPFacilitatorConfig = None  # type: ignore[misc, assignment]
    logger.warning("x402 SDK import failed: %s", exc)

try:
    from x402.extensions.bazaar import (
        declare_discovery_extension,
        OutputConfig,
        bazaar_resource_server_extension,
    )
    HAS_X402_BAZAAR = True
except ImportError as exc:
    HAS_X402_BAZAAR = False
    declare_discovery_extension = None  # type: ignore[assignment]
    OutputConfig = None  # type: ignore[assignment]
    bazaar_resource_server_extension = None  # type: ignore[assignment]
    logger.warning("x402 bazaar extension import failed: %s", exc)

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
    price_per_token_check_usdc: float = Field(default=DEFAULT_X402_PRICE_TOKEN_CHECK_USDC, ge=0.0, description="Price per fast token/honeypot check in USDC")
    price_per_eval_usdc: float = Field(default=DEFAULT_X402_PRICE_USDC, ge=0.0, description="Price per evaluation in USDC")
    price_per_preflight_usdc: float = Field(default=DEFAULT_X402_PRICE_PREFLIGHT_USDC, ge=0.0, description="Price per preflight check in USDC")
    price_per_deep_audit_usdc: float = Field(default=DEFAULT_X402_PRICE_DEEP_AUDIT_USDC, ge=0.0, description="Price per deep source/proxy audit in USDC")
    network: str = Field(default=DEFAULT_X402_NETWORK, description="CAIP-2 network identifier")
    pay_to_address: str = Field(default=DEFAULT_PAY_TO_ADDRESS, description="Recipient EVM address")
    facilitator_url: str = Field(default=DEFAULT_FACILITATOR_URL, description="Facilitator service URL")
    asset: str = Field(default="USDC", description="Token symbol or contract address")
    use_live_facilitator: bool = Field(default=False, description="Whether to route micropayments to a live HTTP facilitator")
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
            if is_mainnet_cdp and str(data.get("facilitator_url", "")).rstrip("/") == DEFAULT_FACILITATOR_URL.rstrip("/"):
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


class CDPFacilitatorAuthProvider:
    """
    Authentication provider for Coinbase Developer Platform (CDP) x402 Facilitator.
    Generates required Bearer JWT (EdDSA / ES256) and CDP key ID headers across facilitator endpoints.
    Raises ValueError if api_key_secret cannot be parsed as a valid signing key or JWT signing fails.
    """

    def __init__(self, api_key_id: str, api_key_secret: str):
        self.api_key_id = str(api_key_id or "").strip().strip("'\"")
        self.api_key_secret = str(api_key_secret or "").strip().strip("'\"")
        if self.api_key_secret.startswith("{") and self.api_key_secret.endswith("}"):
            try:
                parsed = json.loads(self.api_key_secret)
                if isinstance(parsed, dict):
                    self.api_key_id = self.api_key_id or str(
                        parsed.get("id") or parsed.get("name") or parsed.get("apiKeyId") or ""
                    ).strip()
                    self.api_key_secret = str(
                        parsed.get("secret") or parsed.get("privateKey") or parsed.get("apiKeySecret") or self.api_key_secret
                    ).strip()
            except Exception:
                pass

    def _build_bearer_token(
        self,
        method: str,
        path: str,
        host: str = "api.cdp.coinbase.com",
    ) -> str:
        """
        Builds a Coinbase CDP signed JWT Bearer token for the given method and path.
        """
        secret_clean = self.api_key_secret.replace("\\n", "\n").strip().strip("'\"")
        key = None
        alg = None

        if secret_clean.startswith("-----BEGIN"):
            try:
                loaded = serialization.load_pem_private_key(secret_clean.encode("utf-8"), password=None)
                if isinstance(loaded, ec.EllipticCurvePrivateKey):
                    key = loaded
                    alg = "ES256"
                elif isinstance(loaded, ed25519.Ed25519PrivateKey):
                    key = loaded
                    alg = "EdDSA"
            except Exception:
                pass
        else:
            try:
                b64_str = "".join(secret_clean.split())
                if len(b64_str) % 4 != 0:
                    b64_str += "=" * ((4 - len(b64_str) % 4) % 4)
                raw = base64.b64decode(b64_str)
                try:
                    loaded = serialization.load_der_private_key(raw, password=None)
                    if isinstance(loaded, ed25519.Ed25519PrivateKey):
                        key = loaded
                        alg = "EdDSA"
                    elif isinstance(loaded, ec.EllipticCurvePrivateKey):
                        key = loaded
                        alg = "ES256"
                except Exception:
                    pass

                if key is None:
                    if len(raw) == 64:
                        key = ed25519.Ed25519PrivateKey.from_private_bytes(raw[:32])
                        alg = "EdDSA"
                    elif len(raw) == 32:
                        key = ed25519.Ed25519PrivateKey.from_private_bytes(raw)
                        alg = "EdDSA"
                    elif len(raw) == 48:
                        key = ed25519.Ed25519PrivateKey.from_private_bytes(raw[-32:])
                        alg = "EdDSA"
            except Exception:
                pass

        if key is None or alg is None:
            logger.warning(
                "CDP JWT generation failed: unable to parse signing key (key_id=%s)",
                self.api_key_id or "<unset>",
            )
            raise ValueError(
                "Failed to generate CDP JWT bearer token: invalid signing key or signing error"
            )

        try:
            now = int(time.time())
            uri_str = f"{method.upper()} {host}{path}"
            header = {
                "alg": alg,
                "typ": "JWT",
                "kid": self.api_key_id,
                "nonce": secrets.token_hex(16),
            }
            payload = {
                "iss": "cdp",
                "sub": self.api_key_id,
                "nbf": now,
                "exp": now + 120,
                "uri": uri_str,
                "uris": [uri_str],
            }

            h_b64 = base64.urlsafe_b64encode(json.dumps(header, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode("ascii")
            p_b64 = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode("ascii")
            signing_input = f"{h_b64}.{p_b64}".encode("ascii")

            if isinstance(key, ed25519.Ed25519PrivateKey):
                sig = key.sign(signing_input)
            elif isinstance(key, ec.EllipticCurvePrivateKey):
                der_sig = key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
                r, s = utils.decode_dss_signature(der_sig)
                sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
            else:
                logger.warning(
                    "CDP JWT generation failed: unsupported signing key type (%s)",
                    type(key).__name__,
                )
                raise ValueError(
                    "Failed to generate CDP JWT bearer token: invalid signing key or signing error"
                )

            s_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
            return f"Bearer {h_b64}.{p_b64}.{s_b64}"
        except ValueError:
            raise
        except Exception as exc:
            logger.warning("CDP JWT generation failed (%s)", type(exc).__name__)
            raise ValueError(
                "Failed to generate CDP JWT bearer token: invalid signing key or signing error"
            ) from exc

    def get_auth_headers_dict(self) -> Dict[str, Dict[str, str]]:
        """
        Generates fresh per-endpoint CDP auth header dictionaries keyed by facilitator path.
        """
        verify_token = self._build_bearer_token("POST", "/platform/v2/x402/verify")
        settle_token = self._build_bearer_token("POST", "/platform/v2/x402/settle")
        supported_token = self._build_bearer_token("GET", "/platform/v2/x402/supported")
        bazaar_token = self._build_bearer_token("GET", "/platform/v2/x402/discovery/resources")

        return {
            "verify": {
                "Authorization": verify_token,
                "X-CDP-API-KEY-ID": self.api_key_id,
            },
            "settle": {
                "Authorization": settle_token,
                "X-CDP-API-KEY-ID": self.api_key_id,
            },
            "supported": {
                "Authorization": supported_token,
                "X-CDP-API-KEY-ID": self.api_key_id,
            },
            "bazaar": {
                "Authorization": bazaar_token,
                "X-CDP-API-KEY-ID": self.api_key_id,
            },
        }

    def get_auth_headers(self) -> Any:
        headers_dict = self.get_auth_headers_dict()

        if HAS_X402_SDK:
            try:
                from x402.http.facilitator_client_base import AuthHeaders
                return AuthHeaders(
                    verify=headers_dict["verify"],
                    settle=headers_dict["settle"],
                    supported=headers_dict["supported"],
                    bazaar=headers_dict["bazaar"],
                )
            except ImportError:
                pass
        return headers_dict


class QuickAuditRequest(BaseModel):
    """Simplified payload schema for automated agent queries to /audit."""
    target_address: Optional[str] = Field(default=None, description="Hex EVM smart contract address to audit")
    address: Optional[str] = Field(default=None, description="Alias for target_address")
    contract_address: Optional[str] = Field(default=None, description="Alias for target_address")
    chain_id: int = Field(default=8453, description="EVM Chain ID (8453 Base Mainnet, 84532 Base Sepolia, 42161 Arbitrum One)")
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
    chain_id: int = Field(default=8453, description="EVM Chain ID (8453 Base Mainnet, 84532 Base Sepolia, 42161 Arbitrum One)")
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

    if HAS_X402_SDK and HAS_X402_BAZAAR:
        try:
            res = declare_discovery_extension(
                input=sample_input,
                input_schema=input_schema,
                body_type="json",
                output=OutputConfig(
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


def parse_x402_header(header_value: Optional[str], default_network: Optional[str] = DEFAULT_X402_NETWORK) -> Dict[str, Any]:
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
    auth_dict = payload_dict.get("authorization") if isinstance(payload_dict.get("authorization"), dict) else {}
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
    if not HAS_X402_SDK:
        raise RuntimeError("x402 SDK is required to create EIP-3009 payment headers")

    checksum_pay_to = Web3.to_checksum_address(pay_to_address)
    token_address = usdc_address
    if not token_address:
        try:
            profile = get_network_profile(network)
            token_address = profile["usdc_address"]
        except Exception:
            token_address = BASE_SEPOLIA_USDC
    checksum_token = Web3.to_checksum_address(token_address)

    cli = x402ClientSync()
    cli.register(network, ExactEvmClientScheme(account))

    token_name = "USDC"
    token_version = "2"
    try:
        prof = get_network_profile(network)
        token_name = prof.get("token_name", "USDC")
        token_version = prof.get("token_version", "2")
    except Exception:
        pass

    req = PaymentRequirements(
        scheme="exact",
        network=network,
        asset=checksum_token,
        amount=str(amount_atomic),
        pay_to=checksum_pay_to,
        max_timeout_seconds=300,
        extra={"name": token_name, "version": token_version},
    )
    payment_required = PaymentRequired(x402_version=2, accepts=[req])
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
            header_dict["extensions"] = build_bazaar_discovery_extension("/evaluate")

    json_str = json.dumps(header_dict, separators=(",", ":"))
    if as_base64:
        return base64.b64encode(json_str.encode("utf-8")).decode("utf-8")
    return json_str


class VerificationResult(BaseModel):
    valid: bool
    reason: Optional[str] = None
    payment_id: str
    payer_address: str
    amount_atomic: int
    amount_usdc: float


class SettlementResult(BaseModel):
    settled: bool
    tx_hash: Optional[str] = None
    error: Optional[str] = None


class MockX402Facilitator:
    """
    In-memory mock facilitator for unit tests and local development.
    Tracks verify and settle calls and generates deterministic transaction hashes.
    """

    def __init__(self):
        self.verify_calls: int = 0
        self.settle_calls: int = 0

    async def verify(
        self,
        payment_data: Dict[str, Any],
        required_atomic: int,
        config: X402Config,
    ) -> VerificationResult:
        self.verify_calls += 1
        payment_id = str(payment_data.get("payment_id", ""))
        payer_address = str(payment_data.get("payer_address", ""))
        amount_atomic = int(payment_data.get("amount_atomic", 0))
        amount_usdc = float(payment_data.get("amount_usdc", amount_atomic / (10 ** USDC_DECIMALS)))
        sig = str(payment_data.get("signature", "")).strip()

        if not sig or sig.lower() in ("invalid", "0xinvalid"):
            return VerificationResult(
                valid=False,
                reason="Invalid signature",
                payment_id=payment_id,
                payer_address=payer_address,
                amount_atomic=amount_atomic,
                amount_usdc=amount_usdc,
            )

        if amount_atomic < required_atomic:
            return VerificationResult(
                valid=False,
                reason=f"Insufficient payment amount: {amount_atomic} < {required_atomic}",
                payment_id=payment_id,
                payer_address=payer_address,
                amount_atomic=amount_atomic,
                amount_usdc=amount_usdc,
            )

        net = payment_data.get("network")
        if net and net != config.network:
            return VerificationResult(
                valid=False,
                reason="Network mismatch",
                payment_id=payment_id,
                payer_address=payer_address,
                amount_atomic=amount_atomic,
                amount_usdc=amount_usdc,
            )

        return VerificationResult(
            valid=True,
            reason=None,
            payment_id=payment_id,
            payer_address=payer_address,
            amount_atomic=amount_atomic,
            amount_usdc=amount_usdc,
        )

    async def settle(
        self,
        payment_data: Dict[str, Any],
        required_atomic: int,
        config: X402Config,
    ) -> SettlementResult:
        self.settle_calls += 1
        if payment_data.get("simulate_settle_error"):
            return SettlementResult(
                settled=False,
                error="Simulated facilitator settlement error",
            )
        payment_id = str(payment_data.get("payment_id", ""))
        tx_hash = "0x" + hashlib.sha256(payment_id.encode("utf-8")).hexdigest()
        return SettlementResult(
            settled=True,
            tx_hash=tx_hash,
        )


def _build_sdk_facilitator_client(
    facilitator_url: str,
    auth_provider: Any = None,
    timeout: Optional[float] = None,
) -> Any:
    """
    Constructs an HTTPFacilitatorClientSync using HTTPFacilitatorConfig (dataclass)
    when available, falling back to a dict config with create_headers, and guarantees
    _auth_provider is never silently dropped across x402 SDK versions.
    """
    fac_cfg: Any = None
    if HTTPFacilitatorConfig is not None and HTTPFacilitatorConfig is not dict:
        kwargs: Dict[str, Any] = {"url": facilitator_url}
        if auth_provider is not None:
            kwargs["auth_provider"] = auth_provider
        if timeout is not None:
            kwargs["timeout"] = timeout
        try:
            candidate = HTTPFacilitatorConfig(**kwargs)
            if not isinstance(candidate, dict):
                fac_cfg = candidate
        except TypeError:
            if "timeout" in kwargs:
                kwargs_no_timeout = {k: v for k, v in kwargs.items() if k != "timeout"}
                try:
                    candidate = HTTPFacilitatorConfig(**kwargs_no_timeout)
                    if not isinstance(candidate, dict):
                        fac_cfg = candidate
                except TypeError:
                    fac_cfg = None

    if fac_cfg is None:
        if auth_provider is not None:
            create_headers = getattr(auth_provider, "get_auth_headers_dict", None) or auth_provider.get_auth_headers
            fac_cfg = {"url": facilitator_url, "create_headers": create_headers}
        else:
            fac_cfg = {"url": facilitator_url}

    fac = HTTPFacilitatorClientSync(fac_cfg)
    if auth_provider is not None and getattr(fac, "_auth_provider", None) is None:
        fac._auth_provider = auth_provider
    return fac


class HTTPX402Facilitator:
    """
    Production-grade HTTP facilitator adapter communicating with a remote x402 facilitator node.
    Supports both standard HTTP REST facilitator endpoints and EIP-3009 on-chain settlement via x402 SDK.
    """

    def __init__(
        self,
        facilitator_url: Optional[str] = None,
        timeout: float = 10.0,
        client: Optional[httpx.AsyncClient] = None,
        sdk_cache_ttl: float = 300.0,
    ):
        self.facilitator_url = facilitator_url
        self.timeout = timeout
        self.client = client
        self.sdk_cache_ttl = sdk_cache_ttl
        self._sdk_lock = threading.Lock()
        # Instance-scoped cache: (facilitator_url, network) -> (sync_client, resource_server, expires_at, auth_key)
        self._sdk_cache: Dict[tuple[str, str], tuple[Any, Any, float, Any]] = {}

    @staticmethod
    def _auth_cache_key(auth_provider: Any) -> Any:
        if auth_provider is None:
            return None
        api_key_id = getattr(auth_provider, "api_key_id", None)
        api_key_secret = getattr(auth_provider, "api_key_secret", None)
        if isinstance(api_key_id, str) and isinstance(api_key_secret, str):
            secret_digest = hashlib.sha256(api_key_secret.encode("utf-8")).hexdigest()
            return (api_key_id, secret_digest)
        return id(auth_provider)

    @staticmethod
    def _close_sdk_client_quietly(fac: Any) -> None:
        if fac is None:
            return
        close_fn = getattr(fac, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception as exc:
                logger.debug("Error closing SDK facilitator client: %s", exc)

    def _get_or_create_sdk_server(
        self,
        facilitator_url: str,
        network: str,
        auth_provider: Any = None,
    ) -> tuple[Any, Any]:
        cache_key = (facilitator_url.rstrip("/"), network)
        auth_key = self._auth_cache_key(auth_provider)
        now = time.monotonic()

        with self._sdk_lock:
            cached = self._sdk_cache.get(cache_key)
            if cached is not None:
                cached_fac, cached_srv, expires_at, cached_auth_key = cached
                if now < expires_at and cached_auth_key == auth_key:
                    return cached_fac, cached_srv
                self._sdk_cache.pop(cache_key, None)
                self._close_sdk_client_quietly(cached_fac)

            fac = _build_sdk_facilitator_client(
                facilitator_url,
                auth_provider=auth_provider,
                timeout=self.timeout,
            )
            try:
                srv = x402ResourceServerSync(fac)
                srv.register(network, ExactEvmServerScheme())
                if hasattr(srv, "register_extension") and HAS_X402_SDK and HAS_X402_BAZAAR:
                    try:
                        srv.register_extension(bazaar_resource_server_extension)
                    except Exception as ext_err:
                        logger.debug("Could not register bazaar extension on srv: %s", ext_err)
                srv.initialize()
            except Exception:
                self._close_sdk_client_quietly(fac)
                raise

            if self.sdk_cache_ttl > 0:
                self._sdk_cache[cache_key] = (
                    fac,
                    srv,
                    time.monotonic() + self.sdk_cache_ttl,
                    auth_key,
                )
            return fac, srv

    def _invalidate_sdk_cache_entry(
        self,
        facilitator_url: str,
        network: str,
        expected_srv: Any = None,
    ) -> None:
        cache_key = (facilitator_url.rstrip("/"), network)
        evicted_fac = None
        with self._sdk_lock:
            cached = self._sdk_cache.get(cache_key)
            if cached is not None:
                cached_fac, cached_srv, _expires_at, _auth_key = cached
                if expected_srv is None or cached_srv is expected_srv:
                    self._sdk_cache.pop(cache_key, None)
                    evicted_fac = cached_fac
        if evicted_fac is not None:
            self._close_sdk_client_quietly(evicted_fac)

    async def aclose(self) -> None:
        """Safely closes and clears all cached SDK facilitator clients."""
        with self._sdk_lock:
            entries = list(self._sdk_cache.values())
            self._sdk_cache.clear()
        for fac, _srv, _expires_at, _auth_key in entries:
            self._close_sdk_client_quietly(fac)

    def _verify_eip3009_sync(
        self,
        payload_obj: Any,
        req: Any,
        facilitator_url: str,
        network: str,
        payment_id: str,
        payer_address: str,
        amount_atomic: int,
        amount_usdc: float,
        auth_provider: Any = None,
    ) -> VerificationResult:
        fac = None
        srv = None
        try:
            fac, srv = self._get_or_create_sdk_server(
                facilitator_url,
                network,
                auth_provider=auth_provider,
            )

            v = srv.verify_payment(payload_obj, req)
            is_valid = getattr(v, "is_valid", False)
            if hasattr(v, "verify") and hasattr(v.verify, "is_valid"):
                is_valid = bool(v.verify.is_valid)

            if is_valid:
                return VerificationResult(
                    valid=True,
                    reason=None,
                    payment_id=payment_id,
                    payer_address=payer_address,
                    amount_atomic=amount_atomic,
                    amount_usdc=amount_usdc,
                )
            else:
                invalid_reason = (
                    getattr(v, "invalid_reason", None)
                    or (getattr(v.verify, "invalid_reason", None) if hasattr(v, "verify") else None)
                    or "Payment verification rejected"
                )
                invalid_msg = (
                    getattr(v, "invalid_message", None)
                    or (getattr(v.verify, "invalid_message", None) if hasattr(v, "verify") else None)
                )
                reason_str = f"{invalid_reason}: {invalid_msg}" if invalid_msg else str(invalid_reason)
                return VerificationResult(
                    valid=False,
                    reason=reason_str,
                    payment_id=payment_id,
                    payer_address=payer_address,
                    amount_atomic=amount_atomic,
                    amount_usdc=amount_usdc,
                )
        except Exception as exc:
            if srv is not None:
                self._invalidate_sdk_cache_entry(facilitator_url, network, expected_srv=srv)
            return VerificationResult(
                valid=False,
                reason=f"Facilitator verification connection error: {str(exc)}",
                payment_id=payment_id,
                payer_address=payer_address,
                amount_atomic=amount_atomic,
                amount_usdc=amount_usdc,
            )
        finally:
            if self.sdk_cache_ttl <= 0 and fac is not None:
                self._close_sdk_client_quietly(fac)

    def _build_resource_and_extensions(
        self, payment_data: Dict[str, Any]
    ) -> tuple[Dict[str, Any], Dict[str, Any]]:
        endpoint = str(payment_data.get("endpoint") or "/evaluate")
        full_resource_url = (
            endpoint
            if endpoint.startswith("http://") or endpoint.startswith("https://")
            else f"{_get_public_api_url()}{endpoint if endpoint.startswith('/') else '/' + endpoint}"
        )
        default_resource_obj = {
            "url": full_resource_url,
            "description": f"Web3 Security & Governance Audit for {endpoint} — EVM Pre-Transaction Security Firewall, Calldata Decoder & DAO Proposal Risk Auditor (Base, Ethereum, Arbitrum, Optimism)",
            "mimeType": "application/json",
            "serviceName": "Web3 Systemic Agent",
            "tags": ["web3-security", "smart-contract-audit", "honeypot-detector", "dao-governance", "base", "evm"],
        }
        if isinstance(payment_data.get("resource"), dict) and payment_data["resource"].get("url"):
            resource_obj = payment_data["resource"]
        else:
            resource_obj = default_resource_obj

        if isinstance(payment_data.get("extensions"), dict) and "bazaar" in payment_data["extensions"]:
            extensions_dict = payment_data["extensions"]
        else:
            extensions_dict = build_bazaar_discovery_extension(endpoint)

        return resource_obj, extensions_dict

    def _settle_eip3009_sync(
        self,
        payload_obj: Any,
        req: Any,
        facilitator_url: str,
        network: str,
        auth_provider: Any = None,
        declared_extensions: Optional[Dict[str, Any]] = None,
    ) -> SettlementResult:
        fac = None
        srv = None
        try:
            fac, srv = self._get_or_create_sdk_server(
                facilitator_url,
                network,
                auth_provider=auth_provider,
            )

            try:
                s = srv.settle_payment(payload_obj, req, declared_extensions=declared_extensions)
            except TypeError:
                s = srv.settle_payment(payload_obj, req)
            settle_success = getattr(s, "success", False)
            if not settle_success and hasattr(s, "settle"):
                settle_success = getattr(s.settle, "success", False)

            if not settle_success:
                err_reason = getattr(s, "error_reason", "unknown")
                err_msg = getattr(s, "error_message", "Unknown settlement error")
                return SettlementResult(
                    settled=False,
                    error=f"{err_reason}: {err_msg}",
                )

            tx_hash = (
                getattr(s, "transaction", None)
                or (getattr(s.settle, "transaction", None) if hasattr(s, "settle") else None)
            )
            return SettlementResult(
                settled=True,
                tx_hash=tx_hash,
            )
        except Exception as exc:
            if srv is not None:
                self._invalidate_sdk_cache_entry(facilitator_url, network, expected_srv=srv)
            return SettlementResult(
                settled=False,
                error=f"Facilitator settlement error: {str(exc)}",
            )
        finally:
            if self.sdk_cache_ttl <= 0 and fac is not None:
                self._close_sdk_client_quietly(fac)

    async def verify(
        self,
        payment_data: Dict[str, Any],
        required_atomic: int,
        config: X402Config,
    ) -> VerificationResult:
        payment_id = str(payment_data.get("payment_id", ""))
        payer_address = str(payment_data.get("payer_address", ""))
        amount_atomic = int(payment_data.get("amount_atomic", 0))
        amount_usdc = float(payment_data.get("amount_usdc", amount_atomic / (10 ** USDC_DECIMALS)))
        resource_obj, extensions_dict = self._build_resource_and_extensions(payment_data)

        is_eip3009 = (
            self.client is None
            and HAS_X402_SDK
            and isinstance(payment_data.get("payload"), dict)
            and "authorization" in payment_data["payload"]
        )

        if is_eip3009:
            if amount_atomic < required_atomic:
                return VerificationResult(
                    valid=False,
                    reason=f"Insufficient payment amount: {amount_atomic} < {required_atomic}",
                    payment_id=payment_id,
                    payer_address=payer_address,
                    amount_atomic=amount_atomic,
                    amount_usdc=amount_usdc,
                )

            net = payment_data.get("network")
            if net and net != config.network:
                return VerificationResult(
                    valid=False,
                    reason="Network mismatch",
                    payment_id=payment_id,
                    payer_address=payer_address,
                    amount_atomic=amount_atomic,
                    amount_usdc=amount_usdc,
                )

            base_url = (self.facilitator_url or config.facilitator_url).rstrip("/")
            accepted_data = payment_data.get("accepted")
            if isinstance(accepted_data, dict):
                req = PaymentRequirements.model_validate(accepted_data)
            else:
                token_name = _get_token_name(config.network)
                req = PaymentRequirements(
                    scheme="exact",
                    network=config.network,
                    asset=config.usdc_contract_address,
                    amount=str(amount_atomic),
                    pay_to=config.pay_to_address,
                    max_timeout_seconds=300,
                    extra={"name": token_name, "version": "2"},
                )

            payload_dict = {
                "x402Version": payment_data.get("x402Version", 2),
                "payload": payment_data["payload"],
                "resource": resource_obj,
                "extensions": extensions_dict,
            }
            if isinstance(accepted_data, dict):
                payload_dict["accepted"] = accepted_data
            else:
                payload_dict["accepted"] = req.model_dump(by_alias=True)

            payload_obj = PaymentPayload.model_validate(payload_dict)

            auth_provider = (
                CDPFacilitatorAuthProvider(config.cdp_api_key_id, config.cdp_api_key_secret)
                if config.has_cdp_credentials()
                else None
            )

            return await asyncio.to_thread(
                self._verify_eip3009_sync,
                payload_obj=payload_obj,
                req=req,
                facilitator_url=base_url,
                network=config.network,
                payment_id=payment_id,
                payer_address=payer_address,
                amount_atomic=amount_atomic,
                amount_usdc=amount_usdc,
                auth_provider=auth_provider,
            )

        base_url = (self.facilitator_url or config.facilitator_url).rstrip("/")
        url = f"{base_url}/verify"
        req_dict = payment_data.get("accepted")
        if not isinstance(req_dict, dict):
            token_name = _get_token_name(config.network)
            req_dict = {
                "scheme": "exact",
                "network": config.network,
                "asset": config.usdc_contract_address,
                "amount": str(required_atomic),
                "payTo": config.pay_to_address,
                "maxTimeoutSeconds": 300,
                "extra": {"name": token_name, "version": "2"},
            }

        payment_payload_dict = {
            "x402Version": payment_data.get("x402Version", 2),
            "payload": payment_data.get("payload") if isinstance(payment_data.get("payload"), dict) else {
                "authorization": payment_data.get("authorization", {}),
                "signature": payment_data.get("signature", ""),
            },
            "accepted": req_dict,
            "resource": resource_obj,
            "extensions": extensions_dict,
        }

        payload = {
            "x402Version": payment_data.get("x402Version", 2),
            "paymentPayload": payment_payload_dict,
            "paymentRequirements": req_dict,
        }
        headers = {}
        if config.has_cdp_credentials():
            auth_provider = CDPFacilitatorAuthProvider(config.cdp_api_key_id, config.cdp_api_key_secret)
            auth_hdrs = auth_provider.get_auth_headers()
            verify_hdrs = auth_hdrs.verify if hasattr(auth_hdrs, "verify") else auth_hdrs.get("verify", {})
            headers.update(verify_hdrs)

        try:
            if self.client is not None:
                resp = await self.client.post(url, json=payload, headers=headers if headers else None, timeout=self.timeout)
            else:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.post(url, json=payload, headers=headers if headers else None)
            if resp.status_code == 200:
                data = resp.json()
                is_valid = data.get("isValid", data.get("valid", False))
                if isinstance(data.get("verify"), dict):
                    is_valid = data["verify"].get("isValid", data["verify"].get("valid", is_valid))
                invalid_reason = data.get("invalidReason", data.get("reason"))
                return VerificationResult(
                    valid=bool(is_valid),
                    reason=invalid_reason,
                    payment_id=payment_id,
                    payer_address=payer_address,
                    amount_atomic=amount_atomic,
                    amount_usdc=amount_usdc,
                )
            else:
                return VerificationResult(
                    valid=False,
                    reason=f"Facilitator verification returned status {resp.status_code}: {resp.text}",
                    payment_id=payment_id,
                    payer_address=payer_address,
                    amount_atomic=amount_atomic,
                    amount_usdc=amount_usdc,
                )
        except Exception as exc:
            return VerificationResult(
                valid=False,
                reason=f"Facilitator verification connection error: {str(exc)}",
                payment_id=payment_id,
                payer_address=payer_address,
                amount_atomic=amount_atomic,
                amount_usdc=amount_usdc,
            )

    async def settle(
        self,
        payment_data: Dict[str, Any],
        required_atomic: int,
        config: X402Config,
    ) -> SettlementResult:
        resource_obj, extensions_dict = self._build_resource_and_extensions(payment_data)

        is_eip3009 = (
            self.client is None
            and HAS_X402_SDK
            and isinstance(payment_data.get("payload"), dict)
            and "authorization" in payment_data["payload"]
        )

        if is_eip3009:
            base_url = (self.facilitator_url or config.facilitator_url).rstrip("/")
            accepted_data = payment_data.get("accepted")
            if isinstance(accepted_data, dict):
                req = PaymentRequirements.model_validate(accepted_data)
            else:
                amount_atomic = int(payment_data.get("amount_atomic", required_atomic))
                token_name = _get_token_name(config.network)
                req = PaymentRequirements(
                    scheme="exact",
                    network=config.network,
                    asset=config.usdc_contract_address,
                    amount=str(amount_atomic),
                    pay_to=config.pay_to_address,
                    max_timeout_seconds=300,
                    extra={"name": token_name, "version": "2"},
                )

            payload_dict = {
                "x402Version": payment_data.get("x402Version", 2),
                "payload": payment_data["payload"],
                "resource": resource_obj,
                "extensions": extensions_dict,
            }
            if isinstance(accepted_data, dict):
                payload_dict["accepted"] = accepted_data
            else:
                payload_dict["accepted"] = req.model_dump(by_alias=True)

            payload_obj = PaymentPayload.model_validate(payload_dict)

            auth_provider = (
                CDPFacilitatorAuthProvider(config.cdp_api_key_id, config.cdp_api_key_secret)
                if config.has_cdp_credentials()
                else None
            )

            return await asyncio.to_thread(
                self._settle_eip3009_sync,
                payload_obj=payload_obj,
                req=req,
                facilitator_url=base_url,
                network=config.network,
                auth_provider=auth_provider,
                declared_extensions=extensions_dict,
            )

        base_url = (self.facilitator_url or config.facilitator_url).rstrip("/")
        url = f"{base_url}/settle"
        req_dict = payment_data.get("accepted")
        if not isinstance(req_dict, dict):
            amount_atomic = int(payment_data.get("amount_atomic", required_atomic))
            token_name = _get_token_name(config.network)
            req_dict = {
                "scheme": "exact",
                "network": config.network,
                "asset": config.usdc_contract_address,
                "amount": str(amount_atomic),
                "payTo": config.pay_to_address,
                "maxTimeoutSeconds": 300,
                "extra": {"name": token_name, "version": "2"},
            }

        payment_payload_dict = {
            "x402Version": payment_data.get("x402Version", 2),
            "payload": payment_data.get("payload") if isinstance(payment_data.get("payload"), dict) else {
                "authorization": payment_data.get("authorization", {}),
                "signature": payment_data.get("signature", ""),
            },
            "accepted": req_dict,
            "resource": resource_obj,
            "extensions": extensions_dict,
        }

        payload = {
            "x402Version": payment_data.get("x402Version", 2),
            "paymentPayload": payment_payload_dict,
            "paymentRequirements": req_dict,
        }
        headers = {}
        if config.has_cdp_credentials():
            auth_provider = CDPFacilitatorAuthProvider(config.cdp_api_key_id, config.cdp_api_key_secret)
            auth_hdrs = auth_provider.get_auth_headers()
            settle_hdrs = auth_hdrs.settle if hasattr(auth_hdrs, "settle") else auth_hdrs.get("settle", {})
            headers.update(settle_hdrs)

        try:
            if self.client is not None:
                resp = await self.client.post(url, json=payload, headers=headers if headers else None, timeout=self.timeout)
            else:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    resp = await client.post(url, json=payload, headers=headers if headers else None)
            if resp.status_code == 200:
                data = resp.json()
                settled = data.get("success", data.get("settled", False))
                if isinstance(data.get("settle"), dict):
                    settled = data["settle"].get("success", data["settle"].get("settled", settled))
                tx_hash = data.get("transaction", data.get("tx_hash"))
                if isinstance(data.get("settle"), dict) and not tx_hash:
                    tx_hash = data["settle"].get("transaction", data["settle"].get("tx_hash"))
                return SettlementResult(
                    settled=bool(settled),
                    tx_hash=tx_hash,
                    error=data.get("errorMessage", data.get("error")),
                )
            else:
                return SettlementResult(
                    settled=False,
                    error=f"Facilitator settlement returned status {resp.status_code}: {resp.text}",
                )
        except Exception as exc:
            return SettlementResult(
                settled=False,
                error=f"Facilitator settlement connection error: {str(exc)}",
            )


def get_x402_facilitator(
    config: Optional[X402Config] = None,
) -> Union[HTTPX402Facilitator, MockX402Facilitator]:
    """
    Returns an appropriate x402 facilitator instance based on config.
    Returns HTTPX402Facilitator if config.use_live_facilitator is True,
    otherwise MockX402Facilitator.
    """
    cfg = config or X402Config()
    if cfg.use_live_facilitator:
        return HTTPX402Facilitator(facilitator_url=cfg.facilitator_url)
    return MockX402Facilitator()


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
    full_resource_url = (
        endpoint
        if endpoint.startswith("http://") or endpoint.startswith("https://")
        else f"{_get_public_api_url()}{endpoint if endpoint.startswith('/') else '/' + endpoint}"
    )
    resource_obj = {
        "url": full_resource_url,
        "description": f"Web3 Security & Governance Audit for {endpoint} — EVM Pre-Transaction Security Firewall, Calldata Decoder & DAO Proposal Risk Auditor (Base, Ethereum, Arbitrum, Optimism)",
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
        "extensions": build_bazaar_discovery_extension(endpoint),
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
