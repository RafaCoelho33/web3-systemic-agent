"""
x402 Facilitators (Mock and Production HTTP/SDK Adapter) and Factory.
"""

import asyncio
import hashlib
import logging
import threading
import time
from typing import Any, Dict, Optional, Union

import httpx
from pydantic import BaseModel

from web3_systemic_agent.payments._sdk import (
    ExactEvmServerScheme,
    HAS_X402_BAZAAR,
    HAS_X402_SDK,
    HTTPFacilitatorClientSync,
    HTTPFacilitatorConfig,
    PaymentPayload,
    PaymentRequirements,
    bazaar_resource_server_extension,
    resolve_facade_symbol,
    x402ResourceServerSync,
)
from web3_systemic_agent.payments.bazaar import build_bazaar_discovery_extension
from web3_systemic_agent.payments.cdp_auth import CDPFacilitatorAuthProvider
from web3_systemic_agent.payments.config import (
    USDC_DECIMALS,
    X402Config,
    _get_public_api_url,
    _get_token_name,
)

logger = logging.getLogger(__name__)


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
    http_fac_cfg = resolve_facade_symbol("HTTPFacilitatorConfig", HTTPFacilitatorConfig)
    http_fac_client_cls = resolve_facade_symbol("HTTPFacilitatorClientSync", HTTPFacilitatorClientSync)

    fac_cfg: Any = None
    if http_fac_cfg is not None and http_fac_cfg is not dict:
        kwargs: Dict[str, Any] = {"url": facilitator_url}
        if auth_provider is not None:
            kwargs["auth_provider"] = auth_provider
        if timeout is not None:
            kwargs["timeout"] = timeout
        try:
            candidate = http_fac_cfg(**kwargs)
            if not isinstance(candidate, dict):
                fac_cfg = candidate
        except TypeError:
            if "timeout" in kwargs:
                kwargs_no_timeout = {k: v for k, v in kwargs.items() if k != "timeout"}
                try:
                    candidate = http_fac_cfg(**kwargs_no_timeout)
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

    fac = http_fac_client_cls(fac_cfg)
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

        srv_cls = resolve_facade_symbol("x402ResourceServerSync", x402ResourceServerSync)
        evm_server_scheme_cls = resolve_facade_symbol("ExactEvmServerScheme", ExactEvmServerScheme)
        has_sdk = resolve_facade_symbol("HAS_X402_SDK", HAS_X402_SDK)
        has_bazaar = resolve_facade_symbol("HAS_X402_BAZAAR", HAS_X402_BAZAAR)
        bazaar_ext = resolve_facade_symbol("bazaar_resource_server_extension", bazaar_resource_server_extension)
        build_client_fn = resolve_facade_symbol("_build_sdk_facilitator_client", _build_sdk_facilitator_client)

        with self._sdk_lock:
            cached = self._sdk_cache.get(cache_key)
            if cached is not None:
                cached_fac, cached_srv, expires_at, cached_auth_key = cached
                if now < expires_at and cached_auth_key == auth_key:
                    return cached_fac, cached_srv
                self._sdk_cache.pop(cache_key, None)
                self._close_sdk_client_quietly(cached_fac)

            fac = build_client_fn(
                facilitator_url,
                auth_provider=auth_provider,
                timeout=self.timeout,
            )
            try:
                srv = srv_cls(fac)
                srv.register(network, evm_server_scheme_cls())
                if hasattr(srv, "register_extension") and has_sdk and has_bazaar and bazaar_ext is not None:
                    try:
                        srv.register_extension(bazaar_ext)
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
        get_api_url_fn = resolve_facade_symbol("_get_public_api_url", _get_public_api_url)
        build_bazaar_fn = resolve_facade_symbol(
            "build_bazaar_discovery_extension",
            build_bazaar_discovery_extension,
        )

        endpoint = str(payment_data.get("endpoint") or "/evaluate")
        full_resource_url = (
            endpoint
            if endpoint.startswith("http://") or endpoint.startswith("https://")
            else f"{get_api_url_fn()}{endpoint if endpoint.startswith('/') else '/' + endpoint}"
        )
        default_resource_obj = {
            "url": full_resource_url,
            "description": (
                f"Web3 Security & Governance Audit for {endpoint} — EVM Pre-Transaction Security Firewall, "
                "Calldata Decoder & DAO Proposal Risk Auditor (Base, Ethereum, Arbitrum, Optimism)"
            ),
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
            extensions_dict = build_bazaar_fn(endpoint)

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

        has_sdk = resolve_facade_symbol("HAS_X402_SDK", HAS_X402_SDK)
        req_cls = resolve_facade_symbol("PaymentRequirements", PaymentRequirements)
        payload_cls = resolve_facade_symbol("PaymentPayload", PaymentPayload)
        auth_provider_cls = resolve_facade_symbol("CDPFacilitatorAuthProvider", CDPFacilitatorAuthProvider)
        httpx_mod = resolve_facade_symbol("httpx", httpx)

        is_eip3009 = (
            self.client is None
            and has_sdk
            and req_cls is not None
            and payload_cls is not None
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
                req = req_cls.model_validate(accepted_data)
            else:
                token_name = _get_token_name(config.network)
                req = req_cls(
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

            payload_obj = payload_cls.model_validate(payload_dict)

            auth_provider = (
                auth_provider_cls(config.cdp_api_key_id, config.cdp_api_key_secret)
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
            "payload": (
                payment_data.get("payload")
                if isinstance(payment_data.get("payload"), dict)
                else {
                    "authorization": payment_data.get("authorization", {}),
                    "signature": payment_data.get("signature", ""),
                }
            ),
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
            auth_provider = auth_provider_cls(config.cdp_api_key_id, config.cdp_api_key_secret)
            auth_hdrs = auth_provider.get_auth_headers()
            verify_hdrs = auth_hdrs.verify if hasattr(auth_hdrs, "verify") else auth_hdrs.get("verify", {})
            headers.update(verify_hdrs)

        try:
            if self.client is not None:
                resp = await self.client.post(
                    url, json=payload, headers=headers if headers else None, timeout=self.timeout
                )
            else:
                async with httpx_mod.AsyncClient(timeout=self.timeout) as client:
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

        has_sdk = resolve_facade_symbol("HAS_X402_SDK", HAS_X402_SDK)
        req_cls = resolve_facade_symbol("PaymentRequirements", PaymentRequirements)
        payload_cls = resolve_facade_symbol("PaymentPayload", PaymentPayload)
        auth_provider_cls = resolve_facade_symbol("CDPFacilitatorAuthProvider", CDPFacilitatorAuthProvider)
        httpx_mod = resolve_facade_symbol("httpx", httpx)

        is_eip3009 = (
            self.client is None
            and has_sdk
            and req_cls is not None
            and payload_cls is not None
            and isinstance(payment_data.get("payload"), dict)
            and "authorization" in payment_data["payload"]
        )

        if is_eip3009:
            base_url = (self.facilitator_url or config.facilitator_url).rstrip("/")
            accepted_data = payment_data.get("accepted")
            if isinstance(accepted_data, dict):
                req = req_cls.model_validate(accepted_data)
            else:
                amount_atomic = int(payment_data.get("amount_atomic", required_atomic))
                token_name = _get_token_name(config.network)
                req = req_cls(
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

            payload_obj = payload_cls.model_validate(payload_dict)

            auth_provider = (
                auth_provider_cls(config.cdp_api_key_id, config.cdp_api_key_secret)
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
            "payload": (
                payment_data.get("payload")
                if isinstance(payment_data.get("payload"), dict)
                else {
                    "authorization": payment_data.get("authorization", {}),
                    "signature": payment_data.get("signature", ""),
                }
            ),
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
            auth_provider = auth_provider_cls(config.cdp_api_key_id, config.cdp_api_key_secret)
            auth_hdrs = auth_provider.get_auth_headers()
            settle_hdrs = auth_hdrs.settle if hasattr(auth_hdrs, "settle") else auth_hdrs.get("settle", {})
            headers.update(settle_hdrs)

        try:
            if self.client is not None:
                resp = await self.client.post(
                    url, json=payload, headers=headers if headers else None, timeout=self.timeout
                )
            else:
                async with httpx_mod.AsyncClient(timeout=self.timeout) as client:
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
