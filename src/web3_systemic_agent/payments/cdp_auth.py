"""
Coinbase Developer Platform (CDP) x402 Facilitator Authentication Provider.
"""

import base64
import json
import logging
import secrets
import time
from typing import Any, Dict

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

from web3_systemic_agent.payments._sdk import AuthHeaders, HAS_X402_SDK, resolve_facade_symbol

logger = logging.getLogger(__name__)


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
                        parsed.get("secret")
                        or parsed.get("privateKey")
                        or parsed.get("apiKeySecret")
                        or self.api_key_secret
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

            h_b64 = (
                base64.urlsafe_b64encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
                .rstrip(b"=")
                .decode("ascii")
            )
            p_b64 = (
                base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
                .rstrip(b"=")
                .decode("ascii")
            )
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
        has_sdk = resolve_facade_symbol("HAS_X402_SDK", HAS_X402_SDK)
        auth_headers_cls = resolve_facade_symbol("AuthHeaders", AuthHeaders)

        if has_sdk and auth_headers_cls is not None:
            return auth_headers_cls(
                verify=headers_dict["verify"],
                settle=headers_dict["settle"],
                supported=headers_dict["supported"],
                bazaar=headers_dict["bazaar"],
            )
        return headers_dict
