"""
Shared x402 SDK imports and facade-aware symbol resolution helpers.
Ensures monkeypatches applied to ``web3_systemic_agent.x402_payment``,
``src.x402_payment``, or ``x402_payment`` propagate transparently into
``web3_systemic_agent.payments`` submodules.
"""

import logging
import os
import sys
from typing import Any

import httpx

_CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
_PKG_DIR = os.path.abspath(os.path.join(_CURRENT_DIR, ".."))
_SRC_DIR = os.path.abspath(os.path.join(_PKG_DIR, ".."))
_ROOT_DIR = (
    os.path.abspath(os.path.join(_SRC_DIR, ".."))
    if os.path.basename(_SRC_DIR) == "src"
    else _SRC_DIR
)
for _p in (_ROOT_DIR, _SRC_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

logger = logging.getLogger(__name__)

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
    x402ClientSync = None  # type: ignore[misc, assignment]
    x402ResourceServerSync = None  # type: ignore[misc, assignment]
    ResourceConfig = None  # type: ignore[misc, assignment]
    FacilitatorConfig = None  # type: ignore[misc, assignment]
    PaymentRequirements = None  # type: ignore[misc, assignment]
    PaymentRequired = None  # type: ignore[misc, assignment]
    PaymentPayload = None  # type: ignore[misc, assignment]
    HTTPFacilitatorClientSync = None  # type: ignore[misc, assignment]
    HTTPFacilitatorConfig = None  # type: ignore[misc, assignment]
    AuthHeaders = None  # type: ignore[misc, assignment]
    ExactEvmClientScheme = None  # type: ignore[misc, assignment]
    ExactEvmServerScheme = None  # type: ignore[misc, assignment]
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

try:
    from web3_systemic_agent.schemas import (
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


def resolve_facade_symbol(name: str, default: Any) -> Any:
    """
    Resolves a symbol via ``web3_systemic_agent.x402_payment``, ``src.x402_payment``,
    or ``x402_payment`` when loaded in ``sys.modules`` and overridden
    (e.g. via ``monkeypatch`` or ``unittest.mock.patch``).
    """
    for mod_name in ("web3_systemic_agent.x402_payment", "src.x402_payment", "x402_payment"):
        mod = sys.modules.get(mod_name)
        if mod is not None and name in mod.__dict__:
            val = mod.__dict__[name]
            if val is not default:
                return val
    return default
