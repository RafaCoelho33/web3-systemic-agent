"""
Cohesive x402 Payment Gatekeeper Orchestration Helper.

Encapsulates the full x402 payment lifecycle once:
  parse header -> atomic replay reservation -> facilitator verify ->
  execute handler -> release reservation & return 503 on error (no charge) ->
  facilitator settle -> mark settled / record payment -> build PaymentReceipt & headers.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import inspect
import json
import logging
import traceback
from typing import Any, Awaitable, Callable, Dict, Optional, Union

from fastapi.responses import JSONResponse

from web3_systemic_agent.payments._sdk import PaymentReceipt
from web3_systemic_agent.payments.config import X402Config, usdc_to_atomic
from web3_systemic_agent.payments.eip3009 import build_402_response, parse_x402_header
from web3_systemic_agent.payments.facilitator import get_x402_facilitator

logger = logging.getLogger(__name__)

_DEFAULT_503_MESSAGE = "Execution failed due to upstream RPC or internal error. Payment was NOT settled."


@dataclass
class PaymentGateResult:
    """Structured outcome returned by ``PaymentGate.execute_paid_request``."""

    ok: bool
    status_code: int
    result: Any = None
    receipt: Optional[PaymentReceipt] = None
    response_headers: Dict[str, str] = field(default_factory=dict)
    error_response: Optional[JSONResponse] = None
    error_reason: Optional[str] = None
    error_body: Optional[Dict[str, Any]] = None


def apply_receipt_headers(response: Any, gate_result: PaymentGateResult) -> None:
    """Applies x402 settlement response headers onto a FastAPI ``Response`` object."""
    if response is None or not gate_result.response_headers:
        return
    for key, val in gate_result.response_headers.items():
        response.headers[key] = val


def _build_503_response(message: str = _DEFAULT_503_MESSAGE) -> tuple[JSONResponse, Dict[str, Any]]:
    body = {
        "error": "ServiceUnavailable",
        "message": message,
        "payment_settled": False,
    }
    return JSONResponse(status_code=503, content=body), body


async def _try_reserve_payment(
    storage: Any,
    payment_id: str,
    endpoint: str,
    amount_usdc: float,
    payer_address: str,
    network: str,
) -> tuple[bool, bool]:
    """
    Attempts atomic payment reservation via ``storage.reserve_payment``.
    Returns ``(allowed_to_proceed, used_atomic_reservation)``.
    Falls back to ``storage.is_payment_settled`` when mock storage lacks ``reserve_payment``.
    """
    if storage is None:
        return True, False

    reserve_fn = getattr(storage, "reserve_payment", None)
    if callable(reserve_fn):
        reserved = await reserve_fn(
            payment_id=payment_id,
            endpoint=endpoint,
            amount_usdc=round(amount_usdc, 6),
            payer_address=payer_address,
            network=network,
        )
        if isinstance(reserved, bool):
            return reserved, reserved

    is_settled_fn = getattr(storage, "is_payment_settled", None)
    if callable(is_settled_fn):
        already_settled = await is_settled_fn(payment_id)
        if isinstance(already_settled, bool) and already_settled:
            return False, False

    return True, False


async def _release_reservation_quietly(storage: Any, payment_id: str) -> None:
    if storage is None or not payment_id:
        return
    release_fn = getattr(storage, "release_payment_reservation", None)
    if callable(release_fn):
        try:
            await release_fn(payment_id)
        except Exception as exc:
            logger.debug("Failed releasing payment reservation %s: %s", payment_id, exc)


async def _log_error_quietly(
    storage: Any,
    *,
    stage: str,
    error_type: str,
    message: str,
    rule_id: Optional[str] = None,
    traceback_str: Optional[str] = None,
    context: Optional[Dict[str, Any]] = None,
) -> None:
    if storage is None:
        return
    log_fn = getattr(storage, "log_error", None)
    if not callable(log_fn):
        return
    try:
        kwargs: Dict[str, Any] = {
            "stage": stage,
            "error_type": error_type,
            "message": message,
        }
        if rule_id is not None:
            kwargs["rule_id"] = rule_id
        if traceback_str is not None:
            kwargs["traceback_str"] = traceback_str
        if context is not None:
            kwargs["context"] = context
        await log_fn(**kwargs)
    except Exception as exc:
        logger.debug("Failed writing storage error log: %s", exc)


async def _finalize_storage_settlement(
    storage: Any,
    receipt: PaymentReceipt,
    payment_id: str,
    used_atomic_reservation: bool,
    rule_id: Optional[str] = None,
    job_id: Optional[str] = None,
) -> None:
    if storage is None:
        return

    if used_atomic_reservation:
        mark_fn = getattr(storage, "mark_payment_settled", None)
        if callable(mark_fn):
            marked = await mark_fn(
                payment_id=payment_id,
                tx_hash=receipt.tx_hash,
                payer_address=receipt.payer_address,
                network=receipt.network,
            )
            if marked is True:
                return

    record_fn = getattr(storage, "record_payment", None)
    if callable(record_fn):
        kwargs: Dict[str, Any] = {}
        if rule_id is not None:
            kwargs["rule_id"] = rule_id
        if job_id is not None:
            kwargs["job_id"] = job_id
        await record_fn(receipt, **kwargs)


class PaymentGate:
    """
    Reusable x402 payment gatekeeper encapsulating header parsing, replay protection,
    verification, execution with no-charge-on-error rollback, settlement, and receipt generation.
    """

    def __init__(
        self,
        config: Optional[X402Config] = None,
        facilitator: Optional[Any] = None,
        storage: Optional[Any] = None,
    ) -> None:
        self.config = config or X402Config()
        self.facilitator = facilitator
        self.storage = storage

    def _402_failure(self, cfg: X402Config, endpoint: str, required_usdc: float, reason: str) -> PaymentGateResult:
        resp = build_402_response(cfg, endpoint, required_usdc, reason=reason)
        return PaymentGateResult(
            ok=False,
            status_code=402,
            error_response=resp,
            error_reason=reason,
        )

    def _503_failure(self, message: str = _DEFAULT_503_MESSAGE) -> PaymentGateResult:
        resp, body = _build_503_response(message)
        return PaymentGateResult(
            ok=False,
            status_code=503,
            error_response=resp,
            error_reason=message,
            error_body=body,
        )

    async def execute_paid_request(
        self,
        *,
        payment_header: Optional[str],
        endpoint: str,
        required_usdc: float,
        handler: Union[Callable[[], Awaitable[Any]], Awaitable[Any]],
        config: Optional[X402Config] = None,
        facilitator: Optional[Any] = None,
        storage: Optional[Any] = None,
        rule_id: Optional[str] = None,
        job_id: Optional[str] = None,
        is_result_error: Optional[Callable[[Any], Optional[str]]] = None,
        extra_payment_data: Optional[Dict[str, Any]] = None,
        error_context: Optional[Dict[str, Any]] = None,
    ) -> PaymentGateResult:
        cfg = config or self.config
        active_storage = storage if storage is not None else self.storage
        active_facilitator = facilitator or self.facilitator or get_x402_facilitator(cfg)
        required_atomic = usdc_to_atomic(required_usdc)

        if not payment_header:
            return self._402_failure(cfg, endpoint, required_usdc, "Payment Required")

        try:
            payment_data = parse_x402_header(payment_header, default_network=cfg.network)
        except ValueError as exc:
            return self._402_failure(cfg, endpoint, required_usdc, f"Malformed payment header: {exc}")

        payment_data["endpoint"] = endpoint
        if extra_payment_data:
            for k, v in extra_payment_data.items():
                payment_data.setdefault(k, v)

        payment_id = payment_data["payment_id"]
        effective_network = payment_data.get("network") or cfg.network

        allowed, reserved_atomic = await _try_reserve_payment(
            active_storage,
            payment_id=payment_id,
            endpoint=endpoint,
            amount_usdc=required_usdc,
            payer_address=payment_data["payer_address"],
            network=effective_network,
        )
        if not allowed:
            return self._402_failure(cfg, endpoint, required_usdc, "Payment already settled (replay detected)")

        try:
            ver = await active_facilitator.verify(payment_data, required_atomic, cfg)
        except Exception as exc:
            if reserved_atomic:
                await _release_reservation_quietly(active_storage, payment_id)
            return self._402_failure(cfg, endpoint, required_usdc, f"Payment verification failed: {exc}")

        if not ver.valid:
            if reserved_atomic:
                await _release_reservation_quietly(active_storage, payment_id)
            return self._402_failure(cfg, endpoint, required_usdc, ver.reason or "Payment verification failed")

        err_ctx = error_context if error_context is not None else {"path": endpoint}

        try:
            maybe_coro = handler() if callable(handler) else handler
            result = await maybe_coro if inspect.isawaitable(maybe_coro) else maybe_coro
        except Exception as exc:
            logger.exception("Error executing paid handler for %s: %s", endpoint, exc)
            if reserved_atomic:
                await _release_reservation_quietly(active_storage, payment_id)
            await _log_error_quietly(
                active_storage,
                stage="api",
                error_type="ServiceUnavailableNoCharge",
                message=f"Execution error on {endpoint}: {exc}",
                rule_id=rule_id,
                traceback_str=traceback.format_exc(),
                context=err_ctx,
            )
            return self._503_failure()

        if is_result_error is not None:
            result_err = is_result_error(result)
            if result_err is not None:
                if reserved_atomic:
                    await _release_reservation_quietly(active_storage, payment_id)
                await _log_error_quietly(
                    active_storage,
                    stage="api",
                    error_type="ServiceUnavailableNoCharge",
                    message=f"Upstream execution error on {endpoint}: {result_err}",
                    rule_id=rule_id,
                    context=err_ctx,
                )
                return self._503_failure()

        try:
            settlement = await active_facilitator.settle(payment_data, required_atomic, cfg)
        except Exception as exc:
            if reserved_atomic:
                await _release_reservation_quietly(active_storage, payment_id)
            await _log_error_quietly(
                active_storage,
                stage="payment",
                error_type="SettlementError",
                message=str(exc),
                rule_id=rule_id,
                context=err_ctx,
            )
            return self._402_failure(cfg, endpoint, required_usdc, f"Payment settlement failed: {exc}")

        if not settlement.settled:
            if reserved_atomic:
                await _release_reservation_quietly(active_storage, payment_id)
            err_msg = settlement.error or "Payment settlement failed"
            await _log_error_quietly(
                active_storage,
                stage="payment",
                error_type="SettlementError",
                message=settlement.error or "Failed to settle",
                rule_id=rule_id,
                context=err_ctx,
            )
            return self._402_failure(cfg, endpoint, required_usdc, err_msg)

        logger.info(
            "TELEMETRY | event=x402_settled endpoint=%s amount_usdc=%s network=%s tx_hash=%s",
            endpoint,
            round(required_usdc, 6),
            effective_network,
            settlement.tx_hash or "none",
        )

        receipt = PaymentReceipt(
            payment_id=payment_id,
            payer_address=payment_data["payer_address"],
            pay_to_address=cfg.pay_to_address,
            amount_usdc=round(required_usdc, 6),
            amount_atomic=required_atomic,
            network=effective_network,
            asset=cfg.asset,
            tx_hash=settlement.tx_hash or "",
            endpoint=endpoint,
            settled_at=datetime.now(timezone.utc).isoformat(),
        )

        await _finalize_storage_settlement(
            active_storage,
            receipt=receipt,
            payment_id=payment_id,
            used_atomic_reservation=reserved_atomic,
            rule_id=rule_id,
            job_id=job_id,
        )

        receipt_summary = json.dumps(
            {
                "tx_hash": receipt.tx_hash,
                "payment_id": receipt.payment_id,
                "amount_usdc": receipt.amount_usdc,
            }
        )
        headers = {
            "X-PAYMENT-RESPONSE": receipt_summary,
            "PAYMENT-RESPONSE": receipt_summary,
        }

        return PaymentGateResult(
            ok=True,
            status_code=200,
            result=result,
            receipt=receipt,
            response_headers=headers,
        )


async def execute_paid_request(
    *,
    payment_header: Optional[str],
    config: X402Config,
    endpoint: str,
    required_usdc: float,
    handler: Union[Callable[[], Awaitable[Any]], Awaitable[Any]],
    facilitator: Optional[Any] = None,
    storage: Optional[Any] = None,
    rule_id: Optional[str] = None,
    job_id: Optional[str] = None,
    is_result_error: Optional[Callable[[Any], Optional[str]]] = None,
    extra_payment_data: Optional[Dict[str, Any]] = None,
    error_context: Optional[Dict[str, Any]] = None,
) -> PaymentGateResult:
    """Module-level convenience wrapper around ``PaymentGate.execute_paid_request``."""
    gate = PaymentGate(config=config, facilitator=facilitator, storage=storage)
    return await gate.execute_paid_request(
        payment_header=payment_header,
        endpoint=endpoint,
        required_usdc=required_usdc,
        handler=handler,
        rule_id=rule_id,
        job_id=job_id,
        is_result_error=is_result_error,
        extra_payment_data=extra_payment_data,
        error_context=error_context,
    )
