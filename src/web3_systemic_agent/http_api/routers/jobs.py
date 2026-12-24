"""
Asynchronous background job enqueue and status polling routes.
"""

from datetime import datetime, timezone
import json
import logging
import traceback
from typing import Optional

from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from web3_systemic_agent.http_api.helpers import _extract_payment_header, _log_x402_settled
from web3_systemic_agent.http_api.schemas import EnqueueJobResponse, JobStatusResponse

try:
    from web3_systemic_agent.schemas import ConditionRulePayload, PaymentReceipt
    from web3_systemic_agent.storage import AgentStorage
    from web3_systemic_agent.task_worker import AgentWorkerPool
    from web3_systemic_agent.x402_payment import (
        MockX402Facilitator,
        X402Config,
        build_402_response,
        parse_x402_header,
        usdc_to_atomic,
    )
except ImportError:
    from schemas import ConditionRulePayload, PaymentReceipt
    from storage import AgentStorage
    from task_worker import AgentWorkerPool
    from x402_payment import (
        MockX402Facilitator,
        X402Config,
        build_402_response,
        parse_x402_header,
        usdc_to_atomic,
    )

logger = logging.getLogger(__name__)
router = APIRouter()


@router.post(
    "/rules/enqueue",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=EnqueueJobResponse,
    response_model_exclude_none=True,
    tags=["Asynchronous Tasks"],
)
async def enqueue_rule(
    payload: ConditionRulePayload,
    request: Request,
    response: Response,
):
    """
    Enqueues a rule for background evaluation by the AgentWorkerPool.
    Preserves Phase 0 settle-before-enqueue ordering so no worker runs without settled payment.
    """
    pool: Optional[AgentWorkerPool] = getattr(request.app.state, "worker_pool", None)
    x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
    storage_inst: Optional[AgentStorage] = getattr(request.app.state, "storage", None)

    if not x402_cfg.enabled:
        job_id = pool.enqueue(payload)
        return {"job_id": job_id, "status": "QUEUED"}

    required_usdc = x402_cfg.price_per_eval_usdc
    required_atomic = usdc_to_atomic(required_usdc)

    payment_header = _extract_payment_header(request)
    if not payment_header:
        return build_402_response(x402_cfg, request.url.path, required_usdc)

    try:
        payment_data = parse_x402_header(payment_header, default_network=x402_cfg.network)
    except ValueError as exc:
        return build_402_response(
            x402_cfg,
            request.url.path,
            required_usdc,
            reason=f"Malformed payment header: {exc}",
        )

    payment_data["endpoint"] = request.url.path

    payment_id = payment_data["payment_id"]
    if storage_inst and await storage_inst.is_payment_settled(payment_id):
        return build_402_response(
            x402_cfg,
            request.url.path,
            required_usdc,
            reason="Payment already settled (replay detected)",
        )

    facilitator = getattr(request.app.state, "facilitator", None) or MockX402Facilitator()
    ver = await facilitator.verify(payment_data, required_atomic, x402_cfg)
    if not ver.valid:
        return build_402_response(
            x402_cfg,
            request.url.path,
            required_usdc,
            reason=ver.reason or "Payment verification failed",
        )

    if pool is None:
        if storage_inst is not None:
            await storage_inst.log_error(
                stage="api",
                error_type="ServiceUnavailableNoCharge",
                message="Worker pool unavailable; payment was NOT settled.",
                rule_id=payload.rule_id,
                context={"path": str(request.url.path)},
            )
        return JSONResponse(
            status_code=503,
            content={
                "error": "ServiceUnavailable",
                "message": "Worker pool unavailable. Payment was NOT settled.",
                "payment_settled": False,
            },
        )

    # Settle BEFORE enqueuing so no worker runs without settled payment
    settlement = await facilitator.settle(payment_data, required_atomic, x402_cfg)
    if not settlement.settled:
        if storage_inst is not None:
            await storage_inst.log_error(
                stage="payment",
                error_type="SettlementError",
                message=settlement.error or "Failed to settle",
                rule_id=payload.rule_id,
                context={"path": str(request.url.path)},
            )
        return build_402_response(
            x402_cfg,
            request.url.path,
            required_usdc,
            reason=settlement.error or "Payment settlement failed",
        )

    _log_x402_settled(
        request.url.path,
        required_usdc,
        settlement.tx_hash,
        payment_data.get("network") or x402_cfg.network,
    )

    try:
        job_id = pool.enqueue(payload)
    except Exception as exc:
        logger.exception(f"Error enqueuing rule '{payload.rule_id}' after settlement: {exc}")
        if storage_inst is not None:
            await storage_inst.log_error(
                stage="api",
                error_type="EnqueueErrorPostSettlement",
                message=f"Enqueue error after payment settlement: {str(exc)}",
                rule_id=payload.rule_id,
                traceback_str=traceback.format_exc(),
                context={"path": str(request.url.path)},
            )
        return JSONResponse(
            status_code=503,
            content={
                "error": "ServiceUnavailable",
                "message": "Failed to enqueue rule after settlement.",
                "payment_settled": True,
            },
        )

    receipt = PaymentReceipt(
        payment_id=payment_data["payment_id"],
        payer_address=payment_data["payer_address"],
        pay_to_address=x402_cfg.pay_to_address,
        amount_usdc=round(required_usdc, 6),
        amount_atomic=required_atomic,
        network=payment_data.get("network") or x402_cfg.network,
        asset=x402_cfg.asset,
        tx_hash=settlement.tx_hash or "",
        endpoint=request.url.path,
        settled_at=datetime.now(timezone.utc).isoformat(),
    )

    if storage_inst is not None:
        await storage_inst.record_payment(receipt, rule_id=payload.rule_id, job_id=job_id)

    receipt_summary = json.dumps({
        "tx_hash": receipt.tx_hash,
        "payment_id": receipt.payment_id,
        "amount_usdc": receipt.amount_usdc,
    })
    response.headers["X-PAYMENT-RESPONSE"] = receipt_summary
    response.headers["PAYMENT-RESPONSE"] = receipt_summary

    return {
        "job_id": job_id,
        "status": "QUEUED",
        "payment": receipt.model_dump(),
    }


@router.get("/jobs/{job_id}", response_model=JobStatusResponse, tags=["Asynchronous Tasks"])
async def get_job_status(job_id: str, request: Request):
    """Retrieves the status, result, or error of an asynchronous evaluation job."""
    pool: AgentWorkerPool = request.app.state.worker_pool
    job = pool.get_job(job_id)
    if job is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Job not found",
        )
    return {
        "job_id": job.job_id,
        "status": job.status.value if hasattr(job.status, "value") else str(job.status),
        "result": job.result,
        "error": job.error,
        "created_at": job.created_at,
        "updated_at": job.updated_at,
    }
