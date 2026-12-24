"""
Administrative metrics, error logs, payments ledger, and governance audit routes.
"""

import os
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Request, Response, status

from web3_systemic_agent.http_api.helpers import _extract_payment_header

try:
    from web3_systemic_agent.engine import ConditionAgentEngine
    from web3_systemic_agent.governance_connector import (
        GovernanceAuditReport,
        GovernanceScanRequest,
        SnapshotGovernanceConnector,
    )
    from web3_systemic_agent.payments.gate import apply_receipt_headers, execute_paid_request
    from web3_systemic_agent.semantic_evaluator import MockSemanticEvaluator
    from web3_systemic_agent.storage import AgentStorage
    from web3_systemic_agent.x402_payment import (
        MockX402Facilitator,
        X402Config,
        build_402_response,
    )
except ImportError:
    from engine import ConditionAgentEngine
    from governance_connector import (
        GovernanceAuditReport,
        GovernanceScanRequest,
        SnapshotGovernanceConnector,
    )
    from payments.gate import apply_receipt_headers, execute_paid_request
    from semantic_evaluator import MockSemanticEvaluator
    from storage import AgentStorage
    from x402_payment import (
        MockX402Facilitator,
        X402Config,
        build_402_response,
    )


def build_admin_router(*, public_evaluate_only: bool) -> APIRouter:
    """Create the admin router with schema visibility matching public_evaluate_only."""
    router = APIRouter()
    include_schema = not public_evaluate_only

    @router.get("/metrics/summary", tags=["Monitoring"], include_in_schema=include_schema)
    async def get_metrics_summary(request: Request, target_price: float = 0.015):
        """Retrieves aggregated operational, token, cost, and error metrics from the ledger database."""
        storage_inst: Optional[AgentStorage] = getattr(request.app.state, "storage", None)
        if storage_inst is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Storage not configured on application state",
            )
        metrics = await storage_inst.get_summary_metrics(target_price_usd=target_price)
        metrics["background_scanner_active"] = bool(getattr(request.app.state, "scanner_active", False))
        return metrics

    @router.get("/logs/errors", tags=["Monitoring"], include_in_schema=include_schema)
    async def get_error_logs(request: Request, limit: int = 50, stage: Optional[str] = None):
        """Retrieves recent operational and execution errors recorded in the ledger database."""
        storage_inst: Optional[AgentStorage] = getattr(request.app.state, "storage", None)
        if storage_inst is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Storage not configured on application state",
            )
        return await storage_inst.get_errors(limit=limit, stage=stage)

    @router.get("/payments", tags=["Payment Diagnostics"], include_in_schema=include_schema)
    async def get_payments(request: Request, limit: int = 50, payer_address: Optional[str] = None):
        """Retrieves recent settled payments recorded in the operational ledger."""
        storage_inst: Optional[AgentStorage] = getattr(request.app.state, "storage", None)
        if storage_inst is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Storage not configured on application state",
            )
        return await storage_inst.get_payments(limit=limit, payer_address=payer_address)

    @router.post(
        "/governance/audit-proposals",
        response_model=List[GovernanceAuditReport],
        tags=["Governance"],
        summary="Audit recent DAO governance proposals via Snapshot GraphQL or curated dataset",
        include_in_schema=include_schema,
    )
    async def audit_governance_proposals(
        request: Request,
        response: Response,
        req: Optional[GovernanceScanRequest] = None,
    ):
        """
        Audits recent DAO governance proposals for security risks, privilege escalations,
        and discrepancies using Snapshot or curated proposals.
        """
        scan_req = req or GovernanceScanRequest()
        connector = SnapshotGovernanceConnector(default_chain_id=scan_req.chain_id)
        x402_cfg: X402Config = getattr(request.app.state, "x402_config", None) or X402Config()
        storage_inst: Optional[AgentStorage] = getattr(request.app.state, "storage", None)

        if not x402_cfg.enabled:
            return await connector.audit_proposals(
                engine=request.app.state.engine,
                spaces=scan_req.spaces,
                limit=scan_req.limit,
            )

        payment_header = _extract_payment_header(request)
        if not payment_header:
            if os.getenv("X402_GATE_GOVERNANCE", "false").strip().lower() in ("true", "1", "yes"):
                return build_402_response(
                    x402_cfg,
                    request.url.path,
                    x402_cfg.price_per_eval_usdc * scan_req.limit,
                )
            active_engine = getattr(request.app.state, "engine", None)
            safe_free_engine = ConditionAgentEngine(
                rpc_url=getattr(active_engine, "rpc_url", None) if active_engine else None,
                semantic_evaluator=MockSemanticEvaluator(),
                storage=storage_inst,
            )
            return await connector.audit_proposals(
                engine=safe_free_engine,
                spaces=scan_req.spaces,
                limit=scan_req.limit,
            )

        facilitator = getattr(request.app.state, "facilitator", None) or MockX402Facilitator()
        gate_res = await execute_paid_request(
            payment_header=payment_header,
            config=x402_cfg,
            endpoint=request.url.path,
            required_usdc=x402_cfg.price_per_eval_usdc,
            handler=lambda: connector.audit_proposals(
                engine=request.app.state.engine,
                spaces=scan_req.spaces,
                limit=scan_req.limit,
            ),
            facilitator=facilitator,
            storage=storage_inst,
            error_context={"path": str(request.url.path)},
        )
        if not gate_res.ok:
            return gate_res.error_response

        apply_receipt_headers(response, gate_res)
        return gate_res.result

    return router
