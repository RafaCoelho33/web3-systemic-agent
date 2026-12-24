"""
FastAPI application factory assembling lifespan, state, middlewares, exception handlers, and routers.
"""

import asyncio
from contextlib import asynccontextmanager
import inspect
import logging
import os
from typing import Any, Dict, Optional

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi

from web3_systemic_agent.http_api.background import _background_scanner_worker
from web3_systemic_agent.http_api.helpers import configure_runtime_logging, resolve_api_symbol
from web3_systemic_agent.http_api.middleware import register_exception_handlers, register_middlewares
from web3_systemic_agent.http_api.openapi import _enrich_openapi_schema
from web3_systemic_agent.http_api.routers import (
    audit_router,
    build_admin_router,
    discovery_router,
    jobs_router,
    mcp_router,
)

try:
    from web3_systemic_agent.chain_inspector import ChainInspector
    from web3_systemic_agent.engine import ConditionAgentEngine
    from web3_systemic_agent.mcp_server import Web3SystemicMCPServer
    from web3_systemic_agent.preflight_firewall import PreflightFirewall
    from web3_systemic_agent.settings import load_settings
    from web3_systemic_agent.source_resolver import ContractSourceResolver
    from web3_systemic_agent.storage import AgentStorage
    from web3_systemic_agent.task_worker import AgentWorkerPool
    from web3_systemic_agent.x402_payment import X402Config, get_x402_facilitator
except ImportError:
    from chain_inspector import ChainInspector
    from engine import ConditionAgentEngine
    from mcp_server import Web3SystemicMCPServer
    from preflight_firewall import PreflightFirewall
    from settings import load_settings
    from source_resolver import ContractSourceResolver
    from storage import AgentStorage
    from task_worker import AgentWorkerPool
    from x402_payment import X402Config, get_x402_facilitator

logger = logging.getLogger(__name__)


def create_app(
    engine: Optional[ConditionAgentEngine] = None,
    storage: Optional[AgentStorage] = None,
    x402_config: Optional[X402Config] = None,
    facilitator: Optional[Any] = None,
    rate_limit_per_minute: Optional[int] = None,
    public_evaluate_only: Optional[bool] = None,
    enable_background_scanner: Optional[bool] = None,
    contact_email: Optional[str] = None,
) -> FastAPI:
    """
    Creates and configures the FastAPI application instance.
    Allows injecting custom ConditionAgentEngine, AgentStorage, X402Config, and facilitator instances.
    """
    configure_runtime_logging()

    if public_evaluate_only is not None:
        effective_public_evaluate_only = bool(public_evaluate_only)
    else:
        effective_public_evaluate_only = load_settings().public_evaluate_only

    if enable_background_scanner is not None:
        effective_enable_scanner = bool(enable_background_scanner)
    else:
        env_scanner = os.getenv("ENABLE_BACKGROUND_SCANNER")
        if env_scanner is not None:
            effective_enable_scanner = env_scanner.strip().lower() in ("true", "1", "yes")
        else:
            effective_enable_scanner = bool(os.getenv("RENDER"))

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        configure_runtime_logging()
        if effective_enable_scanner:
            app_instance.state.scanner_active = True
            worker_fn = resolve_api_symbol("_background_scanner_worker", _background_scanner_worker)
            app_instance.state.scanner_task = asyncio.create_task(
                worker_fn(app_instance)
            )
        else:
            app_instance.state.scanner_active = False
            app_instance.state.scanner_task = None

        yield

        if hasattr(app_instance.state, "scanner_task") and app_instance.state.scanner_task:
            app_instance.state.scanner_task.cancel()
            try:
                await app_instance.state.scanner_task
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                logger.warning(f"Error during scanner task cancellation: {exc}")
            app_instance.state.scanner_active = False

        if hasattr(app_instance.state, "worker_pool") and app_instance.state.worker_pool:
            await app_instance.state.worker_pool.shutdown()

        try:
            inspector_cls = resolve_api_symbol("ChainInspector", ChainInspector)
            await inspector_cls.close_all_clients()
        except Exception as exc:
            logger.warning(f"Error closing ChainInspector clients: {exc}")

        try:
            facilitator_inst = getattr(app_instance.state, "facilitator", None)
            aclose_fn = getattr(facilitator_inst, "aclose", None) if facilitator_inst is not None else None
            if inspect.iscoroutinefunction(aclose_fn):
                await aclose_fn()
        except Exception as exc:
            logger.warning(f"Error closing x402 facilitator: {exc}")

    effective_contact_email = (
        contact_email
        if contact_email is not None
        else os.getenv("CONTACT_EMAIL", "")
    ).strip()
    openapi_contact: Dict[str, str] = {
        "name": "RafaCoelho33",
        "url": "https://github.com/RafaCoelho33/web3-systemic-agent",
    }
    if effective_contact_email:
        openapi_contact["email"] = effective_contact_email

    app = FastAPI(
        title="Web3 Condition-Action Trigger Agent",
        version="1.0.2",
        description=(
            "Autonomous Web3 Agent for deterministic on-chain gatekeeping "
            "and LLM-powered semantic governance/security auditing."
        ),
        contact=openapi_contact,
        lifespan=lifespan,
        docs_url=None if effective_public_evaluate_only else "/docs",
        redoc_url=None if effective_public_evaluate_only else "/redoc",
        openapi_url="/openapi.json",
    )

    active_engine = engine if engine is not None else ConditionAgentEngine()
    active_storage = storage or getattr(active_engine, "storage", None) or AgentStorage()
    active_x402_config = x402_config if x402_config is not None else X402Config()
    if active_x402_config.enabled:
        if x402_config is None or (
            active_x402_config.use_live_facilitator and facilitator is None
        ):
            active_x402_config.validate_payout_address()
    active_facilitator = facilitator if facilitator is not None else get_x402_facilitator(active_x402_config)

    app.state.engine = active_engine
    app.state.storage = active_storage
    app.state.worker_pool = AgentWorkerPool(
        engine=active_engine, num_workers=2, storage=active_storage
    )
    app.state.x402_config = active_x402_config
    app.state.facilitator = active_facilitator
    app.state.scanner_active = False
    app.state.scanner_task = None
    app.state.mcp_server = Web3SystemicMCPServer(
        engine=active_engine,
        x402_config=active_x402_config,
        facilitator=active_facilitator,
        storage=active_storage,
        remote_mode=False,
    )
    app.state.preflight_firewall = PreflightFirewall()
    app.state.source_resolver = ContractSourceResolver()

    register_middlewares(
        app,
        effective_public_evaluate_only=effective_public_evaluate_only,
        rate_limit_per_minute=rate_limit_per_minute,
    )
    register_exception_handlers(app)

    app.include_router(discovery_router)
    app.include_router(mcp_router)
    app.include_router(audit_router)
    app.include_router(jobs_router)
    app.include_router(build_admin_router(public_evaluate_only=effective_public_evaluate_only))

    def custom_openapi() -> Dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema
        openapi_schema = get_openapi(
            title=app.title,
            version=app.version,
            openapi_version=app.openapi_version,
            summary=app.summary,
            description=app.description,
            terms_of_service=app.terms_of_service,
            contact=app.contact,
            license_info=app.license_info,
            routes=app.routes,
            tags=app.openapi_tags,
            servers=app.servers,
            separate_input_output_schemas=app.separate_input_output_schemas,
        )
        _enrich_openapi_schema(
            openapi_schema=openapi_schema,
            app_instance=app,
            base_contact=openapi_contact,
            explicit_contact_email=contact_email,
        )
        app.openapi_schema = openapi_schema
        return app.openapi_schema

    app.openapi = custom_openapi

    return app
