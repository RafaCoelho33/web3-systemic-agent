"""
HTTP middleware stack and standardized exception handlers for the FastAPI app.
"""

import json
import logging
import os
import time
import traceback
from typing import Optional

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from web3_systemic_agent.http_api.helpers import (
    _ADMIN_PROTECTED_PATHS,
    _extract_payment_header,
    _is_valid_admin_key,
    get_batch_max_items,
)
from web3_systemic_agent.http_api.static_docs import _PAID_X402_PATHS, _STATIC_DISCOVERY_EXEMPT_PATHS

try:
    from web3_systemic_agent.settings import load_settings
    from web3_systemic_agent.storage import AgentStorage
    from web3_systemic_agent.x402_payment import X402Config, build_402_response
except ImportError:
    from settings import load_settings
    from storage import AgentStorage
    from x402_payment import X402Config, build_402_response

logger = logging.getLogger(__name__)


def register_middlewares(
    app: FastAPI,
    *,
    effective_public_evaluate_only: bool,
    rate_limit_per_minute: Optional[int] = None,
) -> None:
    """
    Register the full middleware stack on ``app`` in Starlette LIFO order
    (innermost first -> outermost last).
    """
    # 1. Innermost: Intercept paid endpoints for Coinbase CDP Crawler & x402 Bazaar compliance
    @app.middleware("http")
    async def x402_evaluate_interceptor(request: Request, call_next):
        clean_path = request.url.path.rstrip("/")
        if clean_path in _PAID_X402_PATHS and request.method in ("GET", "POST"):
            x402_cfg: X402Config = getattr(app.state, "x402_config", None) or X402Config()
            if x402_cfg.enabled and not _extract_payment_header(request):
                if clean_path == "/rules/enqueue":
                    return build_402_response(
                        x402_cfg,
                        request.url.path,
                        x402_cfg.price_per_eval_usdc,
                    )
                if clean_path == "/rules/evaluate-batch":
                    if request.method == "GET":
                        return build_402_response(
                            x402_cfg,
                            request.url.path,
                            x402_cfg.price_per_eval_usdc,
                        )
                    raw_body = await request.body()
                    parsed = None
                    if raw_body:
                        try:
                            parsed = json.loads(raw_body)
                        except Exception:
                            parsed = None
                    if isinstance(parsed, list):
                        if len(parsed) == 0:
                            return await call_next(request)
                        batch_count = min(len(parsed), get_batch_max_items())
                        req_price = round(x402_cfg.price_per_eval_usdc * batch_count, 6)
                        return build_402_response(
                            x402_cfg,
                            request.url.path,
                            req_price,
                        )
                    return build_402_response(
                        x402_cfg,
                        request.url.path,
                        x402_cfg.price_per_eval_usdc,
                    )

                if clean_path == "/preflight":
                    req_price = x402_cfg.price_per_preflight_usdc
                elif clean_path == "/audit/deep":
                    req_price = x402_cfg.price_per_deep_audit_usdc
                elif clean_path == "/token/check":
                    req_price = x402_cfg.price_per_token_check_usdc
                else:
                    req_price = x402_cfg.price_per_eval_usdc
                return build_402_response(
                    x402_cfg,
                    request.url.path,
                    req_price,
                )
        return await call_next(request)

    # 2. Public Evaluate-Only Lockdown Mode or Admin Key Auth
    app.state.public_evaluate_only = effective_public_evaluate_only

    if effective_public_evaluate_only:
        @app.middleware("http")
        async def public_evaluate_only_middleware(request: Request, call_next):
            if _is_valid_admin_key(request):
                return await call_next(request)

            allowed_paths = {
                "/",
                "/openapi.json",
                "/favicon.ico",
                "/favicon.svg",
                "/icon.svg",
                "/health",
                "/evaluate",
                "/audit",
                "/preflight",
                "/audit/deep",
                "/token/check",
                "/feed/recent",
                "/rules/evaluate-batch",
                "/rules/validate",
                "/rules/enqueue",
                "/mcp",
                "/robots.txt",
                "/llms.txt",
                "/llms-full.txt",
                "/mcp/server-card",
                "/mcp/server-card.json",
                "/security.txt",
            }
            clean_path = request.url.path.rstrip("/") or "/"
            if (
                clean_path in allowed_paths
                or clean_path.startswith("/jobs/")
                or clean_path.startswith("/report/")
                or clean_path.startswith("/.well-known/")
                or clean_path.startswith("/mcp/.well-known/")
            ):
                return await call_next(request)

            return JSONResponse(
                status_code=403,
                content={
                    "error": "Forbidden",
                    "message": "Public access is restricted to evaluation endpoints only.",
                },
                headers={
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "no-referrer",
                },
            )
    else:
        @app.middleware("http")
        async def admin_endpoint_auth_middleware(request: Request, call_next):
            admin_key = os.getenv("ADMIN_API_KEY", "").strip()
            if admin_key:
                clean_path = request.url.path.rstrip("/") or "/"
                if clean_path in _ADMIN_PROTECTED_PATHS and not _is_valid_admin_key(request):
                    return JSONResponse(
                        status_code=403,
                        content={
                            "error": "Forbidden",
                            "message": "Valid X-Admin-Api-Key header is required for administrative endpoints.",
                        },
                        headers={
                            "X-Content-Type-Options": "nosniff",
                            "X-Frame-Options": "DENY",
                            "Referrer-Policy": "no-referrer",
                        },
                    )
            return await call_next(request)

    # 3. Per-IP Sliding-Window Rate Limiter
    default_rate_limit = load_settings().rate_limit_per_minute
    effective_rate_limit = (
        rate_limit_per_minute
        if rate_limit_per_minute is not None
        else default_rate_limit
    )

    app.state.rate_limit_buckets = {}

    if effective_rate_limit > 0:
        @app.middleware("http")
        async def rate_limit_middleware(request: Request, call_next):
            if rate_limit_per_minute is None:
                clean_rl_path = request.url.path.rstrip("/") or "/"
                if (
                    clean_rl_path in _STATIC_DISCOVERY_EXEMPT_PATHS
                    or clean_rl_path.startswith("/.well-known/")
                    or clean_rl_path.startswith("/mcp/.well-known/")
                ):
                    return await call_next(request)

                x402_cfg: X402Config = getattr(app.state, "x402_config", None) or X402Config()
                if (
                    clean_rl_path in _PAID_X402_PATHS
                    and x402_cfg.enabled
                    and not _extract_payment_header(request)
                ):
                    return await call_next(request)

            trust_proxy_headers = load_settings().trust_proxy_headers
            if trust_proxy_headers:
                client_ip = (
                    request.headers.get("cf-connecting-ip")
                    or (request.headers.get("x-forwarded-for", "").split(",")[0].strip())
                    or (request.client.host if request.client else "unknown")
                )
            else:
                client_ip = request.client.host if request.client else "unknown"
            if not client_ip:
                client_ip = request.client.host if request.client else "unknown"

            now = time.monotonic()
            buckets = app.state.rate_limit_buckets

            if len(buckets) > 5000:
                cutoff = now - 60.0
                expired_keys = [k for k, v in buckets.items() if not v or v[-1] < cutoff]
                for k in expired_keys:
                    buckets.pop(k, None)

            timestamps = [ts for ts in buckets.get(client_ip, []) if now - ts < 60.0]
            buckets[client_ip] = timestamps

            if len(timestamps) >= effective_rate_limit:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "TooManyRequests",
                        "message": f"Rate limit of {effective_rate_limit} requests per minute exceeded.",
                    },
                    headers={"Retry-After": "60"},
                )

            buckets[client_ip].append(now)
            return await call_next(request)

    # 4. Defensive HTTP Security Headers
    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    # 5. Outermost: CORS for B2B/Micro-SaaS integration
    raw_origins = os.getenv("CORS_ALLOW_ORIGINS", "*")
    origins = [o.strip() for o in raw_origins.split(",") if o.strip()]
    if not origins:
        origins = ["*"]
    allow_credentials = "*" not in origins

    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=allow_credentials,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-PAYMENT-REQUIRED", "X-PAYMENT-RESPONSE", "PAYMENT-RESPONSE", "Payment-Required"],
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Register standardized validation, HTTP, and sanitized 500 exception handlers."""

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        logger.warning(f"Request validation error on {request.url.path}: {exc.errors()}")
        storage_inst: Optional[AgentStorage] = getattr(app.state, "storage", None)
        if storage_inst is not None:
            try:
                await storage_inst.log_error(
                    stage="validation",
                    error_type="RequestValidationError",
                    message=str(exc.errors()),
                    context={"path": str(request.url.path), "method": str(request.method)},
                )
            except Exception:
                pass
        return JSONResponse(
            status_code=422,
            content=jsonable_encoder({
                "error": "RequestValidationError",
                "message": "The supplied request body failed schema validation.",
                "details": exc.errors(),
            }),
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        logger.warning(f"HTTPException on {request.url.path} [{exc.status_code}]: {exc.detail}")
        clean_path = request.url.path.rstrip("/") or "/"
        is_well_known_404 = (
            exc.status_code == 404
            and (clean_path.startswith("/.well-known/") or clean_path.startswith("/mcp/.well-known/"))
        )
        if exc.status_code >= 400 and not is_well_known_404:
            storage_inst: Optional[AgentStorage] = getattr(app.state, "storage", None)
            if storage_inst is not None:
                try:
                    await storage_inst.log_error(
                        stage="validation" if exc.status_code == 422 else "api",
                        error_type="HTTPException",
                        message=str(exc.detail),
                        context={
                            "path": str(request.url.path),
                            "method": str(request.method),
                            "status_code": exc.status_code,
                        },
                    )
                except Exception:
                    pass
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": "HTTPException",
                "message": exc.detail,
                "detail": exc.detail,
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception(f"Unhandled server error on {request.url.path}: {exc}")
        storage_inst: Optional[AgentStorage] = getattr(app.state, "storage", None)
        if storage_inst is not None:
            try:
                await storage_inst.log_error(
                    stage="api",
                    error_type=type(exc).__name__,
                    message=str(exc),
                    traceback_str=traceback.format_exc(),
                    context={"path": str(request.url.path), "method": str(request.method)},
                )
            except Exception:
                pass
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "InternalServerError",
                "message": "An unexpected server error occurred during request processing.",
                "detail": "Internal server error",
            },
        )
