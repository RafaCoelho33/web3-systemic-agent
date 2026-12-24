"""
HTTP API router submodules.
"""

from web3_systemic_agent.http_api.routers.admin import build_admin_router
from web3_systemic_agent.http_api.routers.audit import router as audit_router
from web3_systemic_agent.http_api.routers.discovery import router as discovery_router
from web3_systemic_agent.http_api.routers.jobs import router as jobs_router
from web3_systemic_agent.http_api.routers.mcp import router as mcp_router

__all__ = [
    "audit_router",
    "build_admin_router",
    "discovery_router",
    "jobs_router",
    "mcp_router",
]
