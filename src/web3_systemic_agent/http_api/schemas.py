"""
Pydantic response models for the HTTP API service layer.
"""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

try:
    from web3_systemic_agent.schemas import PaymentReceipt
except ImportError:
    from schemas import PaymentReceipt


class ServiceDiscoveryResponse(BaseModel):
    service: str = Field(default="Web3 Condition-Action Trigger Agent", description="Service identifier")
    version: str = Field(default="1.0.2", description="Application semantic version")
    status: str = Field(default="online", description="Operational status of the service")
    x402_enabled: bool = Field(default=False, description="Whether x402 payment gate is enabled")
    x402_network: Optional[str] = Field(default=None, description="Active x402 CAIP-2 network")
    price_per_eval_usdc: float = Field(default=0.015, description="Base price in USDC per evaluation")
    pay_to_address: Optional[str] = Field(default=None, description="Recipient EVM address for x402 micropayments")
    endpoints: Dict[str, str] = Field(..., description="Canonical API endpoint route registry")


class SimpleHealthResponse(BaseModel):
    status: str = Field(default="ok", description="Basic health status")


class HealthCheckResponse(BaseModel):
    status: str = Field(..., description="Overall health status: 'ok', 'degraded', or 'error'")
    version: str = Field(default="1.0.2", description="Application version")
    timestamp: str = Field(..., description="ISO 8601 UTC timestamp of inspection")
    rpc_status: Dict[int, bool] = Field(..., description="RPC connectivity per chain ID")
    semantic_provider: str = Field(..., description="Active semantic provider ('gemini', 'openai', or 'mock')")
    provider: str = Field(default="mock", description="Normalized provider identifier ('gemini', 'openai', or 'mock')")
    is_mock: bool = Field(..., description="Whether running a simulation/mock LLM")
    model: Optional[str] = Field(default=None, description="Active model name if using Gemini or OpenAI")
    x402_enabled: bool = Field(default=False, description="Whether x402 payment gate is enabled")
    x402_network: Optional[str] = Field(default=None, description="Active x402 CAIP-2 network")
    price_per_eval_usdc: float = Field(default=0.015, description="Base price in USDC per evaluation")


class ValidationDetail(BaseModel):
    rule_id: str
    chain_id: int
    target_address: str
    required_selectors: Optional[List[str]] = None
    calldata_selector: Optional[str] = None
    semantic_enabled: bool
    risk_threshold: float
    min_value_wei: int


class RuleValidationResponse(BaseModel):
    valid: bool = Field(..., description="True if payload is structurally and logically sound")
    message: str = Field(..., description="High-level validation summary")
    details: ValidationDetail = Field(..., description="Parsed rule attributes")
    warnings: List[str] = Field(default_factory=list, description="Non-fatal warnings or short-circuit hints")


class RecentFeedResponse(BaseModel):
    service: str = Field(..., description="Service identifier")
    count: int = Field(..., description="Number of returned feed items")
    items: List[Dict[str, Any]] = Field(default_factory=list, description="Recent contract and pool evaluations")


class ContractReportResponse(BaseModel):
    address: str
    chain_id: int
    chain_name: str
    evaluated: bool
    latest_decision: Optional[str] = None
    risk_score: Optional[float] = None
    verdict_badge: str
    bytecode_cached: bool
    bytecode_size_bytes: int
    selectors_count: int
    high_risk_signatures: List[str] = Field(default_factory=list)
    honeypot_analysis: Optional[Dict[str, Any]] = None
    rule_id: Optional[str] = None
    source: Optional[str] = None
    stage1_passed: Optional[bool] = None
    llm_invoked: Optional[bool] = None
    created_at: Optional[Any] = None
    report_url: str
    card_svg_url: str
    token_check_x402_url: str
    audit_x402_url: str
    deep_audit_x402_url: str


class MCPDiscoveryResponse(BaseModel):
    name: str
    version: str
    protocolVersion: str
    transport: str
    tools: List[Dict[str, Any]] = Field(default_factory=list)


class EnqueueJobResponse(BaseModel):
    job_id: str
    status: str
    payment: Optional[PaymentReceipt] = None


class JobStatusResponse(BaseModel):
    job_id: str
    status: str
    result: Optional[Any] = None
    error: Optional[str] = None
    created_at: Optional[Any] = None
    updated_at: Optional[Any] = None
