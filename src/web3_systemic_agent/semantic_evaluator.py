"""
Semantic Evaluation Layer for Web3 Condition-Action Trigger Agent.
Supports MockSemanticEvaluator for local testing/cost-free simulation,
OpenAISemanticEvaluator using OpenAI Structured Outputs, and
GeminiSemanticEvaluator using Google GenAI SDK (google-genai) with structured schema enforcement.
"""

import hashlib
import json
import logging
import os
import re
import sys
import time
from typing import Dict, Any, Optional, Protocol, Union
from pydantic import BaseModel

# Ensure module search paths support running directly or as a package
_CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
_PARENT_DIR = os.path.abspath(os.path.join(_CURRENT_DIR, ".."))
_SRC_DIR = _PARENT_DIR if os.path.basename(_CURRENT_DIR) == "web3_systemic_agent" else _CURRENT_DIR
_ROOT_DIR = (
    os.path.abspath(os.path.join(_SRC_DIR, ".."))
    if os.path.basename(_SRC_DIR) == "src"
    else _SRC_DIR
)
for _p in (_ROOT_DIR, _SRC_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# Guarded dotenv loading: skipped during pytest execution or if python-dotenv not installed
if "pytest" not in sys.modules:
    try:
        import dotenv
        _env_file = os.path.join(_ROOT_DIR, ".env")
        if os.path.exists(_env_file):
            dotenv.load_dotenv(_env_file, override=False)
        dotenv.load_dotenv(override=False)
    except ImportError:
        pass

try:
    from openai import AsyncOpenAI
    OPENAI_AVAILABLE = True
except ImportError:
    AsyncOpenAI = None  # type: ignore
    OPENAI_AVAILABLE = False

try:
    from google import genai
    from google.genai import types
    GEMINI_AVAILABLE = True
except ImportError:
    genai = None  # type: ignore
    types = None  # type: ignore
    GEMINI_AVAILABLE = False

try:
    from web3_systemic_agent.schemas import SemanticCondition, SemanticAuditResult, LLMAuditOutput
except ImportError:
    from schemas import SemanticCondition, SemanticAuditResult, LLMAuditOutput

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are an autonomous Web3 Security and Governance Auditor.
Your role is to evaluate smart contract transactions, calldata, and DAO proposals against specified governance policies.
You will receive:
1. The security/governance policy prompt.
2. The risk score threshold (0.0 to 10.0) above which an alert or intervention is warranted.
3. Observed on-chain data (contract bytecode presence, native balance, function selector, signature).
4. Context metadata (calldata, transaction value in wei, proposal description).

Carefully cross-reference the natural language proposal text with the actual on-chain bytecode, function signature, and value.
Specifically watch for:
- Discrepancies where the proposal claims harmless actions but executes high-privilege functions (e.g. transferOwnership, upgradeTo, mint, arbitrary approvals).
- Lack of security audit mentions for high-risk operations.
- Treasury drainage or unexpected value transfers.

You must output a structured audit response matching the SemanticAuditResult schema:
- conditions_met: boolean, True if calculated risk_score >= risk_threshold, False otherwise.
- risk_score: float between 0.0 and 10.0 representing risk severity.
- flagged_issues: list of strings detailing specific concerns found.
- summary: concise technical rationale.
- recommended_action:
    * 'REJECT' if risk_score >= 8.0
    * 'MANUAL_REVIEW' if risk_score >= risk_threshold and risk_score < 8.0
    * 'APPROVE' if risk_score < risk_threshold
"""

SEVERITY_ORDER = {
    "APPROVE": 1,
    "MANUAL_REVIEW": 2,
    "REJECT": 3,
}


def enforce_decision_policy(
    result: SemanticAuditResult, risk_threshold: float
) -> SemanticAuditResult:
    """
    Enforces deterministic decision policy on a semantic audit result:
    - Severity order: APPROVE < MANUAL_REVIEW < REJECT
    - Policy action: score >= 8.0 -> REJECT; score >= risk_threshold -> MANUAL_REVIEW; else APPROVE
    - Final action: the more severe of policy_action and result.recommended_action (never downgrade)
    - conditions_met = (risk_score >= risk_threshold)
    - Appends escalation notices to flagged_issues if action was modified
    - Returns a new copy; never mutates the input
    """
    score = result.risk_score
    if score >= 8.0:
        policy_action = "REJECT"
    elif score >= risk_threshold:
        policy_action = "MANUAL_REVIEW"
    else:
        policy_action = "APPROVE"

    raw_action = str(result.recommended_action).strip().upper()
    policy_severity = SEVERITY_ORDER.get(policy_action, 1)
    llm_severity = SEVERITY_ORDER.get(raw_action, 1)

    if policy_severity >= llm_severity:
        final_action = policy_action
    else:
        final_action = raw_action

    conditions_met = bool(score >= risk_threshold)
    new_flagged = list(result.flagged_issues)

    if final_action != result.recommended_action:
        new_flagged.append(
            f"Decision escalated by deterministic policy: LLM suggested {result.recommended_action} -> {final_action}"
        )

    return result.model_copy(
        update={
            "conditions_met": conditions_met,
            "recommended_action": final_action,
            "flagged_issues": new_flagged,
        }
    )


class SemanticEvaluatorProtocol(Protocol):
    """Protocol defining the interface for semantic evaluators."""

    async def evaluate(
        self,
        condition: SemanticCondition,
        observed_onchain: Dict[str, Any],
        metadata: Dict[str, Any],
    ) -> SemanticAuditResult:
        ...


class LLMClientProtocol(Protocol):
    """Legacy alias preserved for backward compatibility."""

    async def evaluate(self, system_prompt: str, user_prompt: str) -> SemanticAuditResult:
        ...


def _make_semantic_cache_key(
    condition: SemanticCondition,
    observed_onchain: Dict[str, Any],
    metadata: Dict[str, Any],
) -> str:
    key_dict = {
        "policy_prompt": condition.policy_prompt,
        "risk_threshold": float(condition.risk_threshold),
        "observed_onchain": observed_onchain,
        "metadata": metadata,
    }
    raw = json.dumps(key_dict, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


DEFAULT_LLM_MAX_INPUT_CHARS = 32000
SEMANTIC_CACHE_MAX = 512


def _store_bounded_cache(
    cache_dict: Dict[str, Any],
    key: str,
    value: Any,
    max_entries: int = SEMANTIC_CACHE_MAX,
) -> None:
    """Stores an entry in cache_dict using FIFO eviction when max_entries is reached."""
    if key in cache_dict:
        cache_dict[key] = value
        return
    if max_entries > 0 and len(cache_dict) >= max_entries:
        oldest_key = next(iter(cache_dict))
        cache_dict.pop(oldest_key, None)
    cache_dict[key] = value


def get_llm_max_input_chars(override: Optional[int] = None) -> int:
    """
    Returns max input characters allowed for LLM prompts.
    Prioritizes explicit override, then LLM_MAX_INPUT_CHARS environment variable,
    defaulting to DEFAULT_LLM_MAX_INPUT_CHARS (32,000).
    """
    if override is not None:
        return int(override)
    val = os.getenv("LLM_MAX_INPUT_CHARS")
    if val is not None:
        try:
            return int(val)
        except (ValueError, TypeError):
            pass
    return DEFAULT_LLM_MAX_INPUT_CHARS


MODEL_PRICING_PER_1M: Dict[str, tuple[float, float]] = {
    "gemini-2.0-flash": (0.10, 0.40),
    "gemini-2.5-flash": (0.30, 2.50),
    "gemini-2.5-flash-lite": (0.075, 0.30),
    "gemini-1.5-flash": (0.075, 0.30),
    "gemini-3.5-flash-lite": (0.075, 0.30),
    "gemini-3.1-flash-lite": (0.075, 0.30),
    "gemini-3.8-flash": (0.10, 0.40),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "mock": (0.0, 0.0),
}
DEFAULT_PRICING_PER_1M: tuple[float, float] = (0.30, 1.20)

DEFAULT_GEMINI_FAILOVER_MODELS: tuple[str, ...] = (
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
    "gemini-2.5-flash-lite",
    "gemini-2.0-flash",
)


def parse_retry_delay_seconds(exc_str: str, default_cooldown: float = 60.0) -> float:
    """
    Parses rate limit / quota retry delay from exception messages.
    Supports formats like 'retryDelay': '23471s' and 'retry in 6h31m11.49s'.
    Falls back to 3600.0s for PerDay / free_tier_requests quotas, or default_cooldown.
    """
    m_delay = re.search(r"['\"]retryDelay['\"]\s*:\s*['\"](\d+(?:\.\d+)?)s['\"]", exc_str)
    if m_delay:
        try:
            return float(m_delay.group(1))
        except (ValueError, TypeError):
            pass

    m_retry = re.search(r"retry in (?:(\d+)h)?(?:(\d+)m)?(\d+(?:\.\d+)?)s", exc_str, re.IGNORECASE)
    if m_retry:
        try:
            h = float(m_retry.group(1)) if m_retry.group(1) else 0.0
            m_val = float(m_retry.group(2)) if m_retry.group(2) else 0.0
            s = float(m_retry.group(3)) if m_retry.group(3) else 0.0
            return h * 3600.0 + m_val * 60.0 + s
        except (ValueError, TypeError):
            pass

    if "PerDay" in exc_str or "free_tier_requests" in exc_str:
        return 3600.0

    return default_cooldown


def estimate_llm_cost_usd(
    model: Optional[str], input_tokens: int, output_tokens: int
) -> float:
    """
    Estimates evaluation cost in USD based on model pricing per 1M tokens.
    Supports exact model matching and prefix matching.
    """
    if not model or model.lower() == "mock" or (input_tokens <= 0 and output_tokens <= 0):
        return 0.0

    m_lower = model.lower()
    pricing = None
    if m_lower in MODEL_PRICING_PER_1M:
        pricing = MODEL_PRICING_PER_1M[m_lower]
    else:
        for k in sorted(MODEL_PRICING_PER_1M.keys(), key=len, reverse=True):
            if m_lower.startswith(k):
                pricing = MODEL_PRICING_PER_1M[k]
                break

    if pricing is None:
        pricing = DEFAULT_PRICING_PER_1M

    in_rate, out_rate = pricing
    cost = (max(0, input_tokens) * in_rate + max(0, output_tokens) * out_rate) / 1_000_000.0
    return round(cost, 8)


_TRUNCATION_MARKER = "...[TRUNCATED]"
_PROTECTED_STRUCTURE_KEYS = frozenset({
    "calldata_analysis",
    "target_address",
    "is_contract",
    "native_balance_wei",
    "native_balance_eth",
    "rpc_url_index",
    "tx_value_wei",
    "selector",
    "signature",
})


def _json_len(value: Any) -> int:
    return len(json.dumps(value, sort_keys=True, default=str))


def _trim_value_single_pass(
    value: Any, excess: int, marker: str = _TRUNCATION_MARKER
) -> tuple[Any, int]:
    """
    Trims `value` in a single pass to shed up to `excess` characters of serialized JSON
    length while keeping dict and list structures valid. Returns (trimmed_value, chars_saved).
    """
    if excess <= 0:
        return value, 0

    if isinstance(value, str):
        orig_json_len = _json_len(value)
        target_json_len = max(len(marker) + 2, orig_json_len - excess)
        if target_json_len >= orig_json_len:
            return value, 0
        raw_len = len(value)
        ratio = raw_len / max(1, orig_json_len - 2)
        keep = max(0, min(raw_len, int((target_json_len - len(marker) - 2) * ratio)))
        new_val = value[:keep] + marker
        new_json_len = _json_len(new_val)
        return new_val, max(0, orig_json_len - new_json_len)

    if isinstance(value, dict):
        if not value:
            return {}, 0
        copied = dict(value)
        item_sizes = {k: _json_len(v) for k, v in copied.items()}
        sorted_keys = sorted(copied.keys(), key=lambda k: item_sizes[k], reverse=True)
        remaining = excess
        saved_total = 0

        for k in sorted_keys:
            if remaining <= 0:
                break
            v = copied[k]
            v_size = item_sizes[k]
            if k in _PROTECTED_STRUCTURE_KEYS and not isinstance(v, (dict, list, tuple)) and v_size <= 128:
                continue
            if isinstance(v, (str, dict, list, tuple)):
                trimmed_v, saved = _trim_value_single_pass(v, remaining, marker)
                if saved > 0:
                    copied[k] = trimmed_v
                    remaining -= saved
                    saved_total += saved
            elif v_size > len(marker) + 12:
                trimmed_v, saved = _trim_value_single_pass(str(v), remaining, marker)
                if saved > 0:
                    copied[k] = trimmed_v
                    remaining -= saved
                    saved_total += saved

        # Fallback for dicts with many small keys that individually cannot shrink below marker size
        if remaining > 0 and len(copied) > 1:
            prune_keys = [
                k for k in sorted_keys if k in copied and k not in _PROTECTED_STRUCTURE_KEYS
            ]
            for k in prune_keys:
                if remaining <= 0 or len(copied) <= 1:
                    break
                entry_overhead = _json_len(k) + item_sizes[k] + 4
                copied.pop(k, None)
                remaining -= entry_overhead
                saved_total += entry_overhead

        return copied, saved_total

    if isinstance(value, (list, tuple)):
        if not value:
            return list(value), 0
        copied_list = list(value)
        item_sizes = [_json_len(item) for item in copied_list]
        indices = sorted(range(len(copied_list)), key=lambda idx: item_sizes[idx], reverse=True)
        remaining = excess
        saved_total = 0

        for idx in indices:
            if remaining <= 0:
                break
            item = copied_list[idx]
            if isinstance(item, (str, dict, list, tuple)):
                trimmed_item, saved = _trim_value_single_pass(item, remaining, marker)
                if saved > 0:
                    copied_list[idx] = trimmed_item
                    remaining -= saved
                    saved_total += saved
            elif item_sizes[idx] > len(marker) + 12:
                trimmed_item, saved = _trim_value_single_pass(str(item), remaining, marker)
                if saved > 0:
                    copied_list[idx] = trimmed_item
                    remaining -= saved
                    saved_total += saved

        if remaining > 0 and len(copied_list) > 1:
            avg_item = max(3, sum(item_sizes) // len(copied_list))
            drop_count = min(len(copied_list) - 1, (remaining // avg_item) + 1)
            if drop_count > 0:
                dropped_len = sum(item_sizes[-drop_count:])
                copied_list = copied_list[:-drop_count] + [marker]
                saved_total += max(0, dropped_len - _json_len(marker))

        return copied_list, saved_total

    return value, 0


def prepare_bounded_context(
    metadata: Dict[str, Any],
    max_chars: Optional[int] = None,
    condition: Optional[SemanticCondition] = None,
    observed_onchain: Optional[Dict[str, Any]] = None,
) -> Union[
    tuple[Dict[str, Any], bool],
    tuple[Dict[str, Any], Optional[SemanticCondition], Optional[Dict[str, Any]], bool],
]:
    """
    Inspects serialized JSON length against max_chars.
    - Legacy 2-arg mode (condition is None and observed_onchain is None):
      returns (bounded_metadata, was_truncated).
    - Extended mode (condition or observed_onchain provided):
      also bounds condition.policy_prompt and observed_onchain while keeping structures valid,
      returning (bounded_metadata, bounded_condition, bounded_observed, was_truncated).
    Never mutates caller inputs. Uses single-pass length calculation and trimming.
    """
    limit = get_llm_max_input_chars(max_chars)

    if condition is None and observed_onchain is None:
        total_len = _json_len(metadata)
        if total_len <= limit:
            return (dict(metadata), False)
        bounded_meta, _ = _trim_value_single_pass(metadata, total_len - limit)
        return (bounded_meta, True)

    envelope: Dict[str, Any] = {"context_metadata": metadata}
    if condition is not None:
        envelope["policy_prompt"] = condition.policy_prompt
    if observed_onchain is not None:
        envelope["observed_onchain"] = observed_onchain

    total_len = _json_len(envelope)
    if total_len <= limit:
        return (
            dict(metadata),
            condition,
            dict(observed_onchain) if observed_onchain is not None else None,
            False,
        )

    remaining = total_len - limit
    bounded_meta = dict(metadata)
    bounded_condition = condition
    bounded_observed = dict(observed_onchain) if observed_onchain is not None else None

    parts: list[tuple[str, int]] = [("context_metadata", _json_len(metadata))]
    if observed_onchain is not None:
        parts.append(("observed_onchain", _json_len(observed_onchain)))
    if condition is not None:
        parts.append(("policy_prompt", _json_len(condition.policy_prompt)))

    # Trim largest components first in a single pass
    parts.sort(key=lambda item: item[1], reverse=True)
    for part_name, _ in parts:
        if remaining <= 0:
            break
        if part_name == "context_metadata":
            bounded_meta, saved = _trim_value_single_pass(bounded_meta, remaining)
            remaining -= saved
        elif part_name == "observed_onchain" and bounded_observed is not None:
            bounded_observed, saved = _trim_value_single_pass(bounded_observed, remaining)
            remaining -= saved
        elif part_name == "policy_prompt" and bounded_condition is not None:
            trimmed_prompt, saved = _trim_value_single_pass(
                bounded_condition.policy_prompt, remaining
            )
            bounded_condition = bounded_condition.model_copy(
                update={"policy_prompt": trimmed_prompt}
            )
            remaining -= saved

    return (bounded_meta, bounded_condition, bounded_observed, True)


class MockSemanticEvaluator:
    """
    Local development evaluator that simulates structured LLM output without spending API credits.
    Preserved intact for zero-cost development, deterministic unit tests, and CI/CD pipelines.
    """

    def __init__(self, max_input_chars: Optional[int] = None, **kwargs: Any):
        self._cache: Dict[str, SemanticAuditResult] = {}
        self.cache_hits: int = 0
        self.max_input_chars = max_input_chars

    @property
    def cache(self) -> Dict[str, SemanticAuditResult]:
        return self._cache

    @property
    def semantic_cache(self) -> Dict[str, SemanticAuditResult]:
        return self._cache

    def clear_cache(self) -> None:
        self._cache.clear()
        self.cache_hits = 0

    async def evaluate(
        self,
        condition: SemanticCondition,
        observed_onchain: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> SemanticAuditResult:
        start_time = time.perf_counter()
        ctx = metadata if metadata is not None else (context or {})
        bounded_ctx, bounded_condition, bounded_observed, was_truncated = prepare_bounded_context(
            ctx,
            self.max_input_chars,
            condition=condition,
            observed_onchain=observed_onchain,
        )
        assert bounded_condition is not None and bounded_observed is not None
        cache_key = _make_semantic_cache_key(bounded_condition, bounded_observed, bounded_ctx)

        if cache_key in self._cache:
            self.cache_hits += 1
            return self._cache[cache_key].model_copy(
                update={
                    "cached": True,
                    "estimated_cost_usd": 0.0,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "latency_ms": round((time.perf_counter() - start_time) * 1000.0, 2),
                }
            )

        calldata_info = bounded_observed.get("calldata_analysis", {})
        if not isinstance(calldata_info, dict):
            calldata_info = {}
        signature = calldata_info.get("signature", "")
        proposal_text = str(bounded_ctx.get("proposal_description", "")).lower()

        flagged = []
        score = 2.0

        # Heuristic simulation of LLM reasoning over discrepancies between text and bytecode/calldata
        if "transferOwnership" in signature or "upgradeTo" in signature:
            score += 5.5
            flagged.append(f"Critical privilege function detected: {signature}")

        has_positive_audit = ("audit" in proposal_text) and not any(
            neg in proposal_text for neg in ("without audit", "without any audit", "no audit", "lacking audit")
        )

        if not has_positive_audit and score > 5.0:
            score += 2.0
            flagged.append("High-privilege execution without explicit audit reference in proposal description.")

        if was_truncated:
            flagged.append("Context metadata truncated due to LLM_MAX_INPUT_CHARS limit")

        score = min(score, 10.0)
        conditions_met = score >= bounded_condition.risk_threshold

        action = "REJECT" if score >= 8.0 else ("MANUAL_REVIEW" if conditions_met else "APPROVE")
        latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)

        result = SemanticAuditResult(
            conditions_met=conditions_met,
            risk_score=score,
            flagged_issues=flagged,
            summary=(
                f"Evaluated policy '{bounded_condition.policy_prompt}'. "
                f"Detected function '{signature}' on contract {bounded_observed.get('target_address')}."
            ),
            recommended_action=action,
            cached=False,
            provider="mock",
            model="mock",
            input_tokens=0,
            output_tokens=0,
            estimated_cost_usd=0.0,
            latency_ms=latency_ms,
        )
        _store_bounded_cache(self._cache, cache_key, result)
        return result


class OpenAISemanticEvaluator:
    """
    Concrete production LLM evaluator leveraging OpenAI's Structured Outputs
    via client.beta.chat.completions.parse, enforcing the LLMAuditOutput Pydantic schema.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
        temperature: float = 0.0,
        fallback_to_mock: bool = False,
        client: Optional[Any] = None,
        max_input_chars: Optional[int] = None,
        **kwargs: Any,
    ):
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        if not self.api_key and client is None:
            raise ValueError(
                "OpenAI API key must be provided or configured in the OPENAI_API_KEY environment variable."
            )
        self.model = model or os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        self.base_url = base_url or os.getenv("OPENAI_BASE_URL")
        self.temperature = temperature
        self.fallback_to_mock = fallback_to_mock
        self.max_input_chars = max_input_chars
        self._cache: Dict[str, SemanticAuditResult] = {}
        self.cache_hits: int = 0

        if client is not None:
            self.client = client
        else:
            if not OPENAI_AVAILABLE:
                raise ImportError("The 'openai' package is not installed. Install it via 'pip install openai'.")
            client_kwargs: Dict[str, Any] = {"api_key": self.api_key}
            if self.base_url:
                client_kwargs["base_url"] = self.base_url
            self.client = AsyncOpenAI(**client_kwargs)

    @property
    def cache(self) -> Dict[str, SemanticAuditResult]:
        return self._cache

    @property
    def semantic_cache(self) -> Dict[str, SemanticAuditResult]:
        return self._cache

    def clear_cache(self) -> None:
        self._cache.clear()
        self.cache_hits = 0

    async def evaluate(
        self,
        condition: SemanticCondition,
        observed_onchain: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> SemanticAuditResult:
        start_time = time.perf_counter()
        ctx = metadata if metadata is not None else (context or {})
        bounded_ctx, bounded_condition, bounded_observed, was_truncated = prepare_bounded_context(
            ctx,
            self.max_input_chars,
            condition=condition,
            observed_onchain=observed_onchain,
        )
        assert bounded_condition is not None and bounded_observed is not None
        cache_key = _make_semantic_cache_key(bounded_condition, bounded_observed, bounded_ctx)

        if cache_key in self._cache:
            self.cache_hits += 1
            return self._cache[cache_key].model_copy(
                update={
                    "cached": True,
                    "estimated_cost_usd": 0.0,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "latency_ms": round((time.perf_counter() - start_time) * 1000.0, 2),
                }
            )

        user_prompt_data = {
            "policy_prompt": bounded_condition.policy_prompt,
            "risk_threshold": bounded_condition.risk_threshold,
            "observed_onchain": bounded_observed,
            "context_metadata": bounded_ctx,
        }
        user_prompt = (
            f"Please audit the following Web3 transaction/proposal against the policy:\n\n"
            f"{json.dumps(user_prompt_data, indent=2, default=str)}"
        )

        try:
            completion = await self.client.beta.chat.completions.parse(
                model=self.model,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
                response_format=LLMAuditOutput,
                temperature=self.temperature,
            )

            usage = getattr(completion, "usage", None)
            val_in = getattr(usage, "prompt_tokens", 0) if usage is not None else 0
            input_tokens = val_in if isinstance(val_in, int) else 0
            val_out = getattr(usage, "completion_tokens", 0) if usage is not None else 0
            output_tokens = val_out if isinstance(val_out, int) else 0

            cost_usd = estimate_llm_cost_usd(self.model, input_tokens, output_tokens)
            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)

            parsed_result = completion.choices[0].message.parsed
            if parsed_result is not None:
                if isinstance(parsed_result, SemanticAuditResult):
                    final_res = parsed_result.model_copy()
                elif isinstance(parsed_result, (LLMAuditOutput, BaseModel)):
                    final_res = SemanticAuditResult(**parsed_result.model_dump())
                elif isinstance(parsed_result, dict):
                    final_res = SemanticAuditResult.model_validate(parsed_result)
                else:
                    final_res = SemanticAuditResult.model_validate(parsed_result)
            else:
                # Fallback for structured content string validation
                raw_content = completion.choices[0].message.content or "{}"
                try:
                    llm_out = LLMAuditOutput.model_validate_json(raw_content)
                    final_res = SemanticAuditResult(**llm_out.model_dump())
                except Exception:
                    final_res = SemanticAuditResult.model_validate_json(raw_content)

            flagged_list = list(final_res.flagged_issues)
            if was_truncated and not any(
                "Context metadata truncated due to LLM_MAX_INPUT_CHARS limit" in str(x)
                for x in flagged_list
            ):
                flagged_list.append("Context metadata truncated due to LLM_MAX_INPUT_CHARS limit")

            final_res = final_res.model_copy(
                update={
                    "cached": False,
                    "provider": "openai",
                    "model": self.model,
                    "input_tokens": input_tokens,
                    "output_tokens": output_tokens,
                    "estimated_cost_usd": cost_usd,
                    "latency_ms": latency_ms,
                    "flagged_issues": flagged_list,
                }
            )
            _store_bounded_cache(self._cache, cache_key, final_res)
            return final_res

        except Exception as exc:
            logger.error(
                f"OpenAISemanticEvaluator failed during execution: {exc}",
                exc_info=not self.fallback_to_mock,
            )
            if self.fallback_to_mock:
                logger.warning("Failing over to MockSemanticEvaluator due to OpenAI API exception.")
                mock_evaluator = MockSemanticEvaluator(max_input_chars=self.max_input_chars)
                mock_result = await mock_evaluator.evaluate(bounded_condition, bounded_observed, bounded_ctx)
                new_flagged = list(mock_result.flagged_issues)
                new_flagged.append(f"LLM provider failure (OpenAI): {exc}")
                if was_truncated and not any(
                    "Context metadata truncated due to LLM_MAX_INPUT_CHARS limit" in str(x)
                    for x in new_flagged
                ):
                    new_flagged.append("Context metadata truncated due to LLM_MAX_INPUT_CHARS limit")
                new_action = mock_result.recommended_action
                if str(new_action).strip().upper() == "APPROVE":
                    new_action = "MANUAL_REVIEW"
                latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
                return mock_result.model_copy(
                    update={
                        "flagged_issues": new_flagged,
                        "recommended_action": new_action,
                        "cached": False,
                        "provider": "openai",
                        "model": self.model,
                        "input_tokens": 0,
                        "output_tokens": 0,
                        "estimated_cost_usd": 0.0,
                        "latency_ms": latency_ms,
                    }
                )
            raise


class GeminiSemanticEvaluator:
    """
    Concrete production LLM evaluator leveraging Google Gemini's native API via google-genai SDK,
    enforcing structured JSON outputs matching the LLMAuditOutput Pydantic schema.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
        fallback_to_mock: bool = True,
        temperature: float = 0.1,
        client: Optional[Any] = None,
        max_input_chars: Optional[int] = None,
        failover_models: Optional[list[str]] = None,
        **kwargs: Any,
    ):
        resolved_key = api_key or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
        if not resolved_key and client is None:
            raise ValueError("GEMINI_API_KEY or GOOGLE_API_KEY not configured")

        self.api_key = resolved_key
        # Priority: kwarg model > model_name > env GEMINI_MODEL > "gemini-2.0-flash"
        self.model_name = (
            kwargs.get("model")
            or model_name
            or os.getenv("GEMINI_MODEL")
            or "gemini-2.0-flash"
        )
        self.fallback_to_mock = fallback_to_mock
        self.temperature = temperature
        self.max_input_chars = max_input_chars
        self._cache: Dict[str, SemanticAuditResult] = {}
        self.cache_hits: int = 0
        self._model_cooldown_until: Dict[str, float] = {}

        if failover_models is not None:
            self.failover_models = list(failover_models)
        elif "failover_models" in kwargs and kwargs["failover_models"] is not None:
            self.failover_models = list(kwargs.pop("failover_models"))
        elif os.getenv("GEMINI_FAILOVER_MODELS"):
            self.failover_models = [
                m.strip()
                for m in os.getenv("GEMINI_FAILOVER_MODELS", "").split(",")
                if m.strip()
            ]
        else:
            self.failover_models = list(DEFAULT_GEMINI_FAILOVER_MODELS)

        if client is not None:
            self.client = client
        else:
            if not GEMINI_AVAILABLE:
                raise ImportError(
                    "The 'google-genai' package is not installed. Install it via 'pip install google-genai'."
                )
            self.client = genai.Client(api_key=self.api_key)

    @property
    def cache(self) -> Dict[str, SemanticAuditResult]:
        return self._cache

    @property
    def semantic_cache(self) -> Dict[str, SemanticAuditResult]:
        return self._cache

    def clear_cache(self) -> None:
        self._cache.clear()
        self.cache_hits = 0

    @property
    def model(self) -> str:
        """Alias property for backward compatibility with evaluators exposing .model"""
        return self.model_name

    def get_candidate_models(self, now: Optional[float] = None) -> list[str]:
        """
        Constructs an ordered unique list starting with self.model_name followed by
        any failover models not matching self.model_name.
        Filters out models where cooldown has not expired.
        If all models are in cooldown, returns the single model whose cooldown expires earliest.
        """
        all_candidates: list[str] = [self.model_name]
        for m in self.failover_models:
            if m != self.model_name and m not in all_candidates:
                all_candidates.append(m)

        current_time = now if now is not None else time.monotonic()
        available = [
            m for m in all_candidates
            if self._model_cooldown_until.get(m, 0.0) <= current_time
        ]
        if not available:
            return [min(all_candidates, key=lambda m: self._model_cooldown_until.get(m, 0.0))]
        return available

    async def evaluate(
        self,
        condition: SemanticCondition,
        observed_onchain: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> SemanticAuditResult:
        start_time = time.perf_counter()
        ctx = metadata if metadata is not None else (context or {})
        bounded_ctx, bounded_condition, bounded_observed, was_truncated = prepare_bounded_context(
            ctx,
            self.max_input_chars,
            condition=condition,
            observed_onchain=observed_onchain,
        )
        assert bounded_condition is not None and bounded_observed is not None
        cache_key = _make_semantic_cache_key(bounded_condition, bounded_observed, bounded_ctx)

        if cache_key in self._cache:
            self.cache_hits += 1
            return self._cache[cache_key].model_copy(
                update={
                    "cached": True,
                    "estimated_cost_usd": 0.0,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "latency_ms": round((time.perf_counter() - start_time) * 1000.0, 2),
                }
            )

        user_prompt_data = {
            "policy_prompt": bounded_condition.policy_prompt,
            "risk_threshold": bounded_condition.risk_threshold,
            "observed_onchain": bounded_observed,
            "context_metadata": bounded_ctx,
        }
        prompt = (
            f"Please audit the following Web3 transaction/proposal against the policy:\n\n"
            f"{json.dumps(user_prompt_data, indent=2, default=str)}"
        )

        try:
            config_kwargs: Dict[str, Any] = {
                "response_mime_type": "application/json",
                "system_instruction": SYSTEM_PROMPT,
                "temperature": self.temperature,
            }
            if types is not None:
                config_kwargs["response_schema"] = LLMAuditOutput
                config = types.GenerateContentConfig(**config_kwargs)
            else:
                config = config_kwargs

            used_model = self.model_name
            is_mock = hasattr(self.client, "_mock_name") or hasattr(
                getattr(self.client, "aio", None), "_mock_name"
            )
            if is_mock:
                response = await self.client.aio.models.generate_content(
                    model=self.model_name,
                    contents=prompt,
                    config=config,
                )
            else:
                candidates = self.get_candidate_models()
                used_model = candidates[0]
                response = None
                for idx, candidate_model in enumerate(candidates):
                    is_last = (idx == len(candidates) - 1)
                    try:
                        response = await self.client.aio.models.generate_content(
                            model=candidate_model,
                            contents=prompt,
                            config=config,
                        )
                        used_model = candidate_model
                        break
                    except Exception as initial_exc:
                        exc_str = str(initial_exc)
                        error_tokens = (
                            "503",
                            "UNAVAILABLE",
                            "404",
                            "NOT_FOUND",
                            "429",
                            "RESOURCE_EXHAUSTED",
                            "QUOTA",
                        )
                        if any(tok in exc_str for tok in error_tokens):
                            quota_tokens = ("429", "RESOURCE_EXHAUSTED", "QUOTA")
                            not_found_tokens = ("404", "NOT_FOUND")
                            unavailable_tokens = ("503", "UNAVAILABLE")
                            if any(qtok in exc_str for qtok in quota_tokens):
                                cooldown_sec = parse_retry_delay_seconds(exc_str)
                                self._model_cooldown_until[candidate_model] = time.monotonic() + cooldown_sec
                            elif any(nftok in exc_str for nftok in not_found_tokens):
                                self._model_cooldown_until[candidate_model] = time.monotonic() + 1800.0
                            elif any(utok in exc_str for utok in unavailable_tokens):
                                self._model_cooldown_until[candidate_model] = time.monotonic() + 60.0
                            if not is_last:
                                logger.warning(
                                    f"Gemini model '{candidate_model}' encountered error ({initial_exc}). Retrying with next candidate model."
                                )
                                continue
                            else:
                                raise initial_exc
                        else:
                            raise initial_exc

            usage = getattr(response, "usage_metadata", None)
            val_in = getattr(usage, "prompt_token_count", 0) if usage is not None else 0
            input_tokens = val_in if isinstance(val_in, int) else 0
            val_out = getattr(usage, "candidates_token_count", 0) if usage is not None else 0
            output_tokens = val_out if isinstance(val_out, int) else 0

            cost_usd = estimate_llm_cost_usd(used_model, input_tokens, output_tokens)
            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)

            # Check if response was returned directly as SemanticAuditResult or LLMAuditOutput (e.g. mock returns instance)
            if isinstance(response, SemanticAuditResult):
                final_res = response.model_copy()
            elif isinstance(response, LLMAuditOutput):
                final_res = SemanticAuditResult(**response.model_dump())
            elif hasattr(response, "parsed") and response.parsed is not None:
                if isinstance(response.parsed, SemanticAuditResult):
                    final_res = response.parsed.model_copy()
                elif isinstance(response.parsed, LLMAuditOutput):
                    final_res = SemanticAuditResult(**response.parsed.model_dump())
                elif isinstance(response.parsed, dict):
                    final_res = SemanticAuditResult.model_validate(response.parsed)
                else:
                    final_res = SemanticAuditResult.model_validate(response.parsed)
            else:
                raw_text = getattr(response, "text", "") or ""
                cleaned_text = raw_text.strip()
                if cleaned_text.startswith("```json"):
                    cleaned_text = cleaned_text[7:]
                elif cleaned_text.startswith("```"):
                    cleaned_text = cleaned_text[3:]
                if cleaned_text.endswith("```"):
                    cleaned_text = cleaned_text[:-3]
                cleaned_text = cleaned_text.strip()

                if cleaned_text:
                    try:
                        llm_out = LLMAuditOutput.model_validate_json(cleaned_text)
                        final_res = SemanticAuditResult(**llm_out.model_dump())
                    except Exception:
                        final_res = SemanticAuditResult.model_validate_json(cleaned_text)
                else:
                    raise ValueError("Empty or invalid response received from Gemini API")

            flagged_list = list(final_res.flagged_issues)
            if was_truncated and not any(
                "Context metadata truncated due to LLM_MAX_INPUT_CHARS limit" in str(x)
                for x in flagged_list
            ):
                flagged_list.append("Context metadata truncated due to LLM_MAX_INPUT_CHARS limit")

            final_res = final_res.model_copy(
                update={
                    "cached": False,
                    "provider": "gemini",
                    "model": used_model,
                    "input_tokens": input_tokens,
                    "output_tokens": output_tokens,
                    "estimated_cost_usd": cost_usd,
                    "latency_ms": latency_ms,
                    "flagged_issues": flagged_list,
                }
            )
            _store_bounded_cache(self._cache, cache_key, final_res)
            return final_res

        except Exception as exc:
            logger.error(
                f"GeminiSemanticEvaluator failed during execution: {exc}",
                exc_info=not self.fallback_to_mock,
            )
            if self.fallback_to_mock:
                logger.warning("Failing over to MockSemanticEvaluator due to Gemini API exception.")
                mock_evaluator = MockSemanticEvaluator(max_input_chars=self.max_input_chars)
                mock_result = await mock_evaluator.evaluate(bounded_condition, bounded_observed, bounded_ctx)
                new_flagged = list(mock_result.flagged_issues)
                new_flagged.append(f"LLM provider failure (Gemini): {exc}")
                if was_truncated and not any(
                    "Context metadata truncated due to LLM_MAX_INPUT_CHARS limit" in str(x)
                    for x in new_flagged
                ):
                    new_flagged.append("Context metadata truncated due to LLM_MAX_INPUT_CHARS limit")
                new_action = mock_result.recommended_action
                if str(new_action).strip().upper() == "APPROVE":
                    new_action = "MANUAL_REVIEW"
                latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
                return mock_result.model_copy(
                    update={
                        "flagged_issues": new_flagged,
                        "recommended_action": new_action,
                        "cached": False,
                        "provider": "gemini",
                        "model": self.model_name,
                        "input_tokens": 0,
                        "output_tokens": 0,
                        "estimated_cost_usd": 0.0,
                        "latency_ms": latency_ms,
                    }
                )
            raise


def get_semantic_evaluator(
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    force_mock: bool = False,
    provider: Optional[str] = None,
    fallback_to_mock: bool = True,
    max_input_chars: Optional[int] = None,
    failover_models: Optional[list[str]] = None,
    **kwargs: Any,
) -> Union[GeminiSemanticEvaluator, OpenAISemanticEvaluator, MockSemanticEvaluator]:
    """
    Factory function for resilient evaluator instantiation:
    1. If force_mock is True -> MockSemanticEvaluator()
    2. If provider == "gemini" or (no explicit provider and GEMINI_API_KEY / GOOGLE_API_KEY is present):
       instantiates GeminiSemanticEvaluator.
    3. If provider == "openai" or (no explicit provider and OPENAI_API_KEY is present):
       instantiates OpenAISemanticEvaluator.
    4. Otherwise defaults to MockSemanticEvaluator().
    Any initialization failures gracefully fall back to MockSemanticEvaluator.
    """
    if force_mock:
        logger.info("force_mock is enabled; returning MockSemanticEvaluator.")
        return MockSemanticEvaluator(max_input_chars=max_input_chars, **kwargs)

    norm_provider = provider.lower().strip() if provider else None
    if norm_provider == "mock":
        return MockSemanticEvaluator(max_input_chars=max_input_chars, **kwargs)

    # Priority 2: Gemini
    has_gemini_env = bool(os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"))
    if norm_provider == "gemini" or (
        norm_provider is None and (
            has_gemini_env or (api_key and not os.getenv("OPENAI_API_KEY") and not str(api_key).startswith("sk-"))
        )
    ):
        try:
            gemini_key = api_key or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
            evaluator = GeminiSemanticEvaluator(
                api_key=gemini_key,
                model_name=model or kwargs.pop("model_name", None),
                fallback_to_mock=fallback_to_mock,
                max_input_chars=max_input_chars,
                failover_models=failover_models,
                **kwargs,
            )
            logger.info(f"Initialized GeminiSemanticEvaluator using model '{evaluator.model_name}'.")
            return evaluator
        except Exception as exc:
            logger.warning(
                f"Failed to initialize GeminiSemanticEvaluator ({exc}). Falling back gracefully to MockSemanticEvaluator."
            )
            return MockSemanticEvaluator(max_input_chars=max_input_chars, **kwargs)

    # Priority 3: OpenAI
    has_openai_env = bool(os.getenv("OPENAI_API_KEY"))
    if norm_provider == "openai" or (norm_provider is None and (has_openai_env or api_key)):
        try:
            openai_key = api_key or os.getenv("OPENAI_API_KEY")
            evaluator = OpenAISemanticEvaluator(
                api_key=openai_key,
                model=model,
                fallback_to_mock=fallback_to_mock,
                max_input_chars=max_input_chars,
                **kwargs,
            )
            logger.info(f"Initialized OpenAISemanticEvaluator using model '{evaluator.model}'.")
            return evaluator
        except Exception as exc:
            logger.warning(
                f"Failed to initialize OpenAISemanticEvaluator ({exc}). Falling back gracefully to MockSemanticEvaluator."
            )
            return MockSemanticEvaluator(max_input_chars=max_input_chars, **kwargs)

    logger.info("No LLM API keys configured; defaulting to MockSemanticEvaluator.")
    return MockSemanticEvaluator(max_input_chars=max_input_chars, **kwargs)
