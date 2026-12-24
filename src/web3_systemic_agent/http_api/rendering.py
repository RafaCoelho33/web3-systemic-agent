"""
HTML landing page, public feed formatting, and shareable contract report / SVG card rendering helpers.
"""

import html
import inspect
import json
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Request

from web3_systemic_agent.http_api.helpers import _get_public_url, resolve_api_symbol

try:
    from scripts.block_contract_scanner import (
        extract_selectors_from_bytecode,
        is_high_risk_signature,
    )
except ImportError:
    try:
        from block_contract_scanner import (
            extract_selectors_from_bytecode,
            is_high_risk_signature,
        )
    except ImportError:
        extract_selectors_from_bytecode = None
        is_high_risk_signature = None

try:
    from scripts.dex_pool_monitor import analyze_bytecode_honeypot
except ImportError:
    try:
        from dex_pool_monitor import analyze_bytecode_honeypot
    except ImportError:
        analyze_bytecode_honeypot = None

try:
    from web3_systemic_agent.chain_inspector import ChainInspector
    from web3_systemic_agent.storage import AgentStorage
    from web3_systemic_agent.x402_payment import X402Config
except ImportError:
    from chain_inspector import ChainInspector
    from storage import AgentStorage
    from x402_payment import X402Config

_CHAIN_NAMES: Dict[int, str] = {
    1: "Ethereum Mainnet",
    8453: "Base Mainnet",
    84532: "Base Sepolia",
    42161: "Arbitrum One",
    10: "Optimism",
    137: "Polygon",
}


def _chain_display_name(chain_id: int) -> str:
    """Return human-readable EVM network name for a numeric chain ID."""
    return _CHAIN_NAMES.get(chain_id, f"EVM Chain {chain_id}")


def _short_address(address: str) -> str:
    """Shorten a 42-char EVM address to 0x1234...abcd format."""
    if len(address) >= 12:
        return f"{address[:6]}...{address[-4:]}"
    return address


def _wants_html_response(request: Request, format_param: Optional[str] = None) -> bool:
    """
    Determine whether to serve HTML via explicit ?format=html override or Accept header negotiation.
    Programmatic clients sending */* or application/json always receive JSON.
    """
    if format_param is not None:
        fmt = format_param.strip().lower()
        if fmt == "html":
            return True
        if fmt == "json":
            return False
    accept = request.headers.get("accept", "").lower()
    return ("text/html" in accept) and ("application/json" not in accept)


def _extract_target_address_from_row(row: Dict[str, Any]) -> Optional[str]:
    """Extract target EVM address from a stored evaluation row's request_json."""
    raw_req = row.get("request_json")
    if not raw_req:
        return None
    if isinstance(raw_req, str):
        try:
            req_data = json.loads(raw_req)
        except (ValueError, TypeError):
            return None
    elif isinstance(raw_req, dict):
        req_data = raw_req
    else:
        return None

    if not isinstance(req_data, dict):
        return None

    deterministic = req_data.get("deterministic")
    if isinstance(deterministic, dict) and deterministic.get("target_address"):
        return str(deterministic["target_address"])

    ctx_meta = req_data.get("context_metadata")
    if isinstance(ctx_meta, dict) and ctx_meta.get("contract_address"):
        return str(ctx_meta["contract_address"])

    for fallback_key in ("target_address", "contract_address", "token_address"):
        if req_data.get(fallback_key):
            return str(req_data[fallback_key])
    return None


def _build_feed_item(row: Dict[str, Any], public_url: str) -> Dict[str, Any]:
    """Normalize a storage evaluation row into a public /feed/recent item."""
    chain_id = row.get("chain_id")
    target_address = _extract_target_address_from_row(row)
    report_url = (
        f"{public_url}/report/{chain_id}/{target_address}"
        if (chain_id is not None and target_address)
        else None
    )
    token_check_url = (
        f"{public_url}/token/check?address={target_address}&chain_id={chain_id}"
        if (chain_id is not None and target_address)
        else None
    )
    stage1_val = row.get("stage1_passed")
    llm_val = row.get("llm_invoked")
    return {
        "rule_id": row.get("rule_id"),
        "chain_id": chain_id,
        "target_address": target_address,
        "source": row.get("source"),
        "stage1_passed": bool(stage1_val) if stage1_val is not None else None,
        "llm_invoked": bool(llm_val) if llm_val is not None else None,
        "decision": row.get("decision"),
        "risk_score": row.get("risk_score"),
        "created_at": row.get("created_at"),
        "report_url": report_url,
        "token_check_x402_url": token_check_url,
        "deep_audit_x402_url": f"{public_url}/audit/deep",
    }


def _resolve_report_badge(
    evaluated: bool,
    latest_decision: Optional[str],
    risk_score: Optional[float],
    honeypot_analysis: Optional[Dict[str, Any]],
) -> tuple:
    """Resolve verdict badge label, accent hex color, and tint background."""
    dec_upper = (latest_decision or "").strip().upper()
    is_hp = bool(honeypot_analysis and honeypot_analysis.get("is_honeypot"))
    if dec_upper == "REJECT" or (risk_score is not None and float(risk_score) >= 7.0) or is_hp:
        return ("HIGH RISK / REJECT", "#FF4D4F", "rgba(255,77,79,0.16)")
    if dec_upper in ("MANUAL_REVIEW", "CAUTION") or (risk_score is not None and float(risk_score) >= 4.0):
        return ("CAUTION / MANUAL_REVIEW", "#FAAD14", "rgba(250,173,20,0.16)")
    if evaluated or (risk_score is not None and float(risk_score) < 4.0):
        return ("VERIFIED / SAFE", "#00D26A", "rgba(0,210,106,0.16)")
    return ("UNSCANNED — READY FOR AUDIT", "#00D2FF", "rgba(0,210,255,0.16)")


async def _build_contract_report_context(
    app_instance: FastAPI,
    chain_id: int,
    checksum_addr: str,
) -> Dict[str, Any]:
    """Assemble contract security report context from storage feed history and ChainInspector cache."""
    public_url = _get_public_url()
    storage_inst: Optional[AgentStorage] = getattr(app_instance.state, "storage", None)

    latest_row: Optional[Dict[str, Any]] = None
    if storage_inst is not None:
        used_indexed_lookup = False
        latest_lookup = getattr(storage_inst, "get_latest_evaluation_for_address", None)
        if inspect.iscoroutinefunction(latest_lookup):
            try:
                candidate = await latest_lookup(chain_id, checksum_addr)
                if candidate is None or isinstance(candidate, dict):
                    latest_row = candidate
                    used_indexed_lookup = True
            except Exception:
                used_indexed_lookup = False

        if not used_indexed_lookup and hasattr(storage_inst, "get_recent_feed_evaluations"):
            rows = await storage_inst.get_recent_feed_evaluations(limit=50)
            target_lower = checksum_addr.lower()
            for row in rows:
                row_chain = row.get("chain_id")
                if row_chain is None or int(row_chain) != chain_id:
                    continue
                row_addr = _extract_target_address_from_row(row)
                if row_addr and row_addr.lower() == target_lower:
                    latest_row = row
                    break

    inspector_cls = resolve_api_symbol("ChainInspector", ChainInspector)
    bytecode_cache = getattr(inspector_cls, "_bytecode_cache", ChainInspector._bytecode_cache)
    cache_key = f"{chain_id}:{checksum_addr}"
    code_bytes = bytecode_cache.get(cache_key)
    if code_bytes is None:
        code_bytes = bytecode_cache.get(f"{chain_id}:{checksum_addr.lower()}")

    bytecode_cached = bool(code_bytes and code_bytes not in (b"", b"\x00"))
    bytecode_size_bytes = len(code_bytes) if bytecode_cached and code_bytes is not None else 0
    honeypot_analysis: Optional[Dict[str, Any]] = None
    selectors_count = 0
    high_risk_signatures: List[str] = []

    if bytecode_cached and code_bytes is not None:
        if analyze_bytecode_honeypot is not None:
            honeypot_analysis = analyze_bytecode_honeypot(code_bytes)
        if extract_selectors_from_bytecode is not None:
            extracted = extract_selectors_from_bytecode(code_bytes)
            selectors_count = len(extracted)
            if is_high_risk_signature is not None:
                high_risk_signatures = [
                    str(s.get("signature", ""))
                    for s in extracted
                    if is_high_risk_signature(str(s.get("signature", "")))
                ]

    evaluated = latest_row is not None
    latest_decision = latest_row.get("decision") if latest_row else None
    risk_score = latest_row.get("risk_score") if latest_row else None
    rule_id = latest_row.get("rule_id") if latest_row else None
    source = latest_row.get("source") if latest_row else None
    created_at = latest_row.get("created_at") if latest_row else None
    stage1_passed = (
        bool(latest_row["stage1_passed"])
        if latest_row and latest_row.get("stage1_passed") is not None
        else None
    )
    llm_invoked = (
        bool(latest_row["llm_invoked"])
        if latest_row and latest_row.get("llm_invoked") is not None
        else None
    )

    badge_label, badge_color, badge_bg = _resolve_report_badge(
        evaluated=evaluated,
        latest_decision=latest_decision,
        risk_score=risk_score,
        honeypot_analysis=honeypot_analysis,
    )

    return {
        "address": checksum_addr,
        "short_address": _short_address(checksum_addr),
        "chain_id": chain_id,
        "chain_name": _chain_display_name(chain_id),
        "evaluated": evaluated,
        "latest_decision": latest_decision,
        "risk_score": risk_score,
        "rule_id": rule_id,
        "source": source,
        "stage1_passed": stage1_passed,
        "llm_invoked": llm_invoked,
        "created_at": created_at,
        "bytecode_cached": bytecode_cached,
        "bytecode_size_bytes": bytecode_size_bytes,
        "selectors_count": selectors_count,
        "high_risk_signatures": high_risk_signatures,
        "honeypot_analysis": honeypot_analysis,
        "verdict_badge": badge_label,
        "badge_color": badge_color,
        "badge_bg": badge_bg,
        "report_url": f"{public_url}/report/{chain_id}/{checksum_addr}",
        "card_svg_url": f"{public_url}/report/{chain_id}/{checksum_addr}/card.svg",
        "token_check_x402_url": f"{public_url}/token/check?address={checksum_addr}&chain_id={chain_id}",
        "audit_x402_url": f"{public_url}/audit",
        "deep_audit_x402_url": f"{public_url}/audit/deep",
    }


def _build_report_svg(report_ctx: Dict[str, Any]) -> str:
    """Render a 1200x630 OpenGraph SVG security card for a contract report."""
    short_addr = html.escape(str(report_ctx["short_address"]), quote=True)
    full_addr = html.escape(str(report_ctx["address"]), quote=True)
    chain_id = int(report_ctx["chain_id"])
    chain_name = html.escape(str(report_ctx["chain_name"]), quote=True)
    badge_label = html.escape(str(report_ctx["verdict_badge"]), quote=True)
    badge_color = html.escape(str(report_ctx["badge_color"]), quote=True)
    badge_bg = html.escape(str(report_ctx["badge_bg"]), quote=True)

    risk_score = report_ctx.get("risk_score")
    score_text = f"{float(risk_score):.1f} / 10" if risk_score is not None else "Pending"
    decision_text = html.escape(str(report_ctx.get("latest_decision") or "UNSCANNED"), quote=True)
    cache_text = (
        f"Cached ({report_ctx.get('bytecode_size_bytes', 0)} bytes)"
        if report_ctx.get("bytecode_cached")
        else "On-Demand RPC"
    )
    cache_text_esc = html.escape(cache_text, quote=True)

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 630" width="1200" height="630">
  <defs>
    <linearGradient id="bgGrad" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#07090E" />
      <stop offset="100%" stop-color="#0E1422" />
    </linearGradient>
    <linearGradient id="brandGrad" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#0052FF" />
      <stop offset="100%" stop-color="#00D2FF" />
    </linearGradient>
  </defs>
  <rect width="1200" height="630" fill="url(#bgGrad)" />
  <rect x="36" y="36" width="1128" height="558" rx="24" fill="#0D111A" stroke="#1E293B" stroke-width="2" />
  <rect x="36" y="36" width="1128" height="6" rx="3" fill="url(#brandGrad)" />

  <g transform="translate(80, 82)">
    <path d="M24 0 L48 10 C48 34 30 50 24 55 C18 50 0 34 0 10 Z" fill="#0052FF" />
    <path d="M16 27 L22 33 L33 20" fill="none" stroke="#FFFFFF" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round" />
    <text x="66" y="25" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="26" font-weight="700" fill="#F8FAFC">Web3 Systemic Agent</text>
    <text x="66" y="50" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="16" fill="#94A3B8">Autonomous EVM Security Firewall • MCP Server • x402 Auditor</text>
  </g>

  <rect x="740" y="84" width="380" height="52" rx="26" fill="{badge_bg}" stroke="{badge_color}" stroke-width="2" />
  <text x="930" y="117" text-anchor="middle" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="19" font-weight="700" fill="{badge_color}">{badge_label}</text>

  <text x="80" y="210" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="18" font-weight="600" fill="#64748B">TARGET CONTRACT REPORT</text>
  <text x="80" y="268" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="48" font-weight="700" fill="#FFFFFF">{short_addr}</text>
  <text x="80" y="312" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="22" fill="#94A3B8">{full_addr}</text>

  <rect x="80" y="360" width="320" height="118" rx="14" fill="#131926" stroke="#1E293B" stroke-width="1.5" />
  <text x="104" y="396" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="15" fill="#64748B">NETWORK / CHAIN ID</text>
  <text x="104" y="432" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="24" font-weight="700" fill="#F8FAFC">{chain_name}</text>
  <text x="104" y="458" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="16" fill="#38BDF8">eip155:{chain_id}</text>

  <rect x="440" y="360" width="320" height="118" rx="14" fill="#131926" stroke="#1E293B" stroke-width="1.5" />
  <text x="464" y="396" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="15" fill="#64748B">VERDICT &amp; RISK SCORE</text>
  <text x="464" y="432" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="24" font-weight="700" fill="{badge_color}">{decision_text}</text>
  <text x="464" y="458" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="16" fill="#CBD5E1">Risk Score: {html.escape(score_text, quote=True)}</text>

  <rect x="800" y="360" width="320" height="118" rx="14" fill="#131926" stroke="#1E293B" stroke-width="1.5" />
  <text x="824" y="396" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="15" fill="#64748B">STATIC BYTECODE CACHE</text>
  <text x="824" y="432" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="22" font-weight="700" fill="#F8FAFC">{cache_text_esc}</text>
  <text x="824" y="458" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="16" fill="#94A3B8">Selectors: {int(report_ctx.get("selectors_count", 0))}</text>

  <line x1="80" y1="518" x2="1120" y2="518" stroke="#1E293B" stroke-width="1.5" />
  <text x="80" y="556" font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" font-size="18" font-weight="600" fill="#38BDF8">$0.005 Quick Check  •  $0.015 AI Audit  •  $0.25 Deep Source</text>
  <text x="1120" y="556" text-anchor="end" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="16" fill="#64748B">x402 Micropayments on Base</text>
</svg>"""


def _build_report_html(report_ctx: Dict[str, Any], public_url: str) -> str:
    """Render shareable HTML contract report with OpenGraph/Twitter tags and live Stage-1 runner."""
    addr = html.escape(str(report_ctx["address"]), quote=True)
    short_addr = html.escape(str(report_ctx["short_address"]), quote=True)
    chain_id = int(report_ctx["chain_id"])
    chain_name = html.escape(str(report_ctx["chain_name"]), quote=True)
    badge_label = html.escape(str(report_ctx["verdict_badge"]), quote=True)
    badge_color = html.escape(str(report_ctx["badge_color"]), quote=True)
    badge_bg = html.escape(str(report_ctx["badge_bg"]), quote=True)
    card_svg_url = html.escape(str(report_ctx["card_svg_url"]), quote=True)
    report_url = html.escape(str(report_ctx["report_url"]), quote=True)

    decision_str = html.escape(str(report_ctx.get("latest_decision") or "UNSCANNED"), quote=True)
    risk_val = report_ctx.get("risk_score")
    risk_str = f"{float(risk_val):.2f} / 10" if risk_val is not None else "Not yet scored"
    source_str = html.escape(str(report_ctx.get("source") or "on-demand"), quote=True)
    created_str = html.escape(str(report_ctx.get("created_at") or "—"), quote=True)
    og_desc = html.escape(
        f"Security status for {report_ctx['short_address']} on {report_ctx['chain_name']}: "
        f"{report_ctx['verdict_badge']}. Inspect selectors, honeypot traps, or run a paid x402 deep audit.",
        quote=True,
    )

    hp_flags = []
    if isinstance(report_ctx.get("honeypot_analysis"), dict):
        hp_flags = report_ctx["honeypot_analysis"].get("honeypot_flags") or []
    flags_items = "".join(
        f"<li>{html.escape(str(flag), quote=True)}</li>" for flag in hp_flags
    ) or "<li>No static honeypot flags cached yet. Run Live Stage-1 Scan below.</li>"

    high_risk_sigs = report_ctx.get("high_risk_signatures") or []
    sig_items = "".join(
        f"<li><code>{html.escape(str(sig), quote=True)}</code></li>" for sig in high_risk_sigs
    ) or "<li>No cached high-risk administrative selectors.</li>"

    curl_token_check = html.escape(
        f'curl -X POST "{public_url}/token/check" -H "Content-Type: application/json" '
        f'-d \'{{"token_address": "{report_ctx["address"]}", "chain_id": {chain_id}}}\'',
        quote=True,
    )
    curl_deep_audit = html.escape(
        f'curl -X POST "{public_url}/audit/deep" -H "Content-Type: application/json" '
        f'-d \'{{"target_address": "{report_ctx["address"]}", "chain_id": {chain_id}, '
        f'"resolve_proxy": true, "fetch_verified_source": true}}\'',
        quote=True,
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Security Report {short_addr} ({chain_name}) — Web3 Systemic Agent</title>
  <meta property="og:title" content="Web3 Systemic Agent — {short_addr} ({chain_name})" />
  <meta property="og:description" content="{og_desc}" />
  <meta property="og:type" content="website" />
  <meta property="og:url" content="{report_url}" />
  <meta property="og:image" content="{card_svg_url}" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="Web3 Systemic Agent — {short_addr} ({chain_name})" />
  <meta name="twitter:description" content="{og_desc}" />
  <meta name="twitter:image" content="{card_svg_url}" />
  <style>
    :root {{ --bg:#0A0B0D; --panel:#111318; --border:#1E2430; --text:#F8FAFC; --muted:#94A3B8; --blue:#0052FF; --cyan:#00D2FF; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
    .wrap {{ max-width:980px; margin:0 auto; padding:28px 20px 64px; }}
    .nav {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:24px; gap:12px; flex-wrap:wrap; }}
    .nav a {{ color:var(--cyan); text-decoration:none; font-weight:600; }}
    .badge {{ display:inline-block; padding:6px 14px; border-radius:999px; font-weight:700; font-size:13px; color:{badge_color}; background:{badge_bg}; border:1px solid {badge_color}; }}
    .card-img {{ width:100%; border-radius:16px; border:1px solid var(--border); display:block; margin:16px 0 24px; }}
    .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:14px; margin-bottom:24px; }}
    .box {{ background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:18px; }}
    .lbl {{ font-size:12px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin-bottom:6px; }}
    .val {{ font-size:18px; font-weight:700; word-break:break-all; }}
    .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:13px; }}
    .btn {{ background:var(--blue); color:#fff; border:none; border-radius:10px; padding:11px 18px; font-weight:700; cursor:pointer; font-size:14px; }}
    .btn:hover {{ background:#1652F0; }}
    pre {{ background:#07090D; border:1px solid var(--border); padding:12px; border-radius:10px; overflow-x:auto; font-size:12px; color:#E2E8F0; }}
    ul {{ margin:8px 0 0 18px; color:var(--muted); }}
    #live-out {{ margin-top:16px; display:none; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="nav">
      <a href="/?format=html">← Web3 Systemic Agent Playground</a>
      <span class="badge">{badge_label}</span>
    </div>
    <h1 style="margin:0 0 6px;">Contract Security Report</h1>
    <div class="mono" style="color:var(--muted);">{addr} • {chain_name} (eip155:{chain_id})</div>

    <img class="card-img" src="/report/{chain_id}/{addr}/card.svg" alt="Contract Security Card for {short_addr}" />

    <div class="grid">
      <div class="box"><div class="lbl">Latest Verdict</div><div class="val">{decision_str}</div></div>
      <div class="box"><div class="lbl">Risk Score</div><div class="val">{html.escape(risk_str, quote=True)}</div></div>
      <div class="box"><div class="lbl">Discovery Source</div><div class="val">{source_str}</div></div>
      <div class="box"><div class="lbl">Last Evaluated</div><div class="val mono">{created_str}</div></div>
    </div>

    <div class="box" style="margin-bottom:20px;">
      <div class="lbl">Static Bytecode &amp; Selector Signals (Cached: {str(report_ctx.get("bytecode_cached")).lower()})</div>
      <ul>{flags_items}</ul>
      <div class="lbl" style="margin-top:14px;">High-Risk Admin Selectors</div>
      <ul>{sig_items}</ul>
    </div>

    <div class="box" style="margin-bottom:20px;">
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
        <div>
          <div class="lbl">Free On-Demand Verification</div>
          <div style="font-weight:700;">Run Live Stage-1 MCP Scan (Honeypot + Selectors)</div>
        </div>
        <button id="run-scan-btn" class="btn" type="button">Run Live Stage-1 Scan ($0.00)</button>
      </div>
      <div id="live-out" class="box" style="margin-top:14px; background:#07090D;"></div>
    </div>

    <div class="box">
      <div class="lbl">Upgrade to Paid x402 Verification (Base USDC)</div>
      <p style="margin:4px 0 8px; color:var(--muted); font-size:14px;">Quick Token Check (<strong>$0.005</strong>):</p>
      <pre>{curl_token_check}</pre>
      <p style="margin:12px 0 8px; color:var(--muted); font-size:14px;">Deep Source &amp; Proxy Audit (<strong>$0.25</strong>):</p>
      <pre>{curl_deep_audit}</pre>
    </div>
  </div>
  <script>
    (function () {{
      var btn = document.getElementById("run-scan-btn");
      var out = document.getElementById("live-out");
      var targetAddr = {json.dumps(str(report_ctx["address"]))};
      var chainId = {chain_id};

      btn.addEventListener("click", async function () {{
        btn.disabled = true;
        btn.textContent = "Scanning on-chain bytecode...";
        out.style.display = "block";
        out.textContent = "Calling /mcp check_token_honeypot & scan_contract_selectors...";
        try {{
          var res = await fetch("/mcp", {{
            method: "POST",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify([
              {{
                jsonrpc: "2.0", id: 1, method: "tools/call",
                params: {{ name: "check_token_honeypot", arguments: {{ token_address: targetAddr, chain_id: chainId }} }}
              }},
              {{
                jsonrpc: "2.0", id: 2, method: "tools/call",
                params: {{ name: "scan_contract_selectors", arguments: {{ target_address: targetAddr, chain_id: chainId }} }}
              }}
            ])
          }});
          var data = await res.json();
          out.textContent = JSON.stringify(data, null, 2);
        }} catch (err) {{
          out.textContent = "Scan error: " + (err && err.message ? err.message : String(err));
        }} finally {{
          btn.disabled = false;
          btn.textContent = "Run Live Stage-1 Scan ($0.00)";
        }}
      }});
    }})();
  </script>
</body>
</html>"""


def _build_landing_html(public_url: str, x402_cfg: X402Config) -> str:
    """Render self-contained dark-mode Landing Page + Live Stage-1 Playground + Threat Feed."""
    safe_url = html.escape(public_url, quote=True)
    price_token = f"{x402_cfg.price_per_token_check_usdc:.3f}".rstrip("0").rstrip(".")
    price_audit = f"{x402_cfg.price_per_eval_usdc:.3f}".rstrip("0").rstrip(".")
    price_deep = f"{x402_cfg.price_per_deep_audit_usdc:.2f}"

    cursor_snippet = html.escape(
        json.dumps(
            {
                "mcpServers": {
                    "web3-systemic-agent": {
                        "url": f"{public_url}/mcp",
                    }
                }
            },
            indent=2,
        ),
        quote=True,
    )
    claude_snippet = html.escape(
        json.dumps(
            {
                "mcpServers": {
                    "web3-systemic-agent": {
                        "command": "uvx",
                        "args": [
                            "--from",
                            "git+https://github.com/RafaCoelho33/web3-systemic-agent",
                            "web3-systemic-agent",
                        ],
                    }
                }
            },
            indent=2,
        ),
        quote=True,
    )
    uvx_snippet = html.escape(
        "uvx --from git+https://github.com/RafaCoelho33/web3-systemic-agent web3-systemic-agent",
        quote=True,
    )
    x402_snippet = html.escape(
        f"# 1. Quick Token Check (${price_token} USDC)\n"
        f'curl -X POST "{public_url}/token/check" -H "Content-Type: application/json" \\\n'
        f'  -d \'{{"token_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "chain_id": 8453}}\'\n\n'
        f"# 2. Quick AI Contract Audit (${price_audit} USDC)\n"
        f'curl -X POST "{public_url}/audit" -H "Content-Type: application/json" \\\n'
        f'  -d \'{{"target_address": "0x4200000000000000000000000000000000000006", "chain_id": 8453}}\'\n\n'
        f"# 3. Deep Source & Proxy Audit (${price_deep} USDC)\n"
        f'curl -X POST "{public_url}/audit/deep" -H "Content-Type: application/json" \\\n'
        f'  -d \'{{"target_address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "chain_id": 8453, "resolve_proxy": true, "fetch_verified_source": true}}\'',
        quote=True,
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Web3 Systemic Agent v1.0.2 — Autonomous EVM Security Firewall</title>
  <style>
    :root {{
      --bg:#07090D; --panel:#10141D; --panel-alt:#0B0E15; --border:#1E293B;
      --text:#F8FAFC; --muted:#94A3B8; --blue:#0052FF; --cyan:#00D2FF;
      --green:#00D26A; --amber:#FAAD14; --red:#FF4D4F;
    }}
    * {{ box-sizing:border-box; }}
    body {{
      margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
      background:radial-gradient(circle at top right, rgba(0,82,255,0.14), transparent 42%), var(--bg);
      color:var(--text); line-height:1.5;
    }}
    .container {{ max-width:1120px; margin:0 auto; padding:32px 20px 72px; }}
    .hero {{ display:flex; justify-content:space-between; align-items:flex-start; gap:20px; flex-wrap:wrap; margin-bottom:28px; }}
    .brand {{ display:flex; align-items:center; gap:14px; }}
    .pill {{ display:inline-block; padding:4px 12px; border-radius:999px; font-size:12px; font-weight:700; background:rgba(0,210,255,0.12); color:var(--cyan); border:1px solid rgba(0,210,255,0.35); }}
    h1 {{ margin:6px 0 6px; font-size:30px; letter-spacing:-0.02em; }}
    .subtitle {{ color:var(--muted); margin:0; font-size:15px; }}
    .links {{ display:flex; gap:10px; flex-wrap:wrap; }}
    .link-btn {{ padding:8px 14px; border-radius:10px; border:1px solid var(--border); background:var(--panel); color:var(--text); text-decoration:none; font-size:13px; font-weight:600; }}
    .link-btn:hover {{ border-color:var(--cyan); }}
    .card {{ background:var(--panel); border:1px solid var(--border); border-radius:16px; padding:22px; margin-bottom:22px; }}
    .card-title {{ margin:0 0 14px; font-size:18px; display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; }}
    .form-row {{ display:grid; grid-template-columns:1fr 220px auto; gap:10px; }}
    @media (max-width: 760px) {{ .form-row {{ grid-template-columns:1fr; }} }}
    input, select {{
      background:var(--panel-alt); border:1px solid var(--border); color:var(--text);
      padding:11px 14px; border-radius:10px; font-size:14px; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
    }}
    .btn {{ background:var(--blue); color:#fff; border:none; padding:11px 18px; border-radius:10px; font-weight:700; cursor:pointer; font-size:14px; }}
    .btn:hover {{ background:#1652F0; }}
    .btn-ghost {{ background:var(--panel-alt); color:var(--cyan); border:1px solid var(--border); padding:7px 12px; border-radius:8px; font-size:12px; font-weight:600; cursor:pointer; }}
    .btn-ghost:hover {{ border-color:var(--cyan); }}
    .chips {{ display:flex; gap:8px; flex-wrap:wrap; margin-top:12px; align-items:center; }}
    .verdict-box {{ margin-top:18px; padding:16px; border-radius:12px; background:var(--panel-alt); border:1px solid var(--border); display:none; }}
    .verdict-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin-top:12px; }}
    .stat {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:12px; }}
    .stat-lbl {{ font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.05em; }}
    .stat-val {{ font-size:16px; font-weight:700; margin-top:4px; }}
    table {{ width:100%; border-collapse:collapse; font-size:13px; }}
    th, td {{ text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); }}
    th {{ color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.06em; }}
    .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }}
    .tabs {{ display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px; }}
    .tab {{ background:var(--panel-alt); color:var(--muted); border:1px solid var(--border); padding:8px 14px; border-radius:8px; font-size:13px; font-weight:600; cursor:pointer; }}
    .tab.active {{ color:#fff; border-color:var(--blue); background:rgba(0,82,255,0.22); }}
    pre {{ margin:0; background:#06080C; border:1px solid var(--border); border-radius:10px; padding:14px; overflow-x:auto; font-size:12px; color:#E2E8F0; }}
    a.addr-link {{ color:var(--cyan); text-decoration:none; }}
    a.addr-link:hover {{ text-decoration:underline; }}
  </style>
</head>
<body>
  <div class="container">
    <header class="hero">
      <div class="brand">
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="56" height="56">
          <rect width="128" height="128" rx="28" fill="#0D111A" stroke="#1E293B" stroke-width="3"/>
          <path d="M64 16 L104 32 C104 76 74 104 64 112 C54 104 24 76 24 32 Z" fill="#0052FF"/>
          <circle cx="64" cy="64" r="16" fill="#00D2FF"/>
          <path d="M58 64 L62 68 L70 58" fill="none" stroke="#FFFFFF" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        <div>
          <span class="pill">v1.0.2 • Base Mainnet &amp; x402 Bazaar</span>
          <h1>Web3 Systemic Agent</h1>
          <p class="subtitle">Autonomous EVM Security Firewall, MCP Server &amp; x402 Auditor on Base</p>
        </div>
      </div>
      <div class="links">
        <a class="link-btn" href="/?format=json">Discovery JSON</a>
        <a class="link-btn" href="/feed/recent">Feed JSON</a>
        <a class="link-btn" href="/llms.txt">llms.txt</a>
        <a class="link-btn" href="/.well-known/x402">x402 Manifest</a>
      </div>
    </header>

    <section class="card">
      <h2 class="card-title">
        <span>Interactive Free Stage-1 Scanner Playground</span>
        <span class="pill">Free via POST /mcp</span>
      </h2>
      <div class="form-row">
        <input id="scan-addr" type="text" value="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" placeholder="0x... EVM Contract or Token Address" aria-label="Contract Address" />
        <select id="scan-chain" aria-label="EVM Chain">
          <option value="8453" selected>8453 — Base Mainnet</option>
          <option value="84532">84532 — Base Sepolia</option>
          <option value="42161">42161 — Arbitrum One</option>
        </select>
        <button id="scan-btn" class="btn" type="button">Scan Free (Stage 1)</button>
      </div>
      <div class="chips">
        <span style="font-size:12px;color:var(--muted);">Quick examples:</span>
        <button class="btn-ghost example-btn" type="button" data-addr="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" data-chain="8453">Base USDC</button>
        <button class="btn-ghost example-btn" type="button" data-addr="0x4200000000000000000000000000000000000006" data-chain="8453">Base WETH</button>
      </div>
      <div id="verdict-box" class="verdict-box">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
          <strong id="verdict-title">Stage-1 Scan Result</strong>
          <a id="verdict-report-link" class="addr-link mono" href="#">Open Shareable Report →</a>
        </div>
        <div id="verdict-grid" class="verdict-grid"></div>
        <div style="margin-top:14px;">
          <div class="stat-lbl" style="margin-bottom:6px;">Upgrade with x402 Micropayments (USDC on Base)</div>
          <pre id="verdict-upgrade"></pre>
        </div>
      </div>
    </section>

    <section class="card">
      <h2 class="card-title">
        <span>Live Threat Intelligence Feed</span>
        <button id="feed-refresh" class="btn-ghost" type="button">Refresh Feed</button>
      </h2>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Contract</th>
              <th>Chain</th>
              <th>Source</th>
              <th>Decision</th>
              <th>Score</th>
              <th>LLM</th>
              <th>Time</th>
            </tr>
          </thead>
          <tbody id="feed-body">
            <tr><td colspan="7" style="color:var(--muted);">Loading live evaluations...</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2 class="card-title">
        <span>Quick Install Snippets</span>
        <button id="copy-snippet" class="btn-ghost" type="button">Copy Snippet</button>
      </h2>
      <div class="tabs">
        <button class="tab active" type="button" data-tab="cursor">Cursor (.cursor/mcp.json)</button>
        <button class="tab" type="button" data-tab="claude">Claude Desktop</button>
        <button class="tab" type="button" data-tab="uvx">uvx CLI</button>
        <button class="tab" type="button" data-tab="x402">x402 HTTP</button>
      </div>
      <pre id="snippet-cursor">{cursor_snippet}</pre>
      <pre id="snippet-claude" style="display:none;">{claude_snippet}</pre>
      <pre id="snippet-uvx" style="display:none;">{uvx_snippet}</pre>
      <pre id="snippet-x402" style="display:none;">{x402_snippet}</pre>
    </section>
  </div>

  <script>
    (function () {{
      var PUBLIC_URL = {json.dumps(safe_url)};
      var addrInput = document.getElementById("scan-addr");
      var chainSelect = document.getElementById("scan-chain");
      var scanBtn = document.getElementById("scan-btn");
      var verdictBox = document.getElementById("verdict-box");
      var verdictTitle = document.getElementById("verdict-title");
      var verdictGrid = document.getElementById("verdict-grid");
      var verdictReport = document.getElementById("verdict-report-link");
      var verdictUpgrade = document.getElementById("verdict-upgrade");

      function addStat(label, value) {{
        var div = document.createElement("div");
        div.className = "stat";
        var l = document.createElement("div");
        l.className = "stat-lbl";
        l.textContent = label;
        var v = document.createElement("div");
        v.className = "stat-val";
        v.textContent = String(value);
        div.appendChild(l);
        div.appendChild(v);
        verdictGrid.appendChild(div);
      }}

      function parseMcpToolResult(rpcEntry) {{
        if (!rpcEntry || !rpcEntry.result) return null;
        if (rpcEntry.result.structuredContent) return rpcEntry.result.structuredContent;
        if (Array.isArray(rpcEntry.result.content) && rpcEntry.result.content[0] && rpcEntry.result.content[0].text) {{
          try {{ return JSON.parse(rpcEntry.result.content[0].text); }} catch (e) {{ return null; }}
        }}
        return rpcEntry.result;
      }}

      async function runScan() {{
        var addr = (addrInput.value || "").trim();
        var chainId = parseInt(chainSelect.value || "8453", 10);
        if (!addr) return;
        scanBtn.disabled = true;
        scanBtn.textContent = "Scanning...";
        verdictBox.style.display = "block";
        verdictTitle.textContent = "Running Stage-1 MCP tools...";
        verdictGrid.innerHTML = "";
        try {{
          var resp = await fetch("/mcp", {{
            method: "POST",
            headers: {{ "Content-Type": "application/json" }},
            body: JSON.stringify([
              {{
                jsonrpc: "2.0", id: 1, method: "tools/call",
                params: {{ name: "check_token_honeypot", arguments: {{ token_address: addr, chain_id: chainId }} }}
              }},
              {{
                jsonrpc: "2.0", id: 2, method: "tools/call",
                params: {{ name: "scan_contract_selectors", arguments: {{ target_address: addr, chain_id: chainId }} }}
              }}
            ])
          }});
          var data = await resp.json();
          var hp = parseMcpToolResult(Array.isArray(data) ? data[0] : data) || {{}};
          var sel = parseMcpToolResult(Array.isArray(data) ? data[1] : null) || {{}};

          var suspect = Boolean(hp.is_honeypot_suspect);
          verdictTitle.textContent = suspect ? "HIGH RISK — Honeypot Indicators Found" : ("Stage-1 Verdict: " + (sel.risk_level || "SCANNED"));
          verdictTitle.style.color = suspect ? "var(--red)" : (sel.risk_level === "HIGH" ? "var(--amber)" : "var(--green)");
          verdictReport.href = "/report/" + chainId + "/" + encodeURIComponent(addr) + "?format=html";

          addStat("Honeypot Suspect", suspect ? "YES" : "NO");
          addStat("Risk Score", hp.risk_score !== undefined ? hp.risk_score + " / 10" : "N/A");
          addStat("Selector Risk", sel.risk_level || "N/A");
          addStat("Bytecode Size", (sel.bytecode_size_bytes !== undefined ? sel.bytecode_size_bytes : 0) + " bytes");

          verdictUpgrade.textContent =
            "Quick Token Check ($0.005): " + PUBLIC_URL + "/token/check?address=" + addr + "&chain_id=" + chainId + "\\n" +
            "Quick AI Audit    ($0.015): POST " + PUBLIC_URL + "/audit\\n" +
            "Deep Source Audit ($0.25) : POST " + PUBLIC_URL + "/audit/deep";
        }} catch (err) {{
          verdictTitle.textContent = "Scan failed: " + (err && err.message ? err.message : String(err));
          verdictTitle.style.color = "var(--red)";
        }} finally {{
          scanBtn.disabled = false;
          scanBtn.textContent = "Scan Free (Stage 1)";
        }}
      }}

      scanBtn.addEventListener("click", runScan);
      document.querySelectorAll(".example-btn").forEach(function (btn) {{
        btn.addEventListener("click", function () {{
          addrInput.value = btn.getAttribute("data-addr") || "";
          chainSelect.value = btn.getAttribute("data-chain") || "8453";
          runScan();
        }});
      }});

      async function loadFeed() {{
        var tbody = document.getElementById("feed-body");
        try {{
          var resp = await fetch("/feed/recent?limit=10");
          var data = await resp.json();
          var items = Array.isArray(data.items) ? data.items : [];
          tbody.innerHTML = "";
          if (!items.length) {{
            var emptyRow = document.createElement("tr");
            var emptyCell = document.createElement("td");
            emptyCell.colSpan = 7;
            emptyCell.style.color = "var(--muted)";
            emptyCell.textContent = "No evaluations recorded yet. Run a scan above to populate the feed.";
            emptyRow.appendChild(emptyCell);
            tbody.appendChild(emptyRow);
            return;
          }}
          items.forEach(function (it) {{
            var tr = document.createElement("tr");
            var tdAddr = document.createElement("td");
            tdAddr.className = "mono";
            if (it.target_address && it.chain_id) {{
              var a = document.createElement("a");
              a.className = "addr-link";
              a.href = "/report/" + it.chain_id + "/" + encodeURIComponent(it.target_address) + "?format=html";
              a.textContent = it.target_address.length > 14 ? (it.target_address.slice(0, 8) + "..." + it.target_address.slice(-6)) : it.target_address;
              tdAddr.appendChild(a);
            }} else {{
              tdAddr.textContent = it.rule_id || "—";
            }}
            tr.appendChild(tdAddr);

            [it.chain_id || "—", it.source || "api", it.decision || "—", it.risk_score !== null && it.risk_score !== undefined ? it.risk_score : "—", it.llm_invoked ? "Yes" : "Stage-1", it.created_at || "—"].forEach(function (val) {{
              var td = document.createElement("td");
              td.textContent = String(val);
              tr.appendChild(td);
            }});
            tbody.appendChild(tr);
          }});
        }} catch (err) {{
          tbody.innerHTML = "";
          var errRow = document.createElement("tr");
          var errCell = document.createElement("td");
          errCell.colSpan = 7;
          errCell.style.color = "var(--red)";
          errCell.textContent = "Failed to load feed.";
          errRow.appendChild(errCell);
          tbody.appendChild(errRow);
        }}
      }}

      document.getElementById("feed-refresh").addEventListener("click", loadFeed);
      loadFeed();

      var activeTab = "cursor";
      document.querySelectorAll(".tab").forEach(function (tab) {{
        tab.addEventListener("click", function () {{
          activeTab = tab.getAttribute("data-tab") || "cursor";
          document.querySelectorAll(".tab").forEach(function (t) {{ t.classList.remove("active"); }});
          tab.classList.add("active");
          ["cursor", "claude", "uvx", "x402"].forEach(function (name) {{
            var pre = document.getElementById("snippet-" + name);
            if (pre) pre.style.display = name === activeTab ? "block" : "none";
          }});
        }});
      }});

      document.getElementById("copy-snippet").addEventListener("click", function () {{
        var pre = document.getElementById("snippet-" + activeTab);
        if (pre && navigator.clipboard) {{
          navigator.clipboard.writeText(pre.textContent || "");
        }}
      }});
    }})();
  </script>
</body>
</html>"""
