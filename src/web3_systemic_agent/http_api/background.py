"""
Background block contract scanner & multi-channel discovery hunter worker.
"""

import asyncio
import logging
import os
from typing import Optional

from fastapi import FastAPI
from web3 import AsyncHTTPProvider, AsyncWeb3

from web3_systemic_agent.http_api.helpers import resolve_api_symbol

try:
    from scripts.block_contract_scanner import (
        audit_discovered_contracts,
        get_latest_block_number,
        scan_recent_blocks,
    )
except ImportError:
    try:
        from block_contract_scanner import (
            audit_discovered_contracts,
            get_latest_block_number,
            scan_recent_blocks,
        )
    except ImportError:
        get_latest_block_number = None
        scan_recent_blocks = None
        audit_discovered_contracts = None

logger = logging.getLogger(__name__)


async def _background_scanner_worker(app_instance: FastAPI):
    """
    Background worker that continuously scans newly produced blocks on Base Mainnet
    for smart contract deployments and executes deterministic and semantic security audits.
    """
    rpc_url = os.getenv("RPC_URL_8453", "https://mainnet.base.org")
    async_web3_cls = resolve_api_symbol("AsyncWeb3", AsyncWeb3)
    w3 = getattr(app_instance.state, "scanner_w3", None) or async_web3_cls(AsyncHTTPProvider(rpc_url))
    last_scanned_block: Optional[int] = None
    try:
        poll_interval = float(os.getenv("SCANNER_POLL_INTERVAL_SECONDS", "60.0"))
    except (ValueError, TypeError):
        poll_interval = 60.0

    try:
        limit = int(os.getenv("SCANNER_CONTRACT_LIMIT", "2"))
    except (ValueError, TypeError):
        limit = 2

    require_high_risk_str = os.getenv("SCANNER_REQUIRE_HIGH_RISK_FOR_LLM", "true").strip().lower()
    require_high_risk = require_high_risk_str in ("true", "1", "yes")

    raw_channels = os.getenv(
        "HUNTER_CHANNELS",
        "dex_pools,geckoterminal_base,dexscreener_base,snapshot_daos",
    )
    hunter_channels = [c.strip() for c in raw_channels.split(",") if c.strip()] or [
        "dex_pools",
        "geckoterminal_base",
        "dexscreener_base",
        "snapshot_daos",
    ]
    hunter_channel_idx = 0

    logger.info("Background block contract scanner worker started on Base Mainnet (%s)", rpc_url)
    try:
        while True:
            try:
                get_latest_fn = resolve_api_symbol("get_latest_block_number", get_latest_block_number)
                scan_fn = resolve_api_symbol("scan_recent_blocks", scan_recent_blocks)
                audit_fn = resolve_api_symbol("audit_discovered_contracts", audit_discovered_contracts)

                if get_latest_fn is None or scan_fn is None or audit_fn is None:
                    logger.warning("Block contract scanner functions unavailable. Sleeping...")
                    await asyncio.sleep(poll_interval)
                    continue

                current_block = await get_latest_fn(w3)
                if last_scanned_block is None:
                    blocks_to_check = 1
                    start_b = current_block
                elif current_block > last_scanned_block:
                    blocks_to_check = min(current_block - last_scanned_block, 10)
                    start_b = current_block
                else:
                    await asyncio.sleep(poll_interval)
                    continue

                discovered = await scan_fn(
                    w3=w3,
                    num_blocks=blocks_to_check,
                    limit=limit,
                    start_block=start_b,
                )

                if discovered:
                    active_eng = getattr(app_instance.state, "engine", None)
                    if active_eng is not None:
                        try:
                            await audit_fn(
                                discovered,
                                active_eng,
                                rpc_url=rpc_url,
                                require_high_risk_for_llm=require_high_risk,
                            )
                        except TypeError:
                            await audit_fn(discovered, active_eng, rpc_url=rpc_url)

                last_scanned_block = current_block

                # Optional multi-channel autonomous discovery hunter (1 rotating channel per cycle)
                enable_hunter = (
                    os.getenv("ENABLE_MULTI_CHANNEL_HUNTER", "true").strip().lower()
                    in ("true", "1", "yes")
                )
                if getattr(app_instance.state, "scanner_w3", None) is None and enable_hunter:
                    try:
                        from web3_systemic_agent.discovery_hunter import ActiveContractHunter  # lazy import

                        channel = hunter_channels[hunter_channel_idx % len(hunter_channels)]
                        hunter_channel_idx += 1
                        active_eng = getattr(app_instance.state, "engine", None)
                        active_storage = getattr(app_instance.state, "storage", None)
                        hunter = getattr(app_instance.state, "discovery_hunter", None)
                        if hunter is None:
                            try:
                                hunter = ActiveContractHunter(
                                    engine=active_eng,
                                    storage=active_storage,
                                    rpc_url=rpc_url,
                                    require_high_risk_for_llm=require_high_risk,
                                )
                            except TypeError:
                                hunter = ActiveContractHunter(engine=active_eng, rpc_url=rpc_url)
                            app_instance.state.discovery_hunter = hunter
                        if hasattr(hunter, "run_hunt_cycle"):
                            await hunter.run_hunt_cycle(
                                channels=[channel],
                                limit_per_channel=limit,
                            )
                        elif hasattr(hunter, "run_channel"):
                            await hunter.run_channel(channel, limit_per_channel=limit)
                    except asyncio.CancelledError:
                        raise
                    except Exception as hunter_exc:
                        logger.debug("Multi-channel hunter cycle skipped: %s", hunter_exc)

            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Transient error in background block scanner worker: %s", exc)

            await asyncio.sleep(poll_interval)

    except asyncio.CancelledError:
        logger.info("Background block scanner worker received cancellation. Shutting down gracefully.")
    finally:
        if hasattr(w3, "provider") and hasattr(w3.provider, "disconnect"):
            try:
                await w3.provider.disconnect()
            except Exception:
                pass
        app_instance.state.scanner_active = False
