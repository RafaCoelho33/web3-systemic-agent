"""
Root test configuration and fixtures for Web3 Condition-Action Trigger Agent.
"""

import os
import sys

import pytest

_ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
_SRC_DIR = os.path.join(_ROOT_DIR, "src")
for _p in (_ROOT_DIR, _SRC_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)


@pytest.fixture(autouse=True)
def _clear_chain_inspector_cache():
    """Autouse fixture that clears ChainInspector caches before and after each test."""
    try:
        from web3_systemic_agent.chain_inspector import ChainInspector
    except ImportError:
        try:
            from src.chain_inspector import ChainInspector
        except ImportError:
            from chain_inspector import ChainInspector

    ChainInspector.clear_cache()
    yield
    ChainInspector.clear_cache()
