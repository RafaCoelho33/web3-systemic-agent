"""Backwards-compatibility alias for web3_systemic_agent.governance_connector."""
import os
import sys

_SRC_DIR = os.path.dirname(os.path.abspath(__file__))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import web3_systemic_agent.governance_connector as _impl  # noqa: E402

sys.modules[__name__] = _impl
