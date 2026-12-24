"""Backwards-compatibility alias for web3_systemic_agent.http_api."""
import os
import sys

_SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import web3_systemic_agent.http_api as _impl  # noqa: E402

_prefix = "web3_systemic_agent.http_api."
for _name, _mod in list(sys.modules.items()):
    if _name.startswith(_prefix):
        sys.modules[f"{__name__}.{_name[len(_prefix):]}"] = _mod

sys.modules[__name__] = _impl
