"""
Canonical EVM Bytecode Inspection, Selector Extraction, and Validation Utilities.

Consolidates shared EVM constants and static analysis helpers inside ``src/`` so
core modules (e.g. ``discovery_hunter.py``, ``api.py``, ``mcp_server.py``) do not
depend on ``scripts/`` imports.
"""

import inspect
import os
import re
import sys
from typing import Any, Dict, List, Optional, Tuple, Union

from web3 import Web3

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

try:
    from web3_systemic_agent.schemas import ChainId
except ImportError:
    from schemas import ChainId

# Canonical EVM dispatcher opcode pattern (PUSH4 <sel> EQ)
DISPATCHER_REGEX = re.compile(r"(?:63|8063|8263)([0-9a-fA-F]{8})14", re.IGNORECASE)

# Standard ERC-20 Selectors for Reference
STANDARD_ERC20_SELECTORS: Dict[str, str] = {
    "0xa9059cbb": "transfer(address,uint256)",
    "0x095ea7b3": "approve(address,uint256)",
    "0x23b872dd": "transferFrom(address,address,uint256)",
    "0x70a08231": "balanceOf(address)",
    "0x18160ddd": "totalSupply()",
    "0x313ce567": "decimals()",
    "0x06fdde03": "name()",
    "0x95d89b41": "symbol()",
}

# Critical Honeypot, Rugpull, and Malicious Smart Contract Selectors
HONEYPOT_SELECTORS: Dict[str, Dict[str, str]] = {
    # 1. Blacklist Manipulation
    "0xf9f02b01": {
        "signature": "isBlacklisted(address)",
        "category": "blacklist",
        "description": "Blacklist query function (used to selectively block transfers)",
        "severity": "CRITICAL",
    },
    "0x40af1275": {
        "signature": "setBlacklist(address,bool)",
        "category": "blacklist",
        "description": "Blacklist modification (can prevent users from selling/transferring)",
        "severity": "CRITICAL",
    },
    "0x4433766a": {
        "signature": "addToBlacklist(address)",
        "category": "blacklist",
        "description": "Arbitrary blacklist addition",
        "severity": "CRITICAL",
    },
    "0xfa4526f8": {
        "signature": "blacklist(address)",
        "category": "blacklist",
        "description": "Blacklist trigger function",
        "severity": "CRITICAL",
    },
    "0x5a54e565": {
        "signature": "isBlackList(address)",
        "category": "blacklist",
        "description": "Blacklist status verification",
        "severity": "CRITICAL",
    },
    # 2. Arbitrary Transfer Fee & 100% Tax Traps
    "0x8a92d475": {
        "signature": "setFee(uint256)",
        "category": "fee_tax",
        "description": "Arbitrary transfer fee configuration",
        "severity": "HIGH",
    },
    "0x1e3dd19f": {
        "signature": "setTax(uint256)",
        "category": "fee_tax",
        "description": "Arbitrary transaction tax configuration (honeypot risk)",
        "severity": "CRITICAL",
    },
    "0x4a7e9375": {
        "signature": "setBuyFee(uint256)",
        "category": "fee_tax",
        "description": "Buy tax modification",
        "severity": "MEDIUM",
    },
    "0x4b7890ec": {
        "signature": "setSellFee(uint256)",
        "category": "fee_tax",
        "description": "Sell tax modification (allows setting 99-100% honeypot sell tax)",
        "severity": "CRITICAL",
    },
    "0x1f56a319": {
        "signature": "setFeeRate(uint256)",
        "category": "fee_tax",
        "description": "Transfer fee rate modification",
        "severity": "HIGH",
    },
    "0x32e54143": {
        "signature": "setMaxTax(uint256)",
        "category": "fee_tax",
        "description": "Max tax modification",
        "severity": "MEDIUM",
    },
    "0x8c6d1d78": {
        "signature": "setTaxFeePercent(uint256)",
        "category": "fee_tax",
        "description": "Tax fee percentage manipulation",
        "severity": "HIGH",
    },
    # 3. Trading Freeze & Pause Mechanisms
    "0x4fbee1e3": {
        "signature": "pause()",
        "category": "pause_trading",
        "description": "Contract execution freeze (can halt trading indefinitely)",
        "severity": "HIGH",
    },
    "0x8456cb59": {
        "signature": "unpause()",
        "category": "pause_trading",
        "description": "Contract execution unpause",
        "severity": "LOW",
    },
    "0x8a8c523c": {
        "signature": "enableTrading()",
        "category": "pause_trading",
        "description": "Trading enablement gate (can be kept permanently closed)",
        "severity": "HIGH",
    },
    "0x34468f9b": {
        "signature": "setTrading(bool)",
        "category": "pause_trading",
        "description": "Arbitrary trading toggle (can disable selling after launch)",
        "severity": "CRITICAL",
    },
    "0xc9567bf9": {
        "signature": "openTrading()",
        "category": "pause_trading",
        "description": "Trading opening trigger",
        "severity": "HIGH",
    },
    "0xd8eb23cf": {
        "signature": "setTradingEnabled(bool)",
        "category": "pause_trading",
        "description": "Trading status override",
        "severity": "CRITICAL",
    },
    # 4. Contract Destruction & Draining
    "0x00f714ce": {
        "signature": "selfdestruct()",
        "category": "destruct_drain",
        "description": "Contract self-destruction (permanently bricks token and sweeps funds)",
        "severity": "CRITICAL",
    },
    "0x41c0e1b5": {
        "signature": "kill()",
        "category": "destruct_drain",
        "description": "Emergency kill switch",
        "severity": "CRITICAL",
    },
    "0x83197ef0": {
        "signature": "destroy(address)",
        "category": "destruct_drain",
        "description": "Contract destroy and balance sweep",
        "severity": "CRITICAL",
    },
    # 5. Privileged Admin & Minting Backdoors
    "0xf2fde38b": {
        "signature": "transferOwnership(address)",
        "category": "privileged",
        "description": "Centralized ownership transfer",
        "severity": "MEDIUM",
    },
    "0x3659cfe6": {
        "signature": "upgradeTo(address)",
        "category": "privileged",
        "description": "Proxy contract upgradability (logic can be swapped to honeypot)",
        "severity": "HIGH",
    },
    "0x40c10f19": {
        "signature": "mint(address,uint256)",
        "category": "privileged",
        "description": "Arbitrary token minting (unlimited inflation / dump risk)",
        "severity": "HIGH",
    },
}

# Superset of known 4-byte EVM function selectors from block scanner & DEX pool monitor
KNOWN_SELECTORS: Dict[str, str] = {
    # Standard ERC-20 & ERC-721
    **STANDARD_ERC20_SELECTORS,
    # Ownership & Privileged Access Control
    "0xf2fde38b": "transferOwnership(address)",
    "0x715018a6": "renounceOwnership()",
    "0x8da5cb5b": "owner()",
    # Minting & Burning
    "0x40c10f19": "mint(address,uint256)",
    "0xa0712d68": "mint(uint256)",
    "0x42966c68": "burn(uint256)",
    "0x79cc6790": "burnFrom(address,uint256)",
    # Upgradability & Proxies
    "0x3659cfe6": "upgradeTo(address)",
    "0x4f1ef286": "upgradeToAndCall(address,bytes)",
    "0x52d19004": "implementation()",
    # Pausability
    "0x4fbee1e3": "pause()",
    "0x8456cb59": "unpause()",
    "0x5c975abb": "paused()",
    # Destruction / High Risk
    "0x83197ef0": "destroy(address)",
    "0x41c0e1b5": "kill()",
    "0x00f714ce": "selfdestruct()",
    # Vaults / Wrapped Assets
    "0xd0e30db0": "deposit()",
    "0x2e1a7d4d": "withdraw(uint256)",
    # Honeypot / Tax / Blacklist / Trading Gate Selectors
    **{k: v["signature"] for k, v in HONEYPOT_SELECTORS.items()},
}

HIGH_RISK_KEYWORDS: Tuple[str, ...] = (
    "transferownership",
    "renounceownership",
    "upgradeto",
    "destroy",
    "kill",
    "selfdestruct",
    "mint",
    "pause",
)


def _normalize_hex_str(raw: Union[bytes, bytearray, str]) -> str:
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw).hex()
    cleaned = str(raw).strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    return cleaned


def is_high_risk_signature(signature: str) -> bool:
    """Checks whether a function signature indicates admin control or contract termination."""
    sig_lower = signature.lower()
    return any(kw in sig_lower for kw in HIGH_RISK_KEYWORDS)


def extract_selectors_from_bytecode(
    bytecode: Union[bytes, bytearray, str],
    tx_input: Optional[Union[bytes, bytearray, str]] = None,
) -> List[Dict[str, Any]]:
    """
    Extracts 4-byte function selectors from smart contract bytecode and optional deployment
    calldata, returning selector metadata dicts compatible with ``block_contract_scanner``
    and ``dex_pool_monitor``.
    """
    if not bytecode:
        return []

    bytecode_hex = _normalize_hex_str(bytecode)
    if not bytecode_hex and not tx_input:
        return []

    found: Dict[str, Dict[str, Any]] = {}
    bytecode_lower = bytecode_hex.lower()

    # 1. Search known selectors directly within bytecode
    for sel_hex, sig in KNOWN_SELECTORS.items():
        clean_sel = sel_hex[2:].lower()
        if clean_sel in bytecode_lower:
            found[sel_hex] = {
                "selector": sel_hex,
                "signature": sig,
                "known": True,
            }

    # 2. Extract selectors from standard EVM dispatcher opcodes (PUSH4 <sel> EQ)
    for match in DISPATCHER_REGEX.findall(bytecode_hex):
        sel_hex = f"0x{match.lower()}"
        if sel_hex not in found:
            sig = KNOWN_SELECTORS.get(sel_hex, f"unknown({sel_hex})")
            found[sel_hex] = {
                "selector": sel_hex,
                "signature": sig,
                "known": sel_hex in KNOWN_SELECTORS,
            }

    # 3. If deployment calldata (tx_input) is provided, inspect initialization calldata
    if tx_input:
        input_lower = _normalize_hex_str(tx_input).lower()
        for sel_hex, sig in KNOWN_SELECTORS.items():
            clean_sel = sel_hex[2:].lower()
            if clean_sel in input_lower and sel_hex not in found:
                found[sel_hex] = {
                    "selector": sel_hex,
                    "signature": sig,
                    "known": True,
                }

    return list(found.values())


def has_selfdestruct_opcode(bytecode: Union[bytes, bytearray, str]) -> bool:
    """
    Scans EVM runtime bytecode for the SELFDESTRUCT opcode (0xff), stripping
    Solidity CBOR metadata suffixes and skipping PUSH1..PUSH32 immediate operands
    to prevent false positives on bitmasks (e.g., 0xff..ff) or compiler hashes.
    """
    if not bytecode:
        return False

    if isinstance(bytecode, (bytes, bytearray)):
        code = bytes(bytecode)
    elif isinstance(bytecode, str):
        clean_hex = _normalize_hex_str(bytecode)
        if not clean_hex:
            return False
        try:
            code = bytes.fromhex(clean_hex)
        except ValueError:
            return False
    else:
        return False

    if not code:
        return False

    # Strip Solidity compiler CBOR metadata suffix if present
    if len(code) >= 2:
        meta_len = int.from_bytes(code[-2:], "big")
        if 0 < meta_len and meta_len + 2 <= len(code):
            meta_block = code[-(meta_len + 2) : -2]
            if (
                meta_block
                and meta_block[0] in (0xA1, 0xA2)
                and any(tag in meta_block for tag in (b"ipfs", b"bzzr", b"solc"))
            ):
                code = code[: -(meta_len + 2)]

    pc = 0
    code_len = len(code)
    while pc < code_len:
        op = code[pc]
        if op == 0xFF:
            return True
        if 0x60 <= op <= 0x7F:
            pc += 1 + (op - 0x5F)
        else:
            pc += 1

    return False


def analyze_bytecode_honeypot(bytecode: Union[bytes, bytearray, str]) -> Dict[str, Any]:
    """
    Performs comprehensive static bytecode analysis for honeypot indicators:
      - Blacklist manipulation (0xf9f02b01, 0x40af1275, etc.)
      - Arbitrary transfer tax / 100% sell fee traps (setTax, setFee, setSellFee)
      - Trading freeze / pause backdoors (pause, setTrading, enableTrading)
      - Contract self-destruction / drainage (selfdestruct, kill, destroy)
    """
    selectors = extract_selectors_from_bytecode(bytecode)
    sel_map = {s["selector"].lower(): s for s in selectors}
    bytecode_hex = _normalize_hex_str(bytecode).lower() if bytecode else ""

    honeypot_flags: List[str] = []
    categories: Dict[str, List[str]] = {
        "blacklist": [],
        "fee_tax": [],
        "pause_trading": [],
        "destruct_drain": [],
        "privileged": [],
    }

    # Check for Honeypot function selectors
    for sel_hex, info in HONEYPOT_SELECTORS.items():
        clean_sel = sel_hex[2:].lower()
        if sel_hex.lower() in sel_map or (clean_sel and clean_sel in bytecode_hex):
            cat = info["category"]
            sig = info["signature"]
            categories[cat].append(sig)
            honeypot_flags.append(f"{cat.replace('_', ' ').title()}: {sig} ({sel_hex})")

    # Opcode detection for EVM SELFDESTRUCT (0xff)
    if has_selfdestruct_opcode(bytecode):
        if "selfdestruct" not in categories["destruct_drain"]:
            categories["destruct_drain"].append("SELFDESTRUCT opcode (0xff)")
            honeypot_flags.append("Destruct Drain: SELFDESTRUCT opcode (0xff)")

    is_honeypot = bool(
        categories["blacklist"]
        or categories["fee_tax"]
        or categories["destruct_drain"]
        or (categories["pause_trading"] and "settrading" in str(categories["pause_trading"]).lower())
    )

    if categories["destruct_drain"] or categories["blacklist"]:
        severity = "CRITICAL"
    elif categories["fee_tax"] or categories["pause_trading"]:
        severity = "HIGH"
    elif categories["privileged"]:
        severity = "MEDIUM"
    else:
        severity = "CLEAN"

    active_threats = []
    if categories["blacklist"]:
        active_threats.append("Blacklist")
    if categories["fee_tax"]:
        active_threats.append("Arbitrary Tax")
    if categories["pause_trading"]:
        active_threats.append("Trading Pause")
    if categories["destruct_drain"]:
        active_threats.append("Selfdestruct")
    if categories["privileged"] and not active_threats:
        active_threats.append("Privileged Admin")

    summary_display = ", ".join(active_threats) if active_threats else "CLEAN"

    return {
        "selectors": selectors,
        "honeypot_flags": honeypot_flags,
        "categories": categories,
        "is_honeypot": is_honeypot,
        "severity": severity,
        "summary_display": summary_display,
    }


async def get_latest_block_number(w3: Any) -> int:
    """Safely retrieves the latest block number supporting Web3 properties, callables, or mocks."""
    bn_target = getattr(w3.eth, "block_number", None)
    if inspect.isawaitable(bn_target):
        val = await bn_target
    elif callable(bn_target):
        res = bn_target()
        val = await res if inspect.isawaitable(res) else res
    else:
        val = bn_target
    return int(val)


def validate_checksum_address(address: str) -> str:
    """Validates an EVM address and returns its EIP-55 checksummed form."""
    if not isinstance(address, str) or not Web3.is_address(address):
        raise ValueError(f"Invalid Ethereum address: {address}")
    return Web3.to_checksum_address(address)


def validate_chain_id(chain_id: Union[int, ChainId]) -> ChainId:
    """Validates that ``chain_id`` corresponds to a supported ``ChainId`` enum member."""
    if isinstance(chain_id, ChainId):
        return chain_id
    if isinstance(chain_id, bool):
        raise ValueError(f"Unsupported chain_id: {chain_id}")
    try:
        return ChainId(int(chain_id))
    except (ValueError, TypeError) as exc:
        supported = [c.value for c in ChainId]
        raise ValueError(
            f"Unsupported chain_id: {chain_id}. Supported chain IDs: {supported}"
        ) from exc
