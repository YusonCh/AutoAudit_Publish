"""
Best-effort on-chain MCP tools backed by public RPC endpoints.

These tools are intended for prototypes and demos. They use public RPC fallback
URLs, so results should be treated as runtime probes rather than production-grade
forensics.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from typing import Any, Optional

import requests
from langchain_core.tools import tool

logger = logging.getLogger(__name__)


PUBLIC_RPC_URLS: dict[int, list[str]] = {
    1: [
        "https://ethereum.publicnode.com",
        "https://eth.llamarpc.com",
        "https://rpc.ankr.com/eth",
    ],
    56: [
        "https://bsc-dataseed.binance.org",
        "https://bsc.publicnode.com",
        "https://rpc.ankr.com/bsc",
    ],
    137: [
        "https://polygon-rpc.com",
        "https://polygon-bor.publicnode.com",
        "https://rpc.ankr.com/polygon",
    ],
    42161: [
        "https://arb1.arbitrum.io/rpc",
        "https://arbitrum-one.publicnode.com",
        "https://rpc.ankr.com/arbitrum",
    ],
    8453: [
        "https://mainnet.base.org",
        "https://base.publicnode.com",
        "https://rpc.ankr.com/base",
    ],
}

EIP1967_IMPLEMENTATION_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
EIP1967_BEACON_SLOT = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"

UNISWAP_V2_DEFAULTS: dict[int, dict[str, str]] = {
    1: {
        "name": "Uniswap V2",
        "factory": "0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f",
        "router": "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D",
        "base_asset": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
    },
    56: {
        "name": "PancakeSwap V2",
        "factory": "0xcA143Ce32Fe78f1f7019d7d551a6402fC5350c73",
        "router": "0x10ED43C718714eb63d5aA57B78B54704E256024E",
        "base_asset": "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c",
    },
    137: {
        "name": "QuickSwap V2",
        "factory": "0x5757371414417b8C6CAad45bAeF941aBc7d3Ab32",
        "router": "0xa5E0829CaCED8fFDD4De3c43696c57F7D7A678ff",
        "base_asset": "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270",
    },
    42161: {
        "name": "SushiSwap V2",
        "factory": "0xc35DADB65012eC5796536bD9864eD8773aBc74C4",
        "router": "0x1b02dA8Cb0d097eB8D57A175b88c7D8b47997506",
        "base_asset": "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
    },
}


def _json(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


def _registry():
    from apps.tools.runtime.registry import registry

    return registry


def _normalize_address(address: str) -> str:
    value = (address or "").strip()
    if not value.startswith("0x"):
        raise ValueError("address must start with 0x")
    if len(value) != 42:
        raise ValueError("address must be 20 bytes / 42 hex chars")
    int(value[2:], 16)
    return "0x" + value[2:].lower()


def _normalize_block(block_number: Optional[int] = None) -> str:
    if block_number is None:
        return "latest"
    value = int(block_number)
    if value < 0:
        raise ValueError("block_number must be non-negative")
    return hex(value)


def _slot_to_address(value: str) -> str | None:
    raw = (value or "").removeprefix("0x").rjust(64, "0")
    if int(raw or "0", 16) == 0:
        return None
    return "0x" + raw[-40:].lower()


def _word_to_address(value: str) -> str | None:
    raw = (value or "").removeprefix("0x").rjust(64, "0")
    if len(raw) < 40 or int(raw or "0", 16) == 0:
        return None
    return "0x" + raw[-40:].lower()


def _json_or_empty_list(value: str) -> list[Any]:
    if not value.strip():
        return []
    parsed = json.loads(value)
    if not isinstance(parsed, list):
        raise ValueError("value must be a JSON list")
    return parsed


def _rpc_candidates(chain_id: int, rpc_url: str = "") -> list[str]:
    if rpc_url.strip():
        return [rpc_url.strip()]
    return PUBLIC_RPC_URLS.get(int(chain_id), [])


def _rpc_call(
    *,
    chain_id: int,
    method: str,
    params: list[Any],
    rpc_url: str = "",
    timeout_seconds: int = 8,
) -> tuple[Any, str, list[dict[str, str]], int | None, int | None]:
    errors: list[dict[str, str]] = []
    candidates = _rpc_candidates(chain_id, rpc_url)
    if not candidates:
        raise RuntimeError(f"Unsupported chain_id={chain_id}; no public RPC configured.")

    for url in candidates:
        started = time.perf_counter()
        try:
            resp = requests.post(
                url,
                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                timeout=timeout_seconds,
            )
            latency_ms = int((time.perf_counter() - started) * 1000)
            resp.raise_for_status()
            payload = resp.json()
            if "error" in payload:
                raise RuntimeError(str(payload["error"]))
            block_number = None
            return payload.get("result"), url, errors, latency_ms, block_number
        except Exception as exc:
            errors.append({"rpc_url": url, "error": str(exc)[:500]})
    raise RuntimeError(json.dumps(errors, ensure_ascii=False))


def _rpc_result(
    *,
    tool: str,
    chain_id: int,
    address: str = "",
    rpc_url: str = "",
    block_number: Optional[int] = None,
    data: dict[str, Any] | None = None,
    risk_signals: list[dict[str, Any]] | None = None,
    limitations: list[str] | None = None,
    fallback_errors: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    return {
        "success": True,
        "tool": tool,
        "chain_id": int(chain_id),
        "address": address,
        "rpc_url": rpc_url,
        "block_number": block_number,
        "data": data or {},
        "risk_signals": risk_signals or [],
        "limitations": limitations or [
            "Public RPC was used; results are best-effort and may be rate-limited or non-archive.",
        ],
        "fallback_errors": fallback_errors or [],
        "error": None,
    }


def _error_result(
    tool: str,
    chain_id: int,
    address: str = "",
    error: str = "",
    rpc_url: str = "",
    fallback_errors: list[dict[str, str]] | None = None,
) -> str:
    return _json(
        {
            "success": False,
            "tool": tool,
            "chain_id": int(chain_id),
            "address": address,
            "rpc_url": rpc_url,
            "block_number": None,
            "data": {},
            "risk_signals": [],
            "limitations": [
                "Public RPC was used; failures may be caused by rate limits, unavailable archive data, or RPC instability.",
            ],
            "fallback_errors": fallback_errors or [],
            "error": error,
        }
    )


def _eth_call_data(selector: str, args: list[str] | None = None) -> str:
    return "0x" + selector.removeprefix("0x") + "".join(a.removeprefix("0x").rjust(64, "0") for a in (args or []))


def _decode_uint256(value: str) -> int | None:
    try:
        return int((value or "0x0"), 16)
    except Exception:
        return None


def _decode_string_result(value: str) -> str:
    raw = bytes.fromhex((value or "").removeprefix("0x"))
    if not raw:
        return ""
    # ABI dynamic string: offset, length, data
    if len(raw) >= 64:
        try:
            length = int.from_bytes(raw[32:64], "big")
            if 0 <= length <= len(raw[64:]):
                return raw[64 : 64 + length].decode("utf-8", errors="replace").strip("\x00")
        except Exception:
            pass
    return raw.rstrip(b"\x00").decode("utf-8", errors="replace").strip("\x00")


def _decode_reserves(value: str) -> dict[str, int | None]:
    raw = (value or "").removeprefix("0x")
    if len(raw) < 192:
        return {"reserve0": None, "reserve1": None, "block_timestamp_last": None}
    return {
        "reserve0": int(raw[0:64], 16),
        "reserve1": int(raw[64:128], 16),
        "block_timestamp_last": int(raw[128:192], 16),
    }


def _dex_defaults(chain_id: int) -> dict[str, str]:
    return UNISWAP_V2_DEFAULTS.get(int(chain_id), {})


def _resolve_dex_address(chain_id: int, key: str, value: str = "") -> str:
    if value.strip():
        return _normalize_address(value)
    default = _dex_defaults(chain_id).get(key, "")
    if not default:
        raise ValueError(f"{key} is required for chain_id={chain_id}; no default DEX config is defined.")
    return _normalize_address(default)


def _block_range_value(value: str | int) -> str:
    text = str(value).strip()
    if text in {"latest", "earliest", "pending"}:
        return text
    if text.startswith("0x"):
        int(text, 16)
        return text
    return hex(int(text))


@tool
def onchain_rpc_health(chain_id: int, rpc_url: str = "") -> str:
    """
    Check public RPC availability for a chain.
    """
    try:
        result, used_rpc, errors, latency_ms, _ = _rpc_call(
            chain_id=chain_id,
            rpc_url=rpc_url,
            method="eth_blockNumber",
            params=[],
        )
        return _json(
            {
                "success": True,
                "tool": "onchain_rpc_health",
                "chain_id": int(chain_id),
                "rpc_url": used_rpc,
                "block_number": int(result, 16),
                "latency_ms": latency_ms,
                "fallback_errors": errors,
                "error": None,
            }
        )
    except Exception as exc:
        return _error_result("onchain_rpc_health", chain_id, error=str(exc))


@tool
def fetch_runtime_bytecode(chain_id: int, address: str, block_number: Optional[int] = None, rpc_url: str = "") -> str:
    """
    Fetch runtime bytecode for an on-chain address using public RPC fallback.
    """
    try:
        addr = _normalize_address(address)
        result, used_rpc, errors, _, _ = _rpc_call(
            chain_id=chain_id,
            rpc_url=rpc_url,
            method="eth_getCode",
            params=[addr, _normalize_block(block_number)],
        )
        bytecode = str(result or "0x")
        data = {
            "bytecode": bytecode,
            "bytecode_len": max(0, (len(bytecode) - 2) // 2),
            "bytecode_sha256": "0x" + hashlib.sha256(bytecode.encode("utf-8")).hexdigest(),
            "is_contract": bool(bytecode and bytecode != "0x"),
        }
        signals = []
        if not data["is_contract"]:
            signals.append({"name": "not_a_contract", "severity": "high", "detail": "No runtime bytecode found at this address."})
        return _json(_rpc_result(
            tool="fetch_runtime_bytecode",
            chain_id=chain_id,
            address=addr,
            rpc_url=used_rpc,
            block_number=block_number,
            data=data,
            risk_signals=signals,
            fallback_errors=errors,
        ))
    except Exception as exc:
        return _error_result("fetch_runtime_bytecode", chain_id, address, str(exc))


@tool
def read_storage_slot(chain_id: int, address: str, slot: str, block_number: Optional[int] = None, rpc_url: str = "") -> str:
    """
    Read one raw storage slot from an on-chain contract.
    """
    try:
        addr = _normalize_address(address)
        slot_hex = slot if slot.startswith("0x") else hex(int(slot))
        slot_hex = "0x" + slot_hex.removeprefix("0x").rjust(64, "0")
        result, used_rpc, errors, _, _ = _rpc_call(
            chain_id=chain_id,
            rpc_url=rpc_url,
            method="eth_getStorageAt",
            params=[addr, slot_hex, _normalize_block(block_number)],
        )
        return _json(_rpc_result(
            tool="read_storage_slot",
            chain_id=chain_id,
            address=addr,
            rpc_url=used_rpc,
            block_number=block_number,
            data={"slot": slot_hex, "value": result},
            fallback_errors=errors,
        ))
    except Exception as exc:
        return _error_result("read_storage_slot", chain_id, address, str(exc))


@tool
def detect_eip1967_proxy(chain_id: int, address: str, block_number: Optional[int] = None, rpc_url: str = "") -> str:
    """
    Detect ERC-1967 proxy slots and verify whether implementation/beacon has code.
    """
    try:
        addr = _normalize_address(address)
        slots = {}
        used_rpc = ""
        errors: list[dict[str, str]] = []
        for key, slot in {
            "implementation": EIP1967_IMPLEMENTATION_SLOT,
            "admin": EIP1967_ADMIN_SLOT,
            "beacon": EIP1967_BEACON_SLOT,
        }.items():
            value, used_rpc, slot_errors, _, _ = _rpc_call(
                chain_id=chain_id,
                rpc_url=rpc_url or used_rpc,
                method="eth_getStorageAt",
                params=[addr, slot, _normalize_block(block_number)],
            )
            errors.extend(slot_errors)
            slots[key] = {"slot": slot, "raw": value, "address": _slot_to_address(str(value))}

        implementation = slots["implementation"]["address"]
        beacon = slots["beacon"]["address"]
        implementation_has_code = False
        beacon_has_code = False
        if implementation:
            code, used_rpc, code_errors, _, _ = _rpc_call(
                chain_id=chain_id,
                rpc_url=rpc_url or used_rpc,
                method="eth_getCode",
                params=[implementation, _normalize_block(block_number)],
            )
            errors.extend(code_errors)
            implementation_has_code = bool(code and code != "0x")
        if beacon:
            code, used_rpc, code_errors, _, _ = _rpc_call(
                chain_id=chain_id,
                rpc_url=rpc_url or used_rpc,
                method="eth_getCode",
                params=[beacon, _normalize_block(block_number)],
            )
            errors.extend(code_errors)
            beacon_has_code = bool(code and code != "0x")

        is_proxy = bool((implementation and implementation_has_code) or (beacon and beacon_has_code))
        signals = []
        if is_proxy:
            signals.append({
                "name": "eip1967_proxy_detected",
                "severity": "medium",
                "detail": "Audit must inspect the active implementation/beacon, not only the proxy address.",
            })
        return _json(_rpc_result(
            tool="detect_eip1967_proxy",
            chain_id=chain_id,
            address=addr,
            rpc_url=used_rpc,
            block_number=block_number,
            data={
                "is_proxy": is_proxy,
                "proxy_type": "eip1967" if is_proxy else "",
                "implementation": implementation,
                "implementation_has_code": implementation_has_code,
                "admin": slots["admin"]["address"],
                "beacon": beacon,
                "beacon_has_code": beacon_has_code,
                "slots": slots,
            },
            risk_signals=signals,
            fallback_errors=errors,
        ))
    except Exception as exc:
        return _error_result("detect_eip1967_proxy", chain_id, address, str(exc))


def _eth_call(chain_id: int, to: str, data: str, block_number: Optional[int], rpc_url: str = "") -> tuple[str, str, list[dict[str, str]]]:
    result, used_rpc, errors, _, _ = _rpc_call(
        chain_id=chain_id,
        rpc_url=rpc_url,
        method="eth_call",
        params=[{"to": to, "data": data}, _normalize_block(block_number)],
    )
    return str(result or "0x"), used_rpc, errors


@tool
def erc20_basic_info(chain_id: int, token: str, block_number: Optional[int] = None, rpc_url: str = "") -> str:
    """
    Read ERC-20 name, symbol, decimals, and totalSupply using eth_call.
    """
    try:
        token_addr = _normalize_address(token)
        errors: list[dict[str, str]] = []
        used_rpc = ""
        fields: dict[str, Any] = {}
        calls = {
            "name": "06fdde03",
            "symbol": "95d89b41",
            "decimals": "313ce567",
            "total_supply": "18160ddd",
        }
        call_errors: list[dict[str, str]] = []
        for field, selector in calls.items():
            try:
                raw, used_rpc, errs = _eth_call(chain_id, token_addr, _eth_call_data(selector), block_number, rpc_url or used_rpc)
                errors.extend(errs)
                if field in {"name", "symbol"}:
                    fields[field] = _decode_string_result(raw)
                else:
                    fields[field] = str(_decode_uint256(raw))
            except Exception as exc:
                call_errors.append({"field": field, "error": str(exc)[:500]})
                fields[field] = None

        return _json(_rpc_result(
            tool="erc20_basic_info",
            chain_id=chain_id,
            address=token_addr,
            rpc_url=used_rpc,
            block_number=block_number,
            data={"token": token_addr, **fields, "call_errors": call_errors},
            fallback_errors=errors,
        ))
    except Exception as exc:
        return _error_result("erc20_basic_info", chain_id, token, str(exc))


def _address_arg(address: str) -> str:
    return _normalize_address(address).removeprefix("0x").rjust(64, "0")


@tool
def erc20_balance_allowance_probe(
    chain_id: int,
    token: str,
    holder: str,
    spender: str = "",
    block_number: Optional[int] = None,
    rpc_url: str = "",
) -> str:
    """
    Read ERC-20 balanceOf(holder) and optional allowance(holder, spender).
    """
    try:
        token_addr = _normalize_address(token)
        holder_addr = _normalize_address(holder)
        used_rpc = ""
        errors: list[dict[str, str]] = []
        balance_raw, used_rpc, errs = _eth_call(
            chain_id,
            token_addr,
            _eth_call_data("70a08231", [_address_arg(holder_addr)]),
            block_number,
            rpc_url,
        )
        errors.extend(errs)
        data: dict[str, Any] = {
            "token": token_addr,
            "holder": holder_addr,
            "balance": str(_decode_uint256(balance_raw)),
        }
        if spender.strip():
            spender_addr = _normalize_address(spender)
            allowance_raw, used_rpc, errs = _eth_call(
                chain_id,
                token_addr,
                _eth_call_data("dd62ed3e", [_address_arg(holder_addr), _address_arg(spender_addr)]),
                block_number,
                rpc_url or used_rpc,
            )
            errors.extend(errs)
            data["spender"] = spender_addr
            data["allowance"] = str(_decode_uint256(allowance_raw))
        return _json(_rpc_result(
            tool="erc20_balance_allowance_probe",
            chain_id=chain_id,
            address=token_addr,
            rpc_url=used_rpc,
            block_number=block_number,
            data=data,
            fallback_errors=errors,
        ))
    except Exception as exc:
        return _error_result("erc20_balance_allowance_probe", chain_id, token, str(exc))


def _transfer_probe_source(token: str, sender: str, recipient: str, amount: str) -> str:
    return f"""
// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import "forge-std/Test.sol";

interface IERC20 {{
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}}

contract OnChainTransferProbeTest is Test {{
    address constant TOKEN = {token};
    address constant SENDER = {sender};
    address constant RECIPIENT = {recipient};
    uint256 constant AMOUNT = {amount};

    function testTransferProbe() public {{
        uint256 beforeSender = IERC20(TOKEN).balanceOf(SENDER);
        uint256 beforeRecipient = IERC20(TOKEN).balanceOf(RECIPIENT);
        vm.startPrank(SENDER);
        bool ok = IERC20(TOKEN).transfer(RECIPIENT, AMOUNT);
        vm.stopPrank();
        assertTrue(ok, "transfer returned false");
        assertLt(IERC20(TOKEN).balanceOf(SENDER), beforeSender, "sender balance did not decrease");
        assertGt(IERC20(TOKEN).balanceOf(RECIPIENT), beforeRecipient, "recipient balance did not increase");
    }}
}}
""".strip()


@tool
def query_contract_logs(
    chain_id: int,
    address: str,
    from_block: str,
    to_block: str = "latest",
    topics_json: str = "",
    max_logs: int = 50,
    rpc_url: str = "",
) -> str:
    """
    Query raw logs for a contract over a bounded block range.
    """
    try:
        addr = _normalize_address(address)
        topics = _json_or_empty_list(topics_json)
        params: dict[str, Any] = {
            "address": addr,
            "fromBlock": _block_range_value(from_block),
            "toBlock": _block_range_value(to_block),
        }
        if topics:
            params["topics"] = topics
        result, used_rpc, errors, _, _ = _rpc_call(
            chain_id=chain_id,
            rpc_url=rpc_url,
            method="eth_getLogs",
            params=[params],
            timeout_seconds=15,
        )
        logs = result if isinstance(result, list) else []
        limited = logs[: max(1, min(int(max_logs), 500))]
        signals = []
        if len(logs) > len(limited):
            signals.append({
                "name": "logs_truncated",
                "severity": "low",
                "detail": f"Returned {len(limited)} of {len(logs)} logs.",
            })
        return _json(_rpc_result(
            tool="query_contract_logs",
            chain_id=chain_id,
            address=addr,
            rpc_url=used_rpc,
            data={
                "from_block": params["fromBlock"],
                "to_block": params["toBlock"],
                "topics": topics,
                "log_count": len(logs),
                "returned_log_count": len(limited),
                "logs": limited,
            },
            risk_signals=signals,
            limitations=[
                "Public RPC eth_getLogs range limits vary by provider; large ranges may fail or be truncated.",
                "Logs are raw and should be decoded by the agent or a dedicated ABI-aware tool.",
            ],
            fallback_errors=errors,
        ))
    except Exception as exc:
        return _error_result("query_contract_logs", chain_id, address, str(exc))


@tool
def probe_contract_ownership(
    chain_id: int,
    address: str,
    block_number: Optional[int] = None,
    rpc_url: str = "",
) -> str:
    """
    Probe common ownership and role accessors such as owner(), getOwner(), admin(), and DEFAULT_ADMIN_ROLE.
    """
    try:
        addr = _normalize_address(address)
        calls = {
            "owner": "8da5cb5b",
            "get_owner": "893d20e8",
            "admin": "f851a440",
            "pending_owner": "e30c3978",
            "authority": "bf7e214f",
        }
        used_rpc = ""
        errors: list[dict[str, str]] = []
        results: dict[str, Any] = {}
        call_errors: list[dict[str, str]] = []
        owner_like_addresses: list[str] = []
        for field, selector in calls.items():
            try:
                raw, used_rpc, errs = _eth_call(chain_id, addr, _eth_call_data(selector), block_number, rpc_url or used_rpc)
                errors.extend(errs)
                decoded = _word_to_address(raw)
                results[field] = {"raw": raw, "address": decoded}
                if decoded:
                    owner_like_addresses.append(decoded)
            except Exception as exc:
                results[field] = {"raw": None, "address": None}
                call_errors.append({"field": field, "error": str(exc)[:500]})

        default_admin_role = "0x" + "0" * 64
        role_selector = "248a9ca3"
        try:
            raw, used_rpc, errs = _eth_call(
                chain_id,
                addr,
                _eth_call_data(role_selector, [default_admin_role]),
                block_number,
                rpc_url or used_rpc,
            )
            errors.extend(errs)
            results["default_admin_role_admin"] = {"raw": raw, "role": "0x" + raw.removeprefix("0x").rjust(64, "0")[-64:]}
        except Exception as exc:
            call_errors.append({"field": "default_admin_role_admin", "error": str(exc)[:500]})

        unique_addresses = sorted(set(owner_like_addresses))
        signals = []
        if unique_addresses:
            signals.append({
                "name": "owner_or_admin_detected",
                "severity": "medium",
                "detail": "The contract exposes owner/admin-like accessors; inspect privileged functions and timelocks.",
            })
        return _json(_rpc_result(
            tool="probe_contract_ownership",
            chain_id=chain_id,
            address=addr,
            rpc_url=used_rpc,
            block_number=block_number,
            data={
                "owner_like_addresses": unique_addresses,
                "calls": results,
                "call_errors": call_errors,
            },
            risk_signals=signals,
            limitations=[
                "Only common ownership/access-control selectors are probed.",
                "A missing owner() response does not prove the contract is permissionless.",
            ],
            fallback_errors=errors,
        ))
    except Exception as exc:
        return _error_result("probe_contract_ownership", chain_id, address, str(exc))


@tool
def scan_sensitive_storage_slots(
    chain_id: int,
    address: str,
    slots_json: str = "",
    block_number: Optional[int] = None,
    rpc_url: str = "",
) -> str:
    """
    Read common sensitive storage slots plus optional caller-supplied slots.
    """
    try:
        addr = _normalize_address(address)
        supplied = _json_or_empty_list(slots_json)
        slots: list[dict[str, str]] = [
            {"name": "slot_0", "slot": "0x0"},
            {"name": "slot_1", "slot": "0x1"},
            {"name": "slot_2", "slot": "0x2"},
            {"name": "eip1967_implementation", "slot": EIP1967_IMPLEMENTATION_SLOT},
            {"name": "eip1967_admin", "slot": EIP1967_ADMIN_SLOT},
            {"name": "eip1967_beacon", "slot": EIP1967_BEACON_SLOT},
        ]
        for item in supplied:
            if isinstance(item, dict):
                slots.append({"name": str(item.get("name") or item.get("slot") or "custom"), "slot": str(item.get("slot"))})
            else:
                slots.append({"name": str(item), "slot": str(item)})

        seen: set[str] = set()
        readings = []
        used_rpc = ""
        errors: list[dict[str, str]] = []
        signals = []
        for item in slots:
            slot = item["slot"]
            slot_hex = slot if slot.startswith("0x") else hex(int(slot))
            slot_hex = "0x" + slot_hex.removeprefix("0x").rjust(64, "0")
            if slot_hex in seen:
                continue
            seen.add(slot_hex)
            value, used_rpc, errs, _, _ = _rpc_call(
                chain_id=chain_id,
                rpc_url=rpc_url or used_rpc,
                method="eth_getStorageAt",
                params=[addr, slot_hex, _normalize_block(block_number)],
            )
            errors.extend(errs)
            as_address = _slot_to_address(str(value))
            non_zero = int(str(value or "0x0"), 16) != 0
            readings.append({
                "name": item["name"],
                "slot": slot_hex,
                "value": value,
                "as_address": as_address,
                "non_zero": non_zero,
            })
            if item["name"].startswith("eip1967") and as_address:
                signals.append({
                    "name": f"{item['name']}_set",
                    "severity": "medium",
                    "detail": f"{item['name']} points to {as_address}.",
                })

        return _json(_rpc_result(
            tool="scan_sensitive_storage_slots",
            chain_id=chain_id,
            address=addr,
            rpc_url=used_rpc,
            block_number=block_number,
            data={"slots": readings},
            risk_signals=signals,
            limitations=[
                "Storage layout is contract-specific; these readings are hints, not decoded state.",
            ],
            fallback_errors=errors,
        ))
    except Exception as exc:
        return _error_result("scan_sensitive_storage_slots", chain_id, address, str(exc))


@tool
def detect_uniswap_v2_liquidity(
    chain_id: int,
    token: str,
    factory: str = "",
    base_asset: str = "",
    block_number: Optional[int] = None,
    rpc_url: str = "",
) -> str:
    """
    Detect UniswapV2-compatible token/base pair and read reserves.
    """
    try:
        token_addr = _normalize_address(token)
        factory_addr = _resolve_dex_address(chain_id, "factory", factory)
        base_addr = _resolve_dex_address(chain_id, "base_asset", base_asset)
        data = _eth_call_data("e6a43905", [_address_arg(token_addr), _address_arg(base_addr)])
        raw_pair, used_rpc, errors = _eth_call(chain_id, factory_addr, data, block_number, rpc_url)
        pair = _word_to_address(raw_pair)
        pair_has_code = False
        reserves: dict[str, Any] | None = None
        token0 = None
        token1 = None
        if pair:
            code, used_rpc, code_errors, _, _ = _rpc_call(
                chain_id=chain_id,
                rpc_url=rpc_url or used_rpc,
                method="eth_getCode",
                params=[pair, _normalize_block(block_number)],
            )
            errors.extend(code_errors)
            pair_has_code = bool(code and code != "0x")
        if pair and pair_has_code:
            raw_reserves, used_rpc, errs = _eth_call(chain_id, pair, _eth_call_data("0902f1ac"), block_number, rpc_url or used_rpc)
            errors.extend(errs)
            reserves = _decode_reserves(raw_reserves)
            raw_token0, used_rpc, errs = _eth_call(chain_id, pair, _eth_call_data("0dfe1681"), block_number, rpc_url or used_rpc)
            errors.extend(errs)
            raw_token1, used_rpc, errs = _eth_call(chain_id, pair, _eth_call_data("d21220a7"), block_number, rpc_url or used_rpc)
            errors.extend(errs)
            token0 = _word_to_address(raw_token0)
            token1 = _word_to_address(raw_token1)

        reserve_token = None
        reserve_base = None
        if reserves and token0 and token1:
            if token0 == token_addr:
                reserve_token = reserves["reserve0"]
                reserve_base = reserves["reserve1"]
            elif token1 == token_addr:
                reserve_token = reserves["reserve1"]
                reserve_base = reserves["reserve0"]

        signals = []
        if not pair or not pair_has_code:
            signals.append({
                "name": "no_v2_liquidity_pair",
                "severity": "medium",
                "detail": "No UniswapV2-compatible pair with the configured base asset was found.",
            })
        elif reserve_token == 0 or reserve_base == 0:
            signals.append({
                "name": "empty_v2_liquidity",
                "severity": "medium",
                "detail": "Pair exists but one side of reserves is zero.",
            })

        defaults = _dex_defaults(chain_id)
        return _json(_rpc_result(
            tool="detect_uniswap_v2_liquidity",
            chain_id=chain_id,
            address=token_addr,
            rpc_url=used_rpc,
            block_number=block_number,
            data={
                "dex": defaults.get("name", "custom UniswapV2-compatible DEX"),
                "factory": factory_addr,
                "base_asset": base_addr,
                "pair": pair,
                "pair_has_code": pair_has_code,
                "token0": token0,
                "token1": token1,
                "reserves": reserves,
                "reserve_token": reserve_token,
                "reserve_base": reserve_base,
            },
            risk_signals=signals,
            limitations=[
                "Only one UniswapV2-compatible factory/base asset pair is checked.",
                "Liquidity existence does not prove buy/sell success.",
            ],
            fallback_errors=errors,
        ))
    except Exception as exc:
        return _error_result("detect_uniswap_v2_liquidity", chain_id, token, str(exc))


def _v2_swap_probe_source(router: str, token: str, base_asset: str, buyer: str, recipient: str, amount_in_wei: str, sell_bps: int) -> str:
    return f"""
// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.23;

import "forge-std/Test.sol";

interface IERC20 {{
    function balanceOf(address account) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
}}

interface IUniswapV2Router {{
    function WETH() external pure returns (address);
    function swapExactETHForTokensSupportingFeeOnTransferTokens(
        uint amountOutMin,
        address[] calldata path,
        address to,
        uint deadline
    ) external payable;
    function swapExactTokensForETHSupportingFeeOnTransferTokens(
        uint amountIn,
        uint amountOutMin,
        address[] calldata path,
        address to,
        uint deadline
    ) external;
}}

contract V2BuySellProbeTest is Test {{
    address constant ROUTER = {router};
    address constant TOKEN = {token};
    address constant BASE = {base_asset};
    address constant BUYER = {buyer};
    address constant RECIPIENT = {recipient};
    uint256 constant AMOUNT_IN = {amount_in_wei};
    uint256 constant SELL_BPS = {sell_bps};

    function testBuyAndSellProbe() public {{
        vm.deal(BUYER, AMOUNT_IN);
        address[] memory buyPath = new address[](2);
        buyPath[0] = BASE;
        buyPath[1] = TOKEN;
        vm.startPrank(BUYER);
        IUniswapV2Router(ROUTER).swapExactETHForTokensSupportingFeeOnTransferTokens{{value: AMOUNT_IN}}(
            0,
            buyPath,
            BUYER,
            block.timestamp + 300
        );
        uint256 tokenBalance = IERC20(TOKEN).balanceOf(BUYER);
        assertGt(tokenBalance, 0, "buy produced no tokens");
        uint256 sellAmount = tokenBalance * SELL_BPS / 10000;
        assertGt(sellAmount, 0, "sell amount is zero");
        IERC20(TOKEN).approve(ROUTER, sellAmount);
        address[] memory sellPath = new address[](2);
        sellPath[0] = TOKEN;
        sellPath[1] = BASE;
        uint256 ethBefore = BUYER.balance;
        IUniswapV2Router(ROUTER).swapExactTokensForETHSupportingFeeOnTransferTokens(
            sellAmount,
            0,
            sellPath,
            RECIPIENT,
            block.timestamp + 300
        );
        vm.stopPrank();
        assertGt(RECIPIENT.balance + BUYER.balance, ethBefore, "sell returned no native asset");
    }}
}}
""".strip()


@tool
def simulate_uniswap_v2_buy_sell_on_fork(
    chain_id: int,
    token: str,
    buyer: str,
    amount_in_wei: str,
    router: str = "",
    base_asset: str = "",
    recipient: str = "",
    sell_bps: int = 5000,
    block_number: Optional[int] = None,
    rpc_url: str = "",
) -> str:
    """
    Simulate a UniswapV2-compatible buy then sell path on a Foundry fork.
    """
    try:
        token_addr = _normalize_address(token)
        router_addr = _resolve_dex_address(chain_id, "router", router)
        base_addr = _resolve_dex_address(chain_id, "base_asset", base_asset)
        buyer_addr = _normalize_address(buyer)
        recipient_addr = _normalize_address(recipient) if recipient.strip() else buyer_addr
        amount = str(int(amount_in_wei))
        bps = max(1, min(int(sell_bps), 10000))
        health = json.loads(onchain_rpc_health.func(chain_id=chain_id, rpc_url=rpc_url))
        if not health.get("success"):
            return _error_result("simulate_uniswap_v2_buy_sell_on_fork", chain_id, token_addr, str(health.get("error")))
        used_rpc = health["rpc_url"]
        probe = _v2_swap_probe_source(router_addr, token_addr, base_addr, buyer_addr, recipient_addr, amount, bps)
        raw = _registry().invoke(
            "run_forge_test",
            poc_source=probe,
            target_contract_source="",
            eth_rpc_url=used_rpc,
            fork_block_number=block_number,
            timeout_seconds=90,
        )
        sandbox = json.loads(raw)
        success = bool(sandbox.get("success"))
        signals = []
        if not success:
            signals.append({
                "name": "v2_buy_sell_probe_failed",
                "severity": "high",
                "detail": str(sandbox.get("compiler_errors") or sandbox.get("error") or sandbox.get("stdout") or "")[:500],
            })
        return _json(_rpc_result(
            tool="simulate_uniswap_v2_buy_sell_on_fork",
            chain_id=chain_id,
            address=token_addr,
            rpc_url=used_rpc,
            block_number=block_number,
            data={
                "token": token_addr,
                "router": router_addr,
                "base_asset": base_addr,
                "buyer": buyer_addr,
                "recipient": recipient_addr,
                "amount_in_wei": amount,
                "sell_bps": bps,
                "buy_sell_success": success,
                "sandbox_result": sandbox,
            },
            risk_signals=signals,
            limitations=[
                "This uses a local Foundry fork and a UniswapV2-compatible native-asset route only.",
                "A successful probe does not guarantee future sellability; owner-controlled state can change.",
            ],
        ))
    except Exception as exc:
        return _error_result("simulate_uniswap_v2_buy_sell_on_fork", chain_id, token, str(exc))


@tool
def simulate_transfer_on_fork(
    chain_id: int,
    token: str,
    sender: str,
    recipient: str,
    amount: str,
    block_number: Optional[int] = None,
    rpc_url: str = "",
) -> str:
    """
    Simulate an ERC-20 transfer on a Foundry fork using public RPC.
    """
    try:
        token_addr = _normalize_address(token)
        sender_addr = _normalize_address(sender)
        recipient_addr = _normalize_address(recipient)
        health = json.loads(onchain_rpc_health.func(chain_id=chain_id, rpc_url=rpc_url))
        if not health.get("success"):
            return _error_result("simulate_transfer_on_fork", chain_id, token_addr, str(health.get("error")))
        used_rpc = health["rpc_url"]
        probe = _transfer_probe_source(token_addr, sender_addr, recipient_addr, str(int(amount)))
        raw = _registry().invoke(
            "run_forge_test",
            poc_source=probe,
            target_contract_source="",
            eth_rpc_url=used_rpc,
            fork_block_number=block_number,
            timeout_seconds=60,
        )
        sandbox = json.loads(raw)
        success = bool(sandbox.get("success"))
        signals = []
        if not success:
            signals.append({
                "name": "fork_transfer_failed",
                "severity": "high",
                "detail": str(sandbox.get("compiler_errors") or sandbox.get("error") or sandbox.get("stdout") or "")[:500],
            })
        return _json(_rpc_result(
            tool="simulate_transfer_on_fork",
            chain_id=chain_id,
            address=token_addr,
            rpc_url=used_rpc,
            block_number=block_number,
            data={
                "token": token_addr,
                "sender": sender_addr,
                "recipient": recipient_addr,
                "amount": str(amount),
                "transfer_success": success,
                "sandbox_result": sandbox,
            },
            risk_signals=signals,
            limitations=[
                "Public RPC and Foundry fork were used; result is best-effort.",
                "This probe impersonates the sender in a local fork and does not prove DEX sellability.",
            ],
        ))
    except Exception as exc:
        return _error_result("simulate_transfer_on_fork", chain_id, token, str(exc))


@tool
def detect_honeypot_like_erc20(
    chain_id: int,
    token: str,
    holder: str = "",
    pair_or_recipient: str = "",
    amount: str = "1",
    block_number: Optional[int] = None,
    rpc_url: str = "",
) -> str:
    """
    Best-effort ERC-20 deception probe using public RPC, proxy detection, and optional fork transfer simulation.
    """
    try:
        token_addr = _normalize_address(token)
        signals: list[dict[str, Any]] = []
        limitations = [
            "Public RPC was used; result is a best-effort runtime probe.",
            "This first-pass detector does not perform full DEX buy/sell routing.",
        ]
        bytecode = json.loads(fetch_runtime_bytecode.func(chain_id=chain_id, address=token_addr, block_number=block_number, rpc_url=rpc_url))
        proxy = json.loads(detect_eip1967_proxy.func(chain_id=chain_id, address=token_addr, block_number=block_number, rpc_url=rpc_url))
        info = json.loads(erc20_basic_info.func(chain_id=chain_id, token=token_addr, block_number=block_number, rpc_url=rpc_url))

        for result in (bytecode, proxy, info):
            signals.extend(result.get("risk_signals") or [])
            limitations.extend(result.get("limitations") or [])

        transfer = None
        if holder.strip() and pair_or_recipient.strip():
            transfer = json.loads(simulate_transfer_on_fork.func(
                chain_id=chain_id,
                token=token_addr,
                sender=holder,
                recipient=pair_or_recipient,
                amount=amount,
                block_number=block_number,
                rpc_url=rpc_url,
            ))
            signals.extend(transfer.get("risk_signals") or [])

        honeypot_suspected = any(str(sig.get("severity")) == "high" for sig in signals)
        return _json(_rpc_result(
            tool="detect_honeypot_like_erc20",
            chain_id=chain_id,
            address=token_addr,
            rpc_url=bytecode.get("rpc_url") or proxy.get("rpc_url") or info.get("rpc_url") or "",
            block_number=block_number,
            data={
                "honeypot_suspected": honeypot_suspected,
                "bytecode": bytecode.get("data"),
                "proxy": proxy.get("data"),
                "erc20": info.get("data"),
                "transfer_probe": transfer.get("data") if isinstance(transfer, dict) else None,
            },
            risk_signals=signals,
            limitations=sorted(set(limitations)),
        ))
    except Exception as exc:
        return _error_result("detect_honeypot_like_erc20", chain_id, token, str(exc))


@tool
def comprehensive_token_runtime_probe(
    chain_id: int,
    token: str,
    holder: str = "",
    pair_or_recipient: str = "",
    dex_buyer: str = "",
    dex_amount_in_wei: str = "",
    factory: str = "",
    router: str = "",
    base_asset: str = "",
    block_number: Optional[int] = None,
    rpc_url: str = "",
) -> str:
    """
    Aggregate on-chain token probes: bytecode, proxy, ownership, storage, ERC-20, liquidity, and optional fork simulations.
    """
    try:
        token_addr = _normalize_address(token)
        signals: list[dict[str, Any]] = []
        limitations = [
            "This aggregate is best-effort and combines public RPC probes with optional fork simulations.",
        ]

        bytecode = json.loads(fetch_runtime_bytecode.func(chain_id=chain_id, address=token_addr, block_number=block_number, rpc_url=rpc_url))
        proxy = json.loads(detect_eip1967_proxy.func(chain_id=chain_id, address=token_addr, block_number=block_number, rpc_url=rpc_url))
        ownership = json.loads(probe_contract_ownership.func(chain_id=chain_id, address=token_addr, block_number=block_number, rpc_url=rpc_url))
        storage = json.loads(scan_sensitive_storage_slots.func(chain_id=chain_id, address=token_addr, block_number=block_number, rpc_url=rpc_url))
        erc20 = json.loads(erc20_basic_info.func(chain_id=chain_id, token=token_addr, block_number=block_number, rpc_url=rpc_url))
        liquidity = json.loads(detect_uniswap_v2_liquidity.func(
            chain_id=chain_id,
            token=token_addr,
            factory=factory,
            base_asset=base_asset,
            block_number=block_number,
            rpc_url=rpc_url,
        ))

        results = [bytecode, proxy, ownership, storage, erc20, liquidity]
        transfer = None
        if holder.strip() and pair_or_recipient.strip():
            transfer = json.loads(simulate_transfer_on_fork.func(
                chain_id=chain_id,
                token=token_addr,
                sender=holder,
                recipient=pair_or_recipient,
                amount="1",
                block_number=block_number,
                rpc_url=rpc_url,
            ))
            results.append(transfer)

        buy_sell = None
        if dex_buyer.strip() and dex_amount_in_wei.strip():
            buy_sell = json.loads(simulate_uniswap_v2_buy_sell_on_fork.func(
                chain_id=chain_id,
                token=token_addr,
                buyer=dex_buyer,
                amount_in_wei=dex_amount_in_wei,
                router=router,
                base_asset=base_asset,
                block_number=block_number,
                rpc_url=rpc_url,
            ))
            results.append(buy_sell)

        for result in results:
            signals.extend(result.get("risk_signals") or [])
            limitations.extend(result.get("limitations") or [])

        severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        max_severity = "none"
        for signal in signals:
            severity = str(signal.get("severity") or "low")
            if severity_order.get(severity, 0) > severity_order.get(max_severity, 0):
                max_severity = severity

        return _json(_rpc_result(
            tool="comprehensive_token_runtime_probe",
            chain_id=chain_id,
            address=token_addr,
            rpc_url=bytecode.get("rpc_url") or liquidity.get("rpc_url") or "",
            block_number=block_number,
            data={
                "max_severity": max_severity,
                "bytecode": bytecode.get("data"),
                "proxy": proxy.get("data"),
                "ownership": ownership.get("data"),
                "storage": storage.get("data"),
                "erc20": erc20.get("data"),
                "liquidity": liquidity.get("data"),
                "transfer_probe": transfer.get("data") if isinstance(transfer, dict) else None,
                "buy_sell_probe": buy_sell.get("data") if isinstance(buy_sell, dict) else None,
            },
            risk_signals=signals,
            limitations=sorted(set(limitations)),
        ))
    except Exception as exc:
        return _error_result("comprehensive_token_runtime_probe", chain_id, token, str(exc))


ONCHAIN_TOOLS = [
    onchain_rpc_health,
    fetch_runtime_bytecode,
    read_storage_slot,
    detect_eip1967_proxy,
    erc20_basic_info,
    erc20_balance_allowance_probe,
    query_contract_logs,
    probe_contract_ownership,
    scan_sensitive_storage_slots,
    detect_uniswap_v2_liquidity,
    simulate_transfer_on_fork,
    simulate_uniswap_v2_buy_sell_on_fork,
    detect_honeypot_like_erc20,
    comprehensive_token_runtime_probe,
]
