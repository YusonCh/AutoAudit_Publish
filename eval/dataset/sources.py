"""
Data source definitions and contracts for AutoAudit evaluation.

Each source knows how to discover contracts, load their Solidity source,
and (optionally) attach ground-truth annotations.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

# Allow running this file directly for testing
_EVAL_DIR = Path(__file__).resolve().parent.parent
if str(_EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(_EVAL_DIR))

from eval.config import CONTRACTS_DIR, DATASET_SOURCES, METADATA_DIR, ROOT_DIR
from eval.dataset.ground_truth import ContractGroundTruth, VulnAnnotation


# ---------------------------------------------------------------------------
# Abstract base
# ---------------------------------------------------------------------------

class DataSource(ABC):
    """Abstract data source — one per contract collection."""

    def __init__(self, spec: dict[str, Any]) -> None:
        self.name: str = spec["name"]
        self.label: str = spec.get("label", self.name)
        self.url: str | None = spec.get("url")
        self.is_git_repo: bool = spec.get("is_git_repo", False)
        self.contracts_dir: Path = Path(spec["contracts_dir"])
        self.metadata_dir: Path = Path(spec["metadata_dir"])
        self.has_ground_truth: bool = spec.get("has_ground_truth", False)
        self.gt_quality: str = spec.get("ground_truth_quality", "none")
        self.estimated_count: int = spec.get("estimated_count", 0)
        self.is_safe_source: bool = spec.get("is_safe", False)
        self.is_default_source: bool = spec.get("is_default", False)

    @abstractmethod
    def discover(self) -> list[Path]:
        """Return list of .sol file paths in this source."""
        ...

    @abstractmethod
    def load_ground_truth(self, contract_path: Path) -> ContractGroundTruth | None:
        """Load (or construct) ground truth for a single contract."""
        ...

    def read_contract(self, path: Path) -> str:
        return path.read_text(encoding="utf-8", errors="replace")

    def fetch(self) -> bool:
        """Acquire the dataset (clone repo, download files, etc.). Return True on success."""
        if not self.is_git_repo or not self.url:
            return False
        target = self.contracts_dir
        if target.exists() and any(target.iterdir()):
            print(f"  [{self.name}] already exists — skip clone")
            return True
        target.parent.mkdir(parents=True, exist_ok=True)
        print(f"  [{self.name}] cloning {self.url} → {target}")
        try:
            subprocess.run(
                ["git", "clone", "--depth", "1", self.url, str(target)],
                check=True,
                capture_output=True,
                timeout=300,
            )
            return True
        except subprocess.CalledProcessError as e:
            print(f"  [{self.name}] clone failed: {e.stderr.decode()[:300]}")
            return False


# ---------------------------------------------------------------------------
# Built-in sources
# ---------------------------------------------------------------------------

class SWCSource(DataSource):
    """SWC Registry — ~40 contracts, each with vulnerability metadata."""

    SWC_SOL_PATTERN = re.compile(r"\.sol$")

    def discover(self) -> list[Path]:
        if not self.contracts_dir.exists():
            return []
        return sorted(
            p for p in self.contracts_dir.rglob("*.sol")
            if p.is_file()
            and self.SWC_SOL_PATTERN.search(p.name)
            and "test" not in p.parts
            and "Migrations" not in p.name
        )

    def load_ground_truth(self, contract_path: Path) -> ContractGroundTruth | None:
        contract_id = f"swc-{contract_path.stem}"
        source_code = self.read_contract(contract_path)

        # Try to find a matching metadata entry from SWC entries
        meta_json = self.metadata_dir / f"{contract_id}.json"
        if meta_json.exists():
            return ContractGroundTruth.load(meta_json)

        # Fallback: scrape SWC number from path and build annotation
        swc_match = re.search(r"SWC-?(\d+)", source_code, re.IGNORECASE)
        swc_num = swc_match.group(1) if swc_match else contract_path.stem.replace("_", "-")

        swc_vuln_map: dict[str, tuple[str, str, str]] = {
            "107": ("reentrancy", "high", "CWE-841"),
            "101": ("arithmetic", "medium", "CWE-682"),
            "103": ("weak_randomness", "medium", "CWE-330"),
            "104": ("access_control", "high", "CWE-284"),
            "105": ("access_control", "medium", "CWE-284"),
            "106": ("access_control", "high", "CWE-284"),
            "112": ("delegatecall", "high", "CWE-829"),
            "113": ("weak_randomness", "medium", "CWE-330"),
            "114": ("access_control", "high", "CWE-284"),
            "115": ("tx_origin_auth", "high", "CWE-284"),
            "116": ("arithmetic", "medium", "CWE-682"),
            "117": ("reentrancy", "high", "CWE-841"),
            "118": ("access_control", "medium", "CWE-284"),
            "119": ("access_control", "medium", "CWE-284"),
            "120": ("access_control", "medium", "CWE-284"),
            "124": ("arithmetic", "low", "CWE-682"),
            "127": ("access_control", "medium", "CWE-284"),
            "128": ("weak_randomness", "medium", "CWE-330"),
            "129": ("arithmetic", "low", "CWE-682"),
            "130": ("access_control", "low", "CWE-284"),
            "131": ("arithmetic", "low", "CWE-682"),
            "132": ("delegatecall", "high", "CWE-829"),
            "133": ("arithmetic", "low", "CWE-682"),
            "134": ("weak_randomness", "low", "CWE-330"),
            "135": ("reentrancy", "high", "CWE-841"),
            "136": ("access_control", "low", "CWE-284"),
        }

        vuln_type, severity, cwe = swc_vuln_map.get(
            swc_num, ("unknown", "medium", "")
        )

        return ContractGroundTruth(
            contract_id=contract_id,
            source_path=str(contract_path.relative_to(self.contracts_dir)),
            source_code=source_code,
            solidity_version="0.8.0",
            vulnerabilities=[
                VulnAnnotation(
                    vuln_type=vuln_type,
                    severity=severity,
                    cwe_id=cwe,
                    description=f"SWC-{swc_num} — see SWC Registry for details",
                )
            ],
            is_safe=False,
            source=self.name,
            metadata={"swc_id": f"SWC-{swc_num}"},
        )


class EthernautSource(DataSource):
    """Ethernaut challenges — each level has known vulnerability + solution."""

    def discover(self) -> list[Path]:
        if not self.contracts_dir.exists():
            return []
        sol_files: list[Path] = []
        for p in self.contracts_dir.rglob("*.sol"):
            if not p.is_file():
                continue
            # Skip test files, factories, and helper contracts
            parts = set(p.parts)
            if "test" in parts:
                continue
            if p.name.endswith("Factory.sol") or p.name.endswith("Attack.sol"):
                continue
            sol_files.append(p)
        return sorted(sol_files)

    def load_ground_truth(self, contract_path: Path) -> ContractGroundTruth | None:
        contract_id = f"ethernaut-{contract_path.stem}"
        source_code = self.read_contract(contract_path)

        # Ethernaut level → vuln type mapping
        level_vuln_map: dict[str, tuple[str, str]] = {
            "Fallback": ("access_control", "medium"),
            "Fallout": ("access_control", "high"),
            "CoinFlip": ("weak_randomness", "medium"),
            "Telephone": ("tx_origin_auth", "medium"),
            "Token": ("arithmetic", "medium"),
            "Delegation": ("delegatecall", "high"),
            "Force": ("selfdestruct", "medium"),
            "Vault": ("access_control", "medium"),
            "King": ("access_control", "medium"),
            "Reentrance": ("reentrancy", "high"),
            "Elevator": ("access_control", "medium"),
            "Privacy": ("access_control", "medium"),
            "GatekeeperOne": ("access_control", "medium"),
            "GatekeeperTwo": ("access_control", "medium"),
            "NaughtCoin": ("access_control", "medium"),
            "Preservation": ("delegatecall", "high"),
            "Recovery": ("access_control", "medium"),
            "MagicNumber": ("access_control", "low"),
            "AlienCodex": ("access_control", "high"),
            "Denial": ("access_control", "medium"),
            "Shop": ("access_control", "medium"),
            "Dex": ("arithmetic", "medium"),
            "DexTwo": ("arithmetic", "medium"),
            "PuzzleWallet": ("delegatecall", "high"),
            "Motorbike": ("delegatecall", "high"),
            "DoubleEntryPoint": ("access_control", "medium"),
            "GoodSamaritan": ("access_control", "medium"),
            "GatekeeperThree": ("access_control", "medium"),
        }

        stem = contract_path.stem
        vuln_type, severity = level_vuln_map.get(stem, ("unknown", "medium"))

        return ContractGroundTruth(
            contract_id=contract_id,
            source_path=str(contract_path.relative_to(self.contracts_dir)),
            source_code=source_code,
            solidity_version="0.8.0",
            vulnerabilities=[
                VulnAnnotation(
                    vuln_type=vuln_type,
                    severity=severity,
                    description=f"Ethernaut level: {stem}",
                )
            ],
            is_safe=False,
            source=self.name,
            metadata={"level": stem},
        )


class DeFiHackSource(DataSource):
    """DeFiHackLabs — reproductions of historical DeFi exploits."""

    def discover(self) -> list[Path]:
        if not self.contracts_dir.exists():
            return []
        sol_files: list[Path] = []
        for p in self.contracts_dir.rglob("*.sol"):
            if not p.is_file():
                continue
            if "test" in p.parts or "node_modules" in p.parts:
                continue
            sol_files.append(p)
        return sorted(sol_files)

    def load_ground_truth(self, contract_path: Path) -> ContractGroundTruth | None:
        contract_id = f"defihack-{contract_path.stem}"
        source_code = self.read_contract(contract_path)

        # Heuristic: infer vuln type from path and content
        content_lower = source_code.lower()
        path_lower = str(contract_path).lower()

        vuln_type = "unknown"
        severity = "high"

        if "reentran" in content_lower or "reentran" in path_lower:
            vuln_type = "reentrancy"
        elif "flash" in content_lower or "flash" in path_lower:
            vuln_type = "flashloan"
        elif "oracle" in content_lower or "price" in path_lower:
            vuln_type = "oracle_manipulation"
        elif "access" in path_lower or "ownable" in path_lower:
            vuln_type = "access_control"
        elif "delegatecall" in content_lower:
            vuln_type = "delegatecall"

        return ContractGroundTruth(
            contract_id=contract_id,
            source_path=str(contract_path.relative_to(self.contracts_dir)),
            source_code=source_code,
            solidity_version="0.8.0",
            vulnerabilities=[
                VulnAnnotation(
                    vuln_type=vuln_type,
                    severity=severity,
                    description=f"DeFiHackLabs reproduction: {contract_path.stem}",
                )
            ],
            is_safe=False,
            source=self.name,
        )


class SafeSource(DataSource):
    """Known-safe contracts (OpenZeppelin, etc.) — used for false-positive testing."""

    def discover(self) -> list[Path]:
        if not self.contracts_dir.exists():
            return []
        sol_files: list[Path] = []
        skip_dirs = {"mocks", "test", "tests", "examples", "interfaces", "utils"}
        for p in self.contracts_dir.rglob("*.sol"):
            if not p.is_file():
                continue
            parts = set(p.parts)
            if skip_dirs & parts:
                continue
            if "Migrations" in p.name:
                continue
            sol_files.append(p)
        return sorted(sol_files)

    def load_ground_truth(self, contract_path: Path) -> ContractGroundTruth | None:
        contract_id = f"safe-{contract_path.stem}"
        source_code = self.read_contract(contract_path)
        return ContractGroundTruth.make_safe(
            contract_id=contract_id,
            source_code=source_code,
            source=self.name,
            source_path=str(contract_path.relative_to(self.contracts_dir)),
        )


class InjectedSource(DataSource):
    """Synthetic contracts with injected vulnerabilities — precise ground truth."""

    def discover(self) -> list[Path]:
        if not self.contracts_dir.exists():
            return []
        return sorted(p for p in self.contracts_dir.rglob("*.sol") if p.is_file())

    def load_ground_truth(self, contract_path: Path) -> ContractGroundTruth | None:
        # Metadata is always written alongside injected contracts
        meta_path = self.metadata_dir / f"{contract_path.stem}.json"
        if meta_path.exists():
            gt = ContractGroundTruth.load(meta_path)
            # Ensure source_code is populated from the actual file
            if not gt.source_code:
                gt.source_code = self.read_contract(contract_path)
            return gt

        # Fallback — shouldn't happen for injected contracts
        source_code = self.read_contract(contract_path)
        return ContractGroundTruth(
            contract_id=f"inj-{contract_path.stem}",
            source_path=str(contract_path.relative_to(self.contracts_dir)),
            source_code=source_code,
            is_safe=False,
            source=self.name,
        )


class DataContractsSource(DataSource):
    """Extracted Solidity contracts from RAG knowledge base — 706 contracts.

    Contracts are stored as flat .sol files with matching metadata JSONs
    keyed by file stem (e.g. ``001.sol`` ↔ ``001.json``).
    """

    def discover(self) -> list[Path]:
        if not self.contracts_dir.exists():
            return []
        return sorted(p for p in self.contracts_dir.glob("*.sol") if p.is_file())

    def load_ground_truth(self, contract_path: Path) -> ContractGroundTruth | None:
        meta_path = self.metadata_dir / f"{contract_path.stem}.json"
        if meta_path.exists():
            gt = ContractGroundTruth.load(meta_path)
            gt.contract_id = f"{self.name}-{contract_path.stem}"
            if not gt.source_code:
                gt.source_code = self.read_contract(contract_path)
            return gt

        # Fallback for contracts without metadata (shouldn't happen)
        source_code = self.read_contract(contract_path)
        return ContractGroundTruth(
            contract_id=f"{self.name}-{contract_path.stem}",
            source_path=str(contract_path.relative_to(self.contracts_dir)),
            source_code=source_code,
            is_safe=False,
            source=self.name,
        )


class RAGDataSource(DataSource):
    """Existing RAG knowledge-base JSON records repurposed as eval contracts."""

    def discover(self) -> list[Path]:
        if not self.contracts_dir.exists():
            return []
        return sorted(self.contracts_dir.glob("*.json"))

    def load_ground_truth(self, json_path: Path) -> ContractGroundTruth | None:
        try:
            data = json.loads(json_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

        # Extract Solidity from poc_template field (common in RAG records)
        source_code = data.get("poc_template", "")
        if not source_code:
            # Some records store code differently
            source_code = data.get("code", data.get("source", ""))

        contract_id = f"rag-{json_path.stem}"
        vuln_type = data.get("vuln_type", "unknown")
        severity = self._map_severity(data.get("severity", "high"))

        return ContractGroundTruth(
            contract_id=contract_id,
            source_path=str(json_path.relative_to(self.contracts_dir)),
            source_code=source_code,
            solidity_version="0.8.20",
            vulnerabilities=[
                VulnAnnotation(
                    vuln_type=vuln_type,
                    severity=severity,
                    description=data.get("description", data.get("title", "")),
                    poc_code=source_code,
                )
            ],
            is_safe=False,
            source=self.name,
            metadata={
                "attack_primitives": data.get("attack_primitives", []),
                "protocol_name": data.get("protocol_name", ""),
            },
        )

    @staticmethod
    def _map_severity(sev: str) -> str:
        sev_lower = sev.lower()
        if sev_lower in ("critical", "high", "medium", "low"):
            return sev_lower
        if "high" in sev_lower:
            return "high"
        if "medium" in sev_lower:
            return "medium"
        if "low" in sev_lower:
            return "low"
        return "medium"


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

_SOURCE_CLASSES: dict[str, type[DataSource]] = {
    "data": DataContractsSource,
    "test": InjectedSource,
    "rag": RAGDataSource,
    "verified": DataContractsSource,
}


def get_source(name: str) -> DataSource:
    """Get a data-source instance by name."""
    for spec in DATASET_SOURCES:
        if spec["name"] == name:
            cls = _SOURCE_CLASSES.get(name)
            if cls is None:
                raise ValueError(f"No DataSource class registered for '{name}'")
            return cls(spec)

    # Backward compatibility: older eval scripts/tests refer to the default
    # extracted-contract dataset as "data"; the current config names it
    # "verified".
    if name == "data":
        for spec in DATASET_SOURCES:
            if spec.get("is_default") or spec.get("name") == "verified":
                alias_spec = dict(spec)
                alias_spec["name"] = name
                return DataContractsSource(alias_spec)

    raise KeyError(f"Unknown data source: {name}")


def get_all_sources() -> list[DataSource]:
    """Return all configured data sources."""
    return [get_source(s["name"]) for s in DATASET_SOURCES]


def get_sources_by_quality(quality: str) -> list[DataSource]:
    """Return sources with a given ground-truth quality level."""
    return [s for s in get_all_sources() if s.gt_quality == quality]
