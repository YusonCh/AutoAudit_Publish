"""
Ground Truth data models for evaluation contracts.

Each contract being evaluated must have a corresponding metadata JSON file
that describes the known vulnerabilities (or confirms it is safe).  This module
defines the canonical Python representation and serialization helpers.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any


@dataclass
class VulnAnnotation:
    """A single known vulnerability annotation."""

    vuln_type: str          # e.g. "reentrancy", "flashloan", "access_control"
    severity: str           # "critical" | "high" | "medium" | "low"
    line_start: int = 0
    line_end: int = 0
    description: str = ""
    expected_fix: str = ""  # human-readable description of the correct fix
    cwe_id: str = ""        # e.g. "CWE-841"
    poc_code: str = ""      # optional Foundry PoC that triggers this vuln
    func_test_code: str = ""  # optional Foundry test for normal functionality
    poc_expected_success: bool = True  # whether PoC is expected to compile & run
    difficulty: str = "medium"  # "easy" | "medium" | "hard" — detection difficulty
    rag_relevant: bool = True   # whether RAG knowledge base should help detect this

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # Keep backward compat — older code may not have these fields
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> VulnAnnotation:
        return cls(
            vuln_type=d.get("vuln_type", ""),
            severity=d.get("severity", "medium"),
            line_start=d.get("line_start", 0),
            line_end=d.get("line_end", 0),
            description=d.get("description", ""),
            expected_fix=d.get("expected_fix", ""),
            cwe_id=d.get("cwe_id", ""),
            poc_code=d.get("poc_code", ""),
            func_test_code=d.get("func_test_code", ""),
            poc_expected_success=d.get("poc_expected_success", True),
            difficulty=d.get("difficulty", "medium"),
            rag_relevant=d.get("rag_relevant", True),
        )


@dataclass
class ContractGroundTruth:
    """Ground truth metadata for a single smart contract."""

    contract_id: str                         # unique ID (e.g. "swc-107", "inj-001")
    source_path: str = ""                    # relative path to .sol file
    source_code: str = ""                    # full Solidity source (cached)
    solidity_version: str = "0.8.20"
    vulnerabilities: list[VulnAnnotation] = field(default_factory=list)
    is_safe: bool = False                    # True = known-bug-free contract
    source: str = ""                         # "swc" | "ethernaut" | "defihack" | "safe" | "injected"
    metadata: dict[str, Any] = field(default_factory=dict)
    known_limitations: list[str] = field(default_factory=list)
    # Tags: "rag_weak" — RAG unlikely to help; "poc_fragile" — PoC may fail;
    #       "solc_old" — old Solidity version may cause compile issues;
    #       "needs_manual" — requires human review; "edge_case" — unusual pattern
    audit_notes: str = ""  # free-form notes for evaluators

    def has_ground_truth(self) -> bool:
        """Return True if this contract has trustworthy ground-truth labels."""
        return bool(self.vulnerabilities) or self.is_safe

    def vulnerability_types(self) -> list[str]:
        """Return deduplicated list of vuln_type strings."""
        return list({v.vuln_type for v in self.vulnerabilities})

    def severity_counts(self) -> dict[str, int]:
        """Return {severity: count} dict."""
        counts: dict[str, int] = {}
        for v in self.vulnerabilities:
            counts[v.severity] = counts.get(v.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["vulnerabilities"] = [v.to_dict() for v in self.vulnerabilities]
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ContractGroundTruth:
        vulns = [VulnAnnotation.from_dict(v) for v in d.get("vulnerabilities", [])]
        return cls(
            contract_id=d.get("contract_id", ""),
            source_path=d.get("source_path", ""),
            source_code=d.get("source_code", ""),
            solidity_version=d.get("solidity_version", "0.8.20"),
            vulnerabilities=vulns,
            is_safe=d.get("is_safe", False),
            source=d.get("source", ""),
            metadata=d.get("metadata", {}),
            known_limitations=d.get("known_limitations", []),
            audit_notes=d.get("audit_notes", ""),
        )

    # ---- Limitation helpers -----------------------------------------------

    def has_rag_weakness(self) -> bool:
        """True if RAG is unlikely to help with this contract."""
        return "rag_weak" in self.known_limitations

    def has_poc_fragility(self) -> bool:
        """True if PoC compilation/runtime is likely to fail."""
        return "poc_fragile" in self.known_limitations

    def needs_manual_review(self) -> bool:
        """True if this contract requires human review."""
        return "needs_manual" in self.known_limitations

    def uses_old_solc(self) -> bool:
        """True if this contract uses an old Solidity version."""
        return "solc_old" in self.known_limitations

    def is_edge_case(self) -> bool:
        """True if this is an unusual / edge-case pattern."""
        return "edge_case" in self.known_limitations

    def max_vuln_difficulty(self) -> str:
        """Return the maximum difficulty level across all vulnerabilities."""
        order = {"easy": 0, "medium": 1, "hard": 2}
        max_d = "easy"
        for v in self.vulnerabilities:
            if order.get(v.difficulty, 1) > order.get(max_d, 0):
                max_d = v.difficulty
        return max_d

    # ---- JSON file I/O ----------------------------------------------------

    def save(self, filepath: Path) -> None:
        filepath.parent.mkdir(parents=True, exist_ok=True)
        filepath.write_text(
            json.dumps(self.to_dict(), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    @classmethod
    def load(cls, filepath: Path) -> ContractGroundTruth:
        return cls.from_dict(json.loads(filepath.read_text(encoding="utf-8")))

    # ---- Convenience ------------------------------------------------------

    @classmethod
    def make_safe(
        cls,
        contract_id: str,
        source_code: str,
        source: str = "safe",
        **kwargs: Any,
    ) -> ContractGroundTruth:
        """Factory for a known-safe contract."""
        return cls(
            contract_id=contract_id,
            source=source,
            source_code=source_code,
            is_safe=True,
            solidity_version=kwargs.pop("solidity_version", "0.8.20"),
            metadata=kwargs,
        )

    @classmethod
    def make_vulnerable(
        cls,
        contract_id: str,
        source_code: str,
        vulns: list[VulnAnnotation],
        source: str = "injected",
        **kwargs: Any,
    ) -> ContractGroundTruth:
        """Factory for a known-vulnerable contract."""
        return cls(
            contract_id=contract_id,
            source=source,
            source_code=source_code,
            vulnerabilities=vulns,
            is_safe=False,
            solidity_version=kwargs.pop("solidity_version", "0.8.20"),
            metadata=kwargs,
        )
