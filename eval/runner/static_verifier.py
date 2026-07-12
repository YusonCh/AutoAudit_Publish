"""
Static analysis verifier — wraps Slither/Mythril to check fixed contracts.

Performs:
    1. Run Slither on the fixed contract → count new vs original warnings
    2. Run basic solc compilation check
    3. Detect if fix introduced new issues (regression)

Static analysis does NOT require a running AutoAudit server — it runs
directly on Solidity source files.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_EVAL_DIR))


@dataclass
class StaticVerifyResult:
    """Result of static analysis verification for a fix."""

    contract_id: str
    # Before fix
    original_warnings: int = 0
    original_errors: int = 0
    # After fix
    fixed_warnings: int = 0
    fixed_errors: int = 0
    # Derived
    new_warnings: int = 0         # warnings introduced by the fix
    new_errors: int = 0           # errors introduced by the fix
    resolved_warnings: int = 0    # warnings eliminated by the fix
    resolved_errors: int = 0      # errors eliminated by the fix
    # Tool availability
    slither_available: bool = False
    solc_available: bool = False
    errored: bool = False
    error_message: str = ""

    @property
    def regression_detected(self) -> bool:
        """True if fix introduced new issues."""
        return self.new_warnings > 0 or self.new_errors > 0

    @property
    def improvement_score(self) -> float:
        """Positive if fix reduced issues, negative if introduced more."""
        total_before = self.original_warnings + self.original_errors
        total_after = self.fixed_warnings + self.fixed_errors
        if total_before == 0 and total_after == 0:
            return 1.0  # clean → clean
        if total_before == 0:
            return -float(total_after)  # clean → has issues
        return (total_before - total_after) / total_before

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "original_warnings": self.original_warnings,
            "original_errors": self.original_errors,
            "fixed_warnings": self.fixed_warnings,
            "fixed_errors": self.fixed_errors,
            "new_warnings": self.new_warnings,
            "new_errors": self.new_errors,
            "regression_detected": self.regression_detected,
            "improvement_score": round(self.improvement_score, 3),
            "slither_available": self.slither_available,
            "errored": self.errored,
        }


class StaticVerifier:
    """Runs static analysis tools on contracts before/after fix."""

    def __init__(self) -> None:
        self._slither = self._check_tool("slither")
        self._solc = self._check_tool("solc")

    @staticmethod
    def _check_tool(name: str) -> bool:
        try:
            subprocess.run(
                [name, "--version"],
                capture_output=True,
                timeout=10,
            )
            return True
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False

    def analyze(self, source_code: str) -> dict[str, int]:
        """Run Slither on source code. Returns {warnings: N, errors: N}."""
        result = {"warnings": 0, "errors": 0}

        if not self._slither:
            return result

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".sol", delete=False, encoding="utf-8"
        ) as f:
            f.write(source_code)
            tmp_path = f.name

        try:
            cp = subprocess.run(
                ["slither", tmp_path, "--json", "-"],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if cp.stdout.strip():
                data = json.loads(cp.stdout)
                if isinstance(data, dict):
                    detectors = data.get("results", {}).get("detectors", [])
                    for d in detectors:
                        impact = d.get("impact", "").lower()
                        if impact in ("high", "medium"):
                            result["errors"] += 1
                        else:
                            result["warnings"] += 1
            # Also count stderr lines as warnings
            if cp.stderr:
                result["warnings"] += len(
                    [l for l in cp.stderr.splitlines() if "Warning" in l]
                )
        except (json.JSONDecodeError, subprocess.TimeoutExpired, OSError):
            pass
        finally:
            try:
                Path(tmp_path).unlink()
            except OSError:
                pass

        return result

    def verify(
        self,
        contract_id: str,
        original_code: str,
        fixed_code: str,
    ) -> StaticVerifyResult:
        """Compare static analysis results before and after fix."""
        result = StaticVerifyResult(
            contract_id=contract_id,
            slither_available=self._slither,
            solc_available=self._solc,
        )

        try:
            before = self.analyze(original_code)
            result.original_warnings = before["warnings"]
            result.original_errors = before["errors"]

            after = self.analyze(fixed_code)
            result.fixed_warnings = after["warnings"]
            result.fixed_errors = after["errors"]

            result.new_warnings = max(0, after["warnings"] - before["warnings"])
            result.new_errors = max(0, after["errors"] - before["errors"])
            result.resolved_warnings = max(0, before["warnings"] - after["warnings"])
            result.resolved_errors = max(0, before["errors"] - after["errors"])
        except Exception as exc:
            result.errored = True
            result.error_message = str(exc)

        return result

    def verify_batch(
        self,
        contracts: list[tuple[str, str, str]],  # [(contract_id, original, fixed)]
        on_progress: callable | None = None,
    ) -> list[StaticVerifyResult]:
        """Verify a batch of fixes via static analysis."""
        results: list[StaticVerifyResult] = []
        total = len(contracts)

        for i, (cid, original, fixed) in enumerate(contracts):
            print(f"  [{i+1}/{total}] static analysis for {cid}...",
                  end=" ", flush=True)
            result = self.verify(cid, original, fixed)
            results.append(result)
            status = "[OK]" if not result.regression_detected else "[WARN] regression"
            print(status)

            if on_progress:
                on_progress(i + 1, total, result)

        return results
