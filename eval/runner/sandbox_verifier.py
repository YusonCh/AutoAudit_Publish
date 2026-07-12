"""
Sandbox verifier — verifies fix correctness by running Foundry tests in Docker.

For each fixed contract:
    1. Run the original exploit PoC → should FAIL (vulnerability is fixed)
    2. Run a functionality test → should PASS (contract still works)

Delegates to the existing sandbox/runner.py FoundrySandbox infrastructure.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_EVAL_DIR))

from eval.config import ROOT_DIR
from eval.dataset.ground_truth import ContractGroundTruth, VulnAnnotation


@dataclass
class SandboxVerifyResult:
    """Result of sandbox-based verification for a fixed contract."""

    contract_id: str
    # Original exploit test
    exploit_test_passed: bool = False      # Should be False after fix
    exploit_test_output: str = ""
    exploit_test_error: str = ""
    # Functionality test
    func_test_passed: bool = False         # Should be True
    func_test_output: str = ""
    func_test_error: str = ""
    # Meta
    errored: bool = False
    error_message: str = ""

    @property
    def fix_verified(self) -> bool:
        """Fix is verified if: exploit fails AND functionality passes."""
        return (not self.exploit_test_passed) and self.func_test_passed

    @property
    def regression_detected(self) -> bool:
        """Regression if functionality test fails."""
        return not self.func_test_passed and not self.errored

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "fix_verified": self.fix_verified,
            "exploit_test_passed": self.exploit_test_passed,
            "func_test_passed": self.func_test_passed,
            "regression_detected": self.regression_detected,
            "errored": self.errored,
            "error_message": self.error_message[:500] if self.error_message else "",
        }


class SandboxVerifier:
    """Verifies fixed contracts using Foundry Docker sandbox."""

    def __init__(self, rpc_url: str = "", offline: bool = True) -> None:
        self.rpc_url = rpc_url
        self.offline = offline

    def verify(
        self,
        gt: ContractGroundTruth,
        fixed_code: str,
    ) -> SandboxVerifyResult:
        """Run exploit + functionality tests against a fixed contract."""
        result = SandboxVerifyResult(contract_id=gt.contract_id)

        if not fixed_code.strip():
            result.errored = True
            result.error_message = "empty fixed code"
            return result

        # Find the exploit PoC from ground truth
        poc_code = ""
        func_test_code = ""
        for v in gt.vulnerabilities:
            if v.poc_code:
                poc_code = v.poc_code
            if v.func_test_code:
                func_test_code = v.func_test_code

        # Run exploit test
        if poc_code:
            result.exploit_test_passed, result.exploit_test_output, result.exploit_test_error = (
                self._run_forge_test(fixed_code, poc_code)
            )

        # Run functionality test
        if func_test_code:
            result.func_test_passed, result.func_test_output, result.func_test_error = (
                self._run_forge_test(fixed_code, func_test_code)
            )

        return result

    def _run_forge_test(
        self, target_code: str, test_code: str
    ) -> tuple[bool, str, str]:
        """Run a single forge test. Returns (passed, stdout, stderr)."""
        # Sanitize: fix double curly braces leaked from Python .format() escape syntax
        if "{{" in target_code or "}}" in target_code:
            target_code = target_code.replace("{{", "{").replace("}}", "}")
        if "{{" in test_code or "}}" in test_code:
            test_code = test_code.replace("{{", "{").replace("}}", "}")

        with tempfile.TemporaryDirectory(prefix="autoaudit_eval_") as tmp:
            tmpdir = Path(tmp)

            # Set up Foundry project structure
            src_dir = tmpdir / "src"
            test_dir = tmpdir / "test"
            src_dir.mkdir()
            test_dir.mkdir(exist_ok=True)

            (src_dir / "Target.sol").write_text(target_code, encoding="utf-8")
            (test_dir / "Test.sol").write_text(test_code, encoding="utf-8")

            # Write foundry.toml
            (tmpdir / "foundry.toml").write_text(
                '[profile.default]\nsolc = "0.8.20"\nffi = false\n'
            )

            # Try using the sandbox runner directly
            try:
                sandbox_path = ROOT_DIR / "sandbox"
                if sandbox_path.exists():
                    sys.path.insert(0, str(ROOT_DIR))
                    from sandbox.runner import FoundrySandbox, ExecutionResult

                    sandbox = FoundrySandbox(
                        rpc_url=self.rpc_url if not self.offline else "",
                    )
                    exec_result: ExecutionResult = sandbox.run_forge_test(
                        project_dir=str(tmpdir)
                    )
                    return (
                        exec_result.success,
                        exec_result.stdout or "",
                        exec_result.stderr or "",
                    )
            except ImportError:
                pass
            except Exception:
                pass

            # Fallback: run forge directly if available
            try:
                cp = subprocess.run(
                    ["forge", "test", "-vv"],
                    cwd=str(tmpdir),
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                return (
                    cp.returncode == 0,
                    cp.stdout,
                    cp.stderr,
                )
            except FileNotFoundError:
                return False, "", "forge not found in PATH"
            except subprocess.TimeoutExpired:
                return False, "", "forge test timed out"
            except Exception as exc:
                return False, "", str(exc)

    def verify_batch(
        self,
        contracts: list[tuple[ContractGroundTruth, str]],
        on_progress: callable | None = None,
    ) -> list[SandboxVerifyResult]:
        """Verify a batch of fixed contracts. Each item is (gt, fixed_code)."""
        results: list[SandboxVerifyResult] = []
        total = len(contracts)

        for i, (gt, fixed_code) in enumerate(contracts):
            print(f"  [{i+1}/{total}] verifying fix for {gt.contract_id}...",
                  end=" ", flush=True)
            result = self.verify(gt, fixed_code)
            results.append(result)
            print(f"{'[OK] verified' if result.fix_verified else '[FAIL] failed'}")

            if on_progress:
                on_progress(i + 1, total, result)

        return results
