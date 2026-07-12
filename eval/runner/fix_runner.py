"""
Batch fix runner — submits fix requests after audits and collects results.

The fix flow:
    1. Submit audit → get vuln_report
    2. Submit fix with vuln_report → get fixed_contract
    3. Re-audit the fixed contract → verify fix correctness

This runner orchestrates steps 2-3, relying on AuditRunner for step 1.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_EVAL_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_EVAL_DIR))

from eval.config import (
    API_BASE_URL,
    API_PASSWORD,
    API_POLL_INTERVAL_S,
    API_TIMEOUT_S,
    API_USERNAME,
)
from eval.dataset.ground_truth import ContractGroundTruth


@dataclass
class FixResult:
    """Result of a single fix job."""

    contract_id: str
    job_id: int | None = None
    status: str = "unknown"
    original_contract: str = ""
    vuln_report: dict[str, Any] = field(default_factory=dict)
    fixed_contract: str = ""
    fix_patch: str = ""
    re_audit_result: dict[str, Any] = field(default_factory=dict)
    final_report: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    latency_s: float = 0.0

    @property
    def success(self) -> bool:
        return self.status == "succeeded"

    @property
    def has_fix(self) -> bool:
        return bool(self.fixed_contract) and self.fixed_contract != self.original_contract

    @property
    def re_audit_passed(self) -> bool:
        return bool(self.re_audit_result.get("audit_gate_status") == "passed")

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "job_id": self.job_id,
            "status": self.status,
            "has_fix": self.has_fix,
            "re_audit_passed": self.re_audit_passed,
            "fix_patch": self.fix_patch[:500] if self.fix_patch else "",
            "error": self.error,
            "latency_s": self.latency_s,
        }


class FixRunner:
    """Runs fix jobs against the AutoAudit REST API."""

    def __init__(
        self,
        base_url: str = API_BASE_URL,
        username: str = API_USERNAME,
        password: str = API_PASSWORD,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token: str | None = None
        self._username = username
        self._password = password

    # ------------------------------------------------------------------
    # Auth (duplicated from AuditRunner for independence)
    # ------------------------------------------------------------------

    def _login(self) -> str:
        if self._token:
            return self._token
        data = json.dumps({"username": self._username, "password": self._password})
        req = urllib.request.Request(
            f"{self.base_url}/auth/login/",
            data=data.encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=30) as r:
            self._token = json.loads(r.read())["access"]
        return self._token  # type: ignore[return-value]

    def _api(
        self, method: str, path: str, body: dict | None = None
    ) -> tuple[int, dict]:
        token = self._login()
        url = f"{self.base_url}{path}"
        data = json.dumps(body).encode() if body else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {token}")
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = json.loads(r.read())
                return r.status, raw if isinstance(raw, dict) else {"detail": str(raw)}
        except urllib.error.HTTPError as e:
            try:
                raw = json.loads(e.read())
                return e.code, raw if isinstance(raw, dict) else {"detail": str(raw)}
            except Exception:
                return e.code, {"detail": f"HTTP {e.code}: {e.reason}"}
        except Exception as exc:
            return 0, {"error": str(exc)}

    # ------------------------------------------------------------------
    # Step 1: Run audit to get vuln_report
    # ------------------------------------------------------------------

    def audit_first(self, contract: str, mode: str = "quick") -> dict[str, Any]:
        """Run an audit to obtain the vulnerability report needed for fix input."""
        code, resp = self._api(
            "POST",
            "/audits/",
            {"input_contract": contract, "mode": mode},
        )
        if code != 201:
            return {"error": f"Audit creation failed ({code})", "detail": resp}

        job_id = resp.get("job_id")
        deadline = time.perf_counter() + API_TIMEOUT_S
        while time.perf_counter() < deadline:
            time.sleep(API_POLL_INTERVAL_S)
            _, job_data = self._api("GET", f"/audits/{job_id}/")
            status = job_data.get("status", "")
            if status in ("succeeded", "failed", "cancelled"):
                return {
                    "job_id": job_id,
                    "status": status,
                    "final_report": (job_data.get("gate_summary") or {}).get(
                        "final_report", {}
                    ) or {},
                    "raw": job_data,
                }
        return {"job_id": job_id, "status": "timeout"}

    # ------------------------------------------------------------------
    # Step 2: Submit fix
    # ------------------------------------------------------------------

    def fix_one(self, gt: ContractGroundTruth) -> FixResult:
        """Run fix on a single contract. Blocks until done or timeout."""
        result = FixResult(
            contract_id=gt.contract_id,
            original_contract=gt.source_code,
        )

        if not gt.source_code.strip():
            result.status = "skipped"
            result.error = "empty source code"
            return result

        t_start = time.perf_counter()

        # Run audit first to get vuln_report
        audit_result = self.audit_first(gt.source_code)
        if audit_result.get("status") not in ("succeeded", "failed"):
            result.status = "error"
            result.error = (
                f"Pre-audit failed: status={audit_result.get('status')}, "
                f"detail={audit_result.get('detail', audit_result.get('error', ''))}"
            )[:300]
            result.latency_s = time.perf_counter() - t_start
            return result

        vuln_report = audit_result.get("final_report", {})
        audit_job_id = audit_result.get("job_id")

        # Submit fix
        fix_payload = {
            "original_contract": gt.source_code,
            "vuln_report": vuln_report,
        }
        if audit_job_id:
            fix_payload["audit_job_id"] = audit_job_id

        code, resp = self._api("POST", "/fix/", fix_payload)
        if code != 201:
            result.status = "error"
            result.error = f"Fix creation failed ({code}): {resp}"
            result.latency_s = time.perf_counter() - t_start
            return result

        result.job_id = resp.get("job_id")
        result.vuln_report = vuln_report

        # Poll until done
        deadline = time.perf_counter() + API_TIMEOUT_S
        while time.perf_counter() < deadline:
            time.sleep(API_POLL_INTERVAL_S)
            _, job_data = self._api("GET", f"/fix/{result.job_id}/")
            status = job_data.get("status", "unknown")

            if status in ("succeeded", "failed", "cancelled", "needs_review"):
                result.status = status
                result.fixed_contract = job_data.get("fixed_contract", "")
                result.fix_patch = job_data.get("fix_patch", "")
                result.re_audit_result = job_data.get("re_audit_result", {}) or {}
                result.final_report = job_data.get("final_report", {}) or {}
                if status in ("failed", "cancelled"):
                    result.error = job_data.get("error_message", "") or f"Fix job {status}"
                result.latency_s = time.perf_counter() - t_start
                return result

        result.status = "timeout"
        result.error = f"timed out after {API_TIMEOUT_S:.0f}s"
        result.latency_s = time.perf_counter() - t_start
        return result

    # ------------------------------------------------------------------
    # Batch fix
    # ------------------------------------------------------------------

    def fix_batch(
        self,
        contracts: list[ContractGroundTruth],
        on_progress: callable | None = None,
    ) -> list[FixResult]:
        """Run fix on a batch sequentially."""
        results: list[FixResult] = []
        total = len(contracts)

        for i, gt in enumerate(contracts):
            print(f"  [{i+1}/{total}] fixing {gt.contract_id}...", end=" ", flush=True)
            result = self.fix_one(gt)
            results.append(result)
            print(f"{result.status} ({result.latency_s:.1f}s)")
            if result.status in ("error", "failed", "timeout") and result.error:
                print(f"         [WARN] {result.error[:200]}")

            if on_progress:
                on_progress(i + 1, total, result)

        return results

    def fix_batch_async(
        self,
        contracts: list[ContractGroundTruth],
        max_concurrency: int = 2,
        on_progress: callable | None = None,
    ) -> list[FixResult]:
        """Run fix jobs with concurrency (limited — fix depends on audit)."""
        from concurrent.futures import ThreadPoolExecutor, as_completed

        results_map: dict[str, FixResult] = {}
        total = len(contracts)

        with ThreadPoolExecutor(max_workers=max_concurrency) as pool:
            future_to_id = {
                pool.submit(self.fix_one, gt): gt.contract_id
                for gt in contracts
            }
            done = 0
            for future in as_completed(future_to_id):
                cid = future_to_id[future]
                try:
                    result = future.result()
                except Exception as exc:
                    result = FixResult(
                        contract_id=cid,
                        status="error",
                        error=str(exc),
                    )
                results_map[cid] = result
                done += 1
                print(f"  [{done}/{total}] {cid} → {result.status}")
                if result.status in ("error", "failed", "timeout") and result.error:
                    print(f"         [WARN] {result.error[:200]}")
                if on_progress:
                    on_progress(done, total, result)

        return [results_map[gt.contract_id] for gt in contracts]
