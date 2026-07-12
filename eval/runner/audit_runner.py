"""
Batch audit runner — submits contracts to the AutoAudit API and collects results.

Supports quick mode (LLM+RAG only, fast) and deep mode (full Docker sandbox).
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
    DEFAULT_AUDIT_MODE,
)
from eval.dataset.ground_truth import ContractGroundTruth


@dataclass
class AuditResult:
    """Result of a single audit job."""

    contract_id: str
    job_id: int | None = None
    status: str = "unknown"          # queued | running | succeeded | failed | cancelled
    mode: str = "quick"
    model_id: str = ""               # which LLM model was used
    final_report: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""
    latency_s: float = 0.0
    raw_response: dict[str, Any] = field(default_factory=dict)

    @property
    def success(self) -> bool:
        return self.status == "succeeded"

    @property
    def sandbox_ran(self) -> bool:
        return self.final_report.get("sandbox_success") is not None

    @property
    def sandbox_passed(self) -> bool:
        return bool(self.final_report.get("sandbox_success"))

    @property
    def sandbox_error_type(self) -> str:
        """Return the sandbox error type from final_report.

        Possible values:
            - "" (empty) — sandbox passed or didn't run
            - "compile_error" — PoC failed to compile in Foundry
            - "test_fail" — PoC compiled but assertions failed
            - "infra_error" — Docker/Foundry infrastructure issue
            - "quick_mode_skipped_docker" — quick mode, no sandbox
            - "poc_unavailable" — auditor didn't generate a PoC
            - "poc_not_applicable" — PoC not applicable for this finding
        """
        return str(self.final_report.get("sandbox_error_type") or "")

    @property
    def sandbox_error_detail(self) -> dict[str, Any]:
        """Return detailed sandbox error information for diagnostics."""
        return {
            "error_type": self.sandbox_error_type,
            "test_summary": self.final_report.get("sandbox_test_summary", ""),
            "exit_code": self.final_report.get("exit_code"),
            "stderr_excerpt": str(self.final_report.get("sandbox_stderr", ""))[:500],
            "stdout_excerpt": str(self.final_report.get("sandbox_stdout", ""))[:500],
            "sandbox_attempts": self.final_report.get("sandbox_attempts", 0),
            "retry_count": self.final_report.get("retry_count", 0),
            "repair_summary": self.final_report.get("sandbox_repair_summary"),
        }

    @property
    def vuln_type_detected(self) -> list[str]:
        """Extract detected vulnerability types from the audit result.

        Priority order:
        1. Top-level ``vuln_type`` field
        2. ``vulnerabilities`` / ``finding_results`` / ``candidate_findings`` arrays
           (each item's ``vuln_type`` field)
        3. Keyword matching against hypothesis / summary / vulnerability descriptions
        """
        import re

        # 1. Try structured vuln_type label from LLM output
        vuln_type_raw = str(self.final_report.get("vuln_type", "")).strip()
        if vuln_type_raw and vuln_type_raw.lower() != "unknown":
            label = re.sub(r'^SWC-\d+-?', '', vuln_type_raw, flags=re.IGNORECASE)
            label = label.strip().replace(" ", "_").replace("-", "_").lower()
            if label and len(label) < 50:
                return [label]

        # 2. Collect vuln_type from vulnerabilities / finding_results / candidate_findings
        types: list[str] = []
        seen: set[str] = set()
        for findings_key in ("vulnerabilities", "finding_results", "candidate_findings",
                             "code_review_results"):
            for f in self.final_report.get(findings_key, []) or []:
                if not isinstance(f, dict):
                    continue
                ft = str(f.get("vuln_type", "")).strip()
                if not ft or ft.lower() == "unknown":
                    continue
                # Normalize: replace spaces/hyphens/slashes with underscore
                label = ft.lower().replace(" ", "_").replace("-", "_").replace("/", "_")
                if label and label not in seen:
                    types.append(label)
                    seen.add(label)

        if types:
            return types

        # 3. Keyword matching on hypothesis / summary / vulnerability descriptions
        hypothesis = str(self.final_report.get("vuln_hypothesis", ""))
        analysis_summary = str(self.final_report.get("analysis_summary", ""))
        desc_parts: list[str] = []
        for arr_key in ("vulnerabilities", "finding_results", "candidate_findings"):
            for f in self.final_report.get(arr_key, []) or []:
                if isinstance(f, dict):
                    desc_parts.append(str(f.get("description", "")))
                    desc_parts.append(str(f.get("suggested_fix", "")))
        combined = (
            hypothesis + " " + analysis_summary + " " + " ".join(desc_parts)
        ).lower()
        for token in ["reentrancy", "flashloan", "flash loan",
                        "oracle", "access control", "delegatecall",
                        "selfdestruct", "overflow", "random"]:
            if token in combined:
                label = token.replace(" ", "_")
                if label not in seen:
                    types.append(label)
                    seen.add(label)

        # 4. Also try to extract keywords from vuln_type_raw if it's a long string
        if not types and len(vuln_type_raw) > 50:
            for token in ["reentrancy", "flashloan", "flash loan",
                            "oracle", "access control", "delegatecall",
                            "selfdestruct", "overflow", "random"]:
                if token in vuln_type_raw.lower():
                    types.append(token.replace(" ", "_"))

        return types or ["unknown"]

    @property
    def risk_level(self) -> str:
        report = self.raw_response.get("gate_context") or self.final_report
        raw = str(report.get("risk_level", "")).lower()
        if raw in ("critical", "high", "medium", "low"):
            return raw
        # Infer from final_report
        text = json.dumps(self.final_report).lower()
        if "critical" in text:
            return "critical"
        if any(w in text for w in ("reentrancy", "oracle", "flashloan", "exploit")):
            return "high"
        if any(w in text for w in ("suspicious", "warning")):
            return "medium"
        return "low"

    # ------------------------------------------------------------------
    # New properties for simplified contract-level evaluation
    # ------------------------------------------------------------------

    @property
    def findings_count(self) -> int:
        """Total number of findings reported in the audit.

        Counts vulnerabilities, finding_results, and candidate_findings
        from the final_report — all structured finding arrays.
        """
        count = 0
        for key in ("vulnerabilities", "finding_results", "candidate_findings"):
            items = self.final_report.get(key, []) or []
            if isinstance(items, list):
                count += len(items)
        return count

    @property
    def sandbox_category(self) -> str:
        """Classify the sandbox execution status.

        Returns one of:
            'executed'          — PoC was generated and sandbox actually ran
            'skipped_by_system' — System chose not to generate PoC (code_review_only)
            'poc_unavailable'   — LLM failed to generate PoC
            'quick_mode'        — quick mode, sandbox skipped entirely
            'unknown'           — unexpected state
        """
        err = self.sandbox_error_type
        if err == "poc_not_applicable":
            return "skipped_by_system"
        if err == "poc_unavailable":
            return "poc_unavailable"
        if err == "quick_mode_skipped_docker":
            return "quick_mode"
        if err == "" and self.sandbox_ran:
            return "executed"
        return "unknown"

    @property
    def sandbox_eligible(self) -> bool:
        """Whether this result should be counted in sandbox success rate.

        Only findings where sandbox actually executed (PoC was generated AND
        Docker ran) are eligible. System-skipped (poc_not_applicable) and
        PoC-unavailable findings are excluded from sandbox stats.
        """
        return self.sandbox_category == "executed"

    @property
    def token_usage(self) -> dict[str, int]:
        """Estimate token usage from API response and events.

        Checks raw_response for token_usage field first, then falls back
        to text-length estimation (~4 chars per token).
        """
        # Try real token counts from API response
        token_data = self.raw_response.get("token_usage", {})
        if token_data:
            return {
                "input": int(token_data.get("input", 0)),
                "output": int(token_data.get("output", 0)),
            }
        # Fallback: estimate from text
        import math
        report_text = json.dumps(self.final_report, ensure_ascii=False)
        events_text = json.dumps(self.events, ensure_ascii=False)
        total_chars = len(report_text) + len(events_text)
        # ~4 chars per token for English/code
        estimated = max(1, math.ceil(total_chars / 4))
        return {"input": estimated, "output": 0}

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "job_id": self.job_id,
            "status": self.status,
            "mode": self.mode,
            "model_id": self.model_id,
            "final_report": self.final_report,
            "events": self.events,
            "error": self.error,
            "latency_s": self.latency_s,
            "risk_level": self.risk_level,
            "findings_count": self.findings_count,
            "vuln_type_detected": self.vuln_type_detected,
            "sandbox_ran": self.sandbox_ran,
            "sandbox_passed": self.sandbox_passed,
            "sandbox_category": self.sandbox_category,
            "sandbox_eligible": self.sandbox_eligible,
            "sandbox_error_type": self.sandbox_error_type,
            "sandbox_error_detail": self.sandbox_error_detail,
            "token_usage": self.token_usage,
        }


class AuditRunner:
    """Runs audits against the AutoAudit REST API in batch mode."""

    def __init__(
        self,
        base_url: str = API_BASE_URL,
        username: str = API_USERNAME,
        password: str = API_PASSWORD,
        mode: str = DEFAULT_AUDIT_MODE,
        model_id: str = "",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.mode = mode
        self.model_id = model_id
        self._token: str | None = None
        self._username = username
        self._password = password

    # ------------------------------------------------------------------
    # Auth
    # ------------------------------------------------------------------

    def _login(self, force: bool = False) -> str:
        if self._token and not force:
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
        self, method: str, path: str, body: dict | None = None, _retry: bool = True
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
            # Token expired — force re-login and retry once
            if e.code == 401 and _retry and "/auth/" not in path:
                self._token = ""
                return self._api(method, path, body, _retry=False)
            try:
                raw = json.loads(e.read())
                return e.code, raw if isinstance(raw, dict) else {"detail": str(raw)}
            except Exception:
                return e.code, {"detail": f"HTTP {e.code}: {e.reason}"}
        except Exception as exc:
            return 0, {"error": str(exc)}

    # ------------------------------------------------------------------
    # Single audit
    # ------------------------------------------------------------------

    def audit_one(self, gt: ContractGroundTruth) -> AuditResult:
        """Run an audit on a single contract. Blocks until done or timeout.
        Retries up to 2 additional times if the audit fails (handles transient LLM JSON errors)."""
        result = AuditResult(
            contract_id=gt.contract_id,
            mode=self.mode,
        )

        max_attempts = 3
        for attempt in range(max_attempts):
            try:
                result = AuditResult(contract_id=gt.contract_id, mode=self.mode)
                result = self._audit_one_impl(gt, result)
            except Exception as exc:
                import traceback
                result.status = "error"
                result.error = f"{exc.__class__.__name__}: {exc}"
                result.latency_s = 0.0
                traceback.print_exc()
                return result

            if result.status == "succeeded":
                return result

            # On failure, retry (transient LLM JSON parse errors are common)
            if attempt < max_attempts - 1:
                print(f"         [RETRY] retry {attempt + 2}/{max_attempts} for {gt.contract_id} (was {result.status})")

        return result

    def _audit_one_impl(self, gt: ContractGroundTruth, result: AuditResult) -> AuditResult:

        if not gt.source_code.strip():
            result.status = "skipped"
            result.error = "empty source code"
            return result

        result.model_id = self.model_id
        t_start = time.perf_counter()

        # Submit
        body = {"input_contract": gt.source_code, "mode": self.mode}
        if self.model_id:
            body["model_id"] = self.model_id
        code, resp = self._api("POST", "/audits/", body)
        if code != 201:
            result.status = "error"
            detail = resp.get("detail", "") or resp.get("error", "") or str(resp)
            result.error = f"API error ({code}): {detail[:300]}"
            result.latency_s = time.perf_counter() - t_start
            return result

        result.job_id = resp.get("job_id")
        result.status = "queued"

        # Poll until done
        deadline = time.perf_counter() + API_TIMEOUT_S
        while time.perf_counter() < deadline:
            time.sleep(API_POLL_INTERVAL_S)
            code, job_data = self._api("GET", f"/audits/{result.job_id}/")
            status = job_data.get("status", "unknown")

            if status in ("succeeded", "failed", "cancelled"):
                result.status = status
                result.raw_response = job_data
                result.final_report = (job_data.get("gate_summary") or {}).get(
                    "final_report", {}
                ) or {}
                result.latency_s = time.perf_counter() - t_start

                # Fetch events
                _, events_data = self._api(
                    "GET", f"/audits/{result.job_id}/events/"
                )
                result.events = events_data if isinstance(events_data, list) else []

                # Fallback: if gate_summary was empty, extract final_report from events
                if not result.final_report:
                    for evt in result.events:
                        payload = evt.get("payload_json", {})
                        if isinstance(payload, dict) and "final_report" in payload:
                            result.final_report = payload["final_report"]
                            break

                return result

        # Timeout
        result.status = "timeout"
        result.error = f"timed out after {API_TIMEOUT_S:.0f}s"
        result.latency_s = time.perf_counter() - t_start
        return result

    # ------------------------------------------------------------------
    # Batch audit
    # ------------------------------------------------------------------

    def audit_batch(
        self,
        contracts: list[ContractGroundTruth],
        on_progress: callable | None = None,
    ) -> list[AuditResult]:
        """Run audit on a batch sequentially. Use audit_batch_async for parallelism."""
        results: list[AuditResult] = []
        total = len(contracts)

        for i, gt in enumerate(contracts):
            print(f"  [{i+1}/{total}] auditing {gt.contract_id}...", end=" ", flush=True)
            result = self.audit_one(gt)
            results.append(result)
            print(f"{result.status} ({result.latency_s:.1f}s)")
            if result.status in ("error", "timeout") and result.error:
                print(f"         [WARN] {result.error[:200]}")

            if on_progress:
                on_progress(i + 1, total, result)

        return results

    def audit_batch_async(
        self,
        contracts: list[ContractGroundTruth],
        max_concurrency: int = 4,
        on_progress: callable | None = None,
    ) -> list[AuditResult]:
        """Run audits with concurrency using threads.

        NOTE: This uses ThreadPoolExecutor — each thread calls the HTTP API
        independently.  Celery handles the actual job parallelism server-side,
        so we can submit many jobs at once and then poll.
        """
        from concurrent.futures import ThreadPoolExecutor, as_completed

        results_map: dict[str, AuditResult] = {}
        total = len(contracts)

        with ThreadPoolExecutor(max_workers=max_concurrency) as pool:
            future_to_id = {
                pool.submit(self.audit_one, gt): gt.contract_id
                for gt in contracts
            }
            done = 0
            for future in as_completed(future_to_id):
                cid = future_to_id[future]
                try:
                    result = future.result()
                except Exception as exc:
                    result = AuditResult(
                        contract_id=cid,
                        status="error",
                        error=str(exc),
                    )
                results_map[cid] = result
                done += 1
                print(f"  [{done}/{total}] {cid} → {result.status}")
                if result.status in ("error", "timeout") and result.error:
                    print(f"         [WARN] {result.error[:200]}")

        # Preserve original order
        return [results_map[gt.contract_id] for gt in contracts]

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def cancel_job(self, job_id: int) -> bool:
        code, resp = self._api("POST", f"/audits/{job_id}/cancel/")
        return code == 200

    def get_job_status(self, job_id: int) -> dict:
        _, resp = self._api("GET", f"/audits/{job_id}/")
        return resp
