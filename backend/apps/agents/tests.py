from __future__ import annotations

from types import SimpleNamespace

from django.test import SimpleTestCase

from apps.agents.flow.findings import (
    build_code_review_result,
    build_verification_finding_result,
    classify_verification_status,
)
from apps.agents.flow.nodes import report_node
from apps.audits.services import evaluate_audit_gate


def _finding(**overrides):
    finding = {
        "finding_id": "F-1",
        "title": "Bad randomness uses timestamp",
        "vuln_type": "randomness",
        "severity_hint": "high",
        "confidence": 0.85,
        "code_locations": [{"contract": "Lottery", "function": "draw"}],
        "summary": "Randomness is derived from block timestamp.",
        "root_cause": "Miner-controlled timestamp influences winner selection.",
        "verification_strategy": "code_review_only",
    }
    finding.update(overrides)
    return finding


class VerificationStatusTests(SimpleTestCase):
    def test_static_strong_and_poc_success_is_verified(self):
        status = classify_verification_status(
            static_evidence={"strength": "strong", "score": 5},
            poc_required=True,
            poc_status="generated",
            sandbox_success=True,
            differential_confirmed=True,
        )

        self.assertEqual(status, "verified")

    def test_static_strong_and_poc_not_applicable_is_statically_supported(self):
        result = build_code_review_result(_finding())

        self.assertEqual(result["verification_status"], "statically_supported")
        self.assertFalse(result["poc_required"])
        self.assertEqual(result["poc_status"], "not_applicable")

    def test_static_strong_and_poc_failure_is_preserved_as_supported(self):
        result = build_verification_finding_result(
            active_finding=_finding(verification_strategy="sandbox_poc"),
            poc_status="failed_sandbox",
            sandbox_result={"success": False, "error_type": "test_fail", "stderr": "assertion failed"},
            differential_evidence={"confirmed": False, "reason": "PoC did not reproduce exploit."},
        )

        self.assertEqual(result["verification_status"], "unverified_but_supported")

    def test_static_weak_and_poc_failure_needs_review(self):
        result = build_verification_finding_result(
            active_finding=_finding(
                title="Possible issue",
                vuln_type="unknown",
                severity_hint="medium",
                confidence=0.0,
                code_locations=[],
                summary="",
                root_cause="",
                verification_strategy="sandbox_poc",
            ),
            poc_status="failed_sandbox",
            sandbox_result={"success": False, "error_type": "test_fail"},
            differential_evidence={"confirmed": False, "reason": "PoC failed."},
        )

        self.assertEqual(result["verification_status"], "needs_review")

    def test_refuted_exploit_is_rejected_or_low_confidence(self):
        result = build_verification_finding_result(
            active_finding=_finding(verification_strategy="sandbox_poc"),
            poc_status="failed_sandbox",
            sandbox_result={"success": False, "stderr": "Exploit not feasible; no impact."},
            differential_evidence={"confirmed": False, "reason": "attack is not feasible"},
        )

        self.assertEqual(result["verification_status"], "rejected_or_low_confidence")

    def test_llm_failure_with_static_or_kg_evidence_needs_review(self):
        result = build_verification_finding_result(
            active_finding=_finding(
                title="Possible access control issue",
                vuln_type="access_control",
                severity_hint="high",
                confidence=0.0,
                code_locations=[],
                summary="",
                root_cause="",
                verification_strategy="sandbox_poc",
            ),
            kg_evidence={"semantics": [{"name": "Privileged state transition"}]},
            poc_status="failed_validation",
            poc_error="LLM output validation failed",
        )

        self.assertEqual(result["verification_status"], "needs_review")

    def test_no_static_evidence_and_no_poc_is_low_confidence(self):
        result = build_verification_finding_result(
            active_finding=_finding(
                title="Unknown issue",
                vuln_type="unknown",
                severity_hint="low",
                confidence=0.0,
                code_locations=[],
                summary="",
                root_cause="",
                verification_strategy="needs_review",
            ),
            poc_status="missing",
            sandbox_result={},
            differential_evidence={"confirmed": False},
        )

        self.assertEqual(result["verification_status"], "low_confidence")


class ReportAndGateStatusTests(SimpleTestCase):
    def test_report_top_level_status_comes_from_best_finding_result(self):
        state = {
            "finding_results": [
                {
                    "finding_id": "static-1",
                    "verification_status": "statically_supported",
                    "poc_status": "not_applicable",
                    "poc_required": False,
                    "severity": "high",
                },
                {
                    "finding_id": "dynamic-1",
                    "verification_status": "needs_review",
                    "poc_status": "failed_sandbox",
                    "poc_required": True,
                    "severity": "medium",
                },
            ],
            "status_log": [],
        }

        report = report_node(state)["final_report"]

        self.assertEqual(report["verification_status"], "statically_supported")
        self.assertEqual(report["poc_status"], "not_applicable")
        self.assertFalse(report["poc_required"])

    def test_high_static_support_blocks_gate(self):
        gate = evaluate_audit_gate(
            job=SimpleNamespace(id=123),
            final_report={
                "finding_results": [
                    {
                        "finding_id": "F-1",
                        "title": "Timestamp randomness",
                        "severity": "high",
                        "verification_status": "statically_supported",
                    }
                ]
            },
        )

        self.assertEqual(gate.status, "failed")

    def test_unverified_supported_medium_finding_requires_review(self):
        gate = evaluate_audit_gate(
            job=SimpleNamespace(id=124),
            final_report={
                "finding_results": [
                    {
                        "finding_id": "F-2",
                        "title": "PoC failed but evidence exists",
                        "severity": "medium",
                        "verification_status": "unverified_but_supported",
                    }
                ]
            },
        )

        self.assertEqual(gate.status, "needs_review")

    def test_low_confidence_finding_does_not_block_gate(self):
        gate = evaluate_audit_gate(
            job=SimpleNamespace(id=125),
            final_report={
                "finding_results": [
                    {
                        "finding_id": "F-3",
                        "title": "Unsupported issue",
                        "severity": "medium",
                        "verification_status": "low_confidence",
                    }
                ]
            },
        )

        self.assertEqual(gate.status, "passed")
