import { useEffect, useMemo, useState, useCallback } from "react";
import { Link } from "react-router-dom";
import { CheckCircle, XCircle, AlertTriangle, Check, Copy, Download, FlaskConical, Database, Shield, GitCompareArrows, ShieldCheck, MessageSquare, GitPullRequestArrow, FileWarning, WandSparkles, Circle, ChevronDown, ChevronRight, ListChecks } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { VulnerabilityTable } from "@/components/Audit/VulnerabilityTable";
import { requestAuditManualReview } from "@/services/auditsApi";
import { getAuditDebate } from "@/services/debatesApi";
import { getApiErrorMessage } from "@/utils/apiError";
import { countTokens, estimateTokens, formatTokenCount, stringifyForTokenCount } from "@/utils/tokenCount";
import { escapeHtml, formatPrintDate, openPrintableDocument, renderCodeBlock, renderKeyValueTable } from "@/utils/reportDownload";
import type { AuditReport, DebateRoomDto, DebateSummary } from "@/types";

type HitlRiskTier = "pass" | "warning" | "high_risk" | "needs_review";

function classifyHitlRisk(report: AuditReport): {
  tier: HitlRiskTier;
  label: string;
  toneClass: string;
  reasons: string[];
  canProceed: boolean;
  requiresConfirmation: boolean;
} {
  const reasons: string[] = [];
  const gateStatus = report.gate?.status;
  const riskLevel = report.gate?.risk_level ?? "unknown";
  const sandboxFailed = report.sandbox?.sandboxSuccess === false;
  const debateJudge = report.debateSummary?.judge;
  const debateVerdict = String(debateJudge?.verdict ?? "").toLowerCase();
  const debateAction = String(debateJudge?.required_action ?? "").toLowerCase();
  const debateConfidence = typeof debateJudge?.confidence === "number" ? debateJudge.confidence : null;

  if (gateStatus === "needs_review") reasons.push("Gate returned needs_review.");
  if (debateAction.includes("review") || debateVerdict.includes("uncertain")) reasons.push("Debate did not fully resolve the finding.");
  if (debateConfidence !== null && debateConfidence < 0.65) reasons.push("Debate confidence is low.");
  if (gateStatus === "failed") reasons.push("Audit gate failed.");
  if (riskLevel === "high" || riskLevel === "critical") reasons.push(`Gate risk is ${riskLevel}.`);
  if (report.dangerCount > 0) reasons.push(`${report.dangerCount} high/critical finding(s) remain.`);
  if (sandboxFailed) reasons.push("Sandbox proof is unconfirmed.");
  if (report.warningCount > 0) reasons.push(`${report.warningCount} warning(s) were reported.`);

  if (gateStatus === "needs_review" || debateAction.includes("review") || debateVerdict.includes("uncertain") || (debateConfidence !== null && debateConfidence < 0.65)) {
    return {
      tier: "needs_review",
      label: "Needs human review",
      toneClass: "border-warning/40 bg-warning/10 text-warning",
      reasons,
      canProceed: false,
      requiresConfirmation: true,
    };
  }

  if (gateStatus === "failed" || riskLevel === "high" || riskLevel === "critical" || report.dangerCount > 0) {
    return {
      tier: "high_risk",
      label: "High risk",
      toneClass: "border-danger/40 bg-danger/5 text-danger",
      reasons,
      canProceed: false,
      requiresConfirmation: true,
    };
  }

  if (sandboxFailed || riskLevel === "medium" || report.warningCount > 0) {
    return {
      tier: "warning",
      label: "Warning",
      toneClass: "border-warning/40 bg-warning/10 text-warning",
      reasons,
      canProceed: true,
      requiresConfirmation: false,
    };
  }

  return {
    tier: "pass",
    label: "Passed",
    toneClass: "border-success/40 bg-success/10 text-success",
    reasons: reasons.length > 0 ? reasons : ["No blocking gate, sandbox, or debate signal was reported."],
    canProceed: true,
    requiresConfirmation: false,
  };
}

function buildGenerationPrompt(report: AuditReport): string {
  const lines = [
    `Generate a Solidity contract using audit job #${report.jobId ?? "unknown"} as context.`,
    `Gate: ${report.gate?.status ?? "unknown"} (${report.gate?.risk_level ?? "unknown"} risk).`,
  ];
  if (report.gate?.summary) lines.push(`Gate summary: ${report.gate.summary}`);
  if (report.vulnerabilities.length > 0) {
    lines.push("Findings to avoid:");
    report.vulnerabilities.slice(0, 5).forEach((finding) => {
      lines.push(`- ${finding.severity}: ${finding.title}. ${finding.recommendation}`);
    });
  }
  if (report.debateSummary?.judge?.final_summary) {
    lines.push(`Debate judge summary: ${report.debateSummary.judge.final_summary}`);
  }
  return lines.join("\n");
}

function PostAuditDecisionPanel({ report }: { report: AuditReport }) {
  const [reviewState, setReviewState] = useState<"idle" | "submitting" | "created" | "unavailable" | "error">("idle");
  const [reviewMessage, setReviewMessage] = useState("");
  const [riskAccepted, setRiskAccepted] = useState(false);
  const decision = useMemo(() => classifyHitlRisk(report), [report]);
  const canRiskProceed = decision.canProceed || riskAccepted;
  const generationHref = report.jobId ? `/generation?audit_id=${report.jobId}` : "/generation";
  const fixHref = report.jobId ? `/fix?audit_id=${report.jobId}` : "/fix";

  const handleManualReview = async () => {
    if (!report.jobId) {
      setReviewState("unavailable");
      setReviewMessage("This report has no audit job id, so it cannot create a formal review request.");
      return;
    }
    setReviewState("submitting");
    setReviewMessage("");
    try {
      const response = await requestAuditManualReview(report.jobId, {
        review_type: decision.tier === "high_risk" ? "gate_needs_review" : "manual_pause",
        title: "Post-audit human review",
        reason: `Post-audit decision requested by user: ${decision.label}.`,
        context: {
          hitl_tier: decision.tier,
          gate: report.gate ?? null,
          sandbox: report.sandbox ?? null,
          debate_status: report.debateStatus ?? null,
          debate_room_id: report.debateRoomId ?? null,
          reasons: decision.reasons,
        },
      });
      setReviewState("created");
      setReviewMessage(
        `${response.reused ? "Existing" : "New"} review #${response.review_id} is linked to Agent run #${response.run_id}.`
      );
    } catch (error) {
      const message = getApiErrorMessage(error, "Manual review request failed");
      setReviewState(message.includes("not created through an Agent run") ? "unavailable" : "error");
      setReviewMessage(message);
    }
  };

  return (
    <Card>
      <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h3 className="flex items-center gap-2 text-base font-semibold">
            <GitPullRequestArrow size={16} />
            Human Decision
          </h3>
          <p className="mt-1 text-sm text-text-muted-light dark:text-text-muted-dark">
            Review the audit gate before continuing to generation, fix, or manual approval.
          </p>
        </div>
        <span className={`rounded-app-sm border px-3 py-1 text-sm font-semibold ${decision.toneClass}`}>
          {decision.label}
        </span>
      </div>

      <div className="grid gap-3 lg:grid-cols-3">
        <div className="rounded-app-sm border border-border-light p-3 text-sm dark:border-border-dark">
          <p className="mb-2 font-semibold">Decision signals</p>
          <ul className="list-disc space-y-1 pl-4 text-xs text-text-muted-light dark:text-text-muted-dark">
            {decision.reasons.map((reason) => (
              <li key={reason}>{reason}</li>
            ))}
          </ul>
        </div>
        <div className="rounded-app-sm border border-border-light p-3 text-sm dark:border-border-dark">
          <p className="mb-2 font-semibold">Recommended path</p>
          <p className="text-xs text-text-muted-light dark:text-text-muted-dark">
            {decision.tier === "pass"
              ? "The report can proceed. Generation remains available with audit context attached."
              : decision.tier === "warning"
                ? "Proceed if the warning is acceptable, or use Fix/manual review for a stricter pass."
                : decision.tier === "high_risk"
                  ? "Prefer Fix or manual review before creating new production-facing code."
                  : "Resolve the review question before relying on the result for generation."}
          </p>
        </div>
        <div className="rounded-app-sm border border-border-light p-3 text-sm dark:border-border-dark">
          <p className="mb-2 font-semibold">Risk confirmation</p>
          {decision.requiresConfirmation ? (
            <label className="flex items-start gap-2 text-xs text-text-muted-light dark:text-text-muted-dark">
              <input
                type="checkbox"
                className="mt-0.5"
                checked={riskAccepted}
                onChange={(event) => setRiskAccepted(event.target.checked)}
              />
              I reviewed the high-risk or unresolved signals and still want to continue.
            </label>
          ) : (
            <p className="text-xs text-text-muted-light dark:text-text-muted-dark">
              No explicit risk override is required for this report.
            </p>
          )}
        </div>
      </div>

      <div className="mt-3 flex flex-wrap gap-2">
        <Link
          to={canRiskProceed ? generationHref : "#"}
          state={canRiskProceed ? { auditContext: buildGenerationPrompt(report) } : undefined}
          onClick={(event) => {
            if (!canRiskProceed) event.preventDefault();
          }}
        >
          <Button disabled={!canRiskProceed} title={!canRiskProceed ? "Confirm the unresolved risk before generating." : undefined}>
            <WandSparkles size={16} />
            Generate with Audit
          </Button>
        </Link>
        <Link to={fixHref}>
          <Button variant="secondary">
            <ShieldCheck size={16} />
            Start Fix
          </Button>
        </Link>
        <Button variant="secondary" onClick={handleManualReview} disabled={reviewState === "submitting"}>
          <FileWarning size={16} />
          {reviewState === "submitting" ? "Requesting..." : "Manual Review"}
        </Button>
      </div>

      {reviewMessage && (
        <p className={`mt-3 rounded-app-sm px-3 py-2 text-xs ${
          reviewState === "created"
            ? "bg-success/10 text-success"
            : reviewState === "unavailable"
              ? "bg-warning/10 text-warning"
              : "bg-danger/10 text-danger"
        }`}>
          {reviewMessage}
        </p>
      )}
    </Card>
  );
}

function SandboxPanel({ report }: { report: AuditReport }) {
  if (!report.sandbox) return null;
  const { ragContextCount, sandboxSuccess, sandboxErrorType, testSummary, pocRepairFallback, importGateResult } = report.sandbox;
  const hasFallback = pocRepairFallback?.status === "poc_repair_exhausted";
  const gateBlocked = importGateResult?.passed === false;

  return (
    <div className="space-y-3">
      {/* Import Gate Blocked */}
      {gateBlocked && (
        <div className="rounded-app-sm border border-danger/40 bg-danger/5 p-3">
          <div className="mb-2 flex items-center gap-2">
            <XCircle size={18} className="text-danger" />
            <span className="font-semibold text-danger">Environment not supported</span>
          </div>
          <p className="text-sm text-text-muted-light dark:text-text-muted-dark">
            {importGateResult.message || "The PoC imports Solidity libraries that are not preinstalled in the sandbox, so sandbox execution was blocked."}
          </p>
          {importGateResult.unsupported_imports && importGateResult.unsupported_imports.length > 0 && (
            <div className="mt-2 rounded-app-sm bg-background-light p-2 text-xs font-code dark:bg-background-dark">
              <p className="mb-1 font-medium text-text-muted-light dark:text-text-muted-dark">Unsupported imports:</p>
              {importGateResult.unsupported_imports.map((imp: string) => (
                <p key={imp} className="text-danger">- {imp}</p>
              ))}
            </div>
          )}
        </div>
      )}
      <div className="grid gap-3 sm:grid-cols-3">
        <Card className="!p-3">
          <div className="flex items-center gap-2 text-xs text-text-muted-light dark:text-text-muted-dark">
            <Database size={14} /> RAG Context
          </div>
          <p className="mt-1 text-xl font-bold">{ragContextCount ?? "—"}</p>
          <p className="text-xs text-text-muted-light dark:text-text-muted-dark">entries matched</p>
        </Card>
        <Card className="!p-3">
          <div className="flex items-center gap-2 text-xs text-text-muted-light dark:text-text-muted-dark">
            <FlaskConical size={14} /> Sandbox
          </div>
          {sandboxSuccess === true ? (
            <p className="mt-1 flex items-center gap-1 text-xl font-bold text-success">
              <CheckCircle size={18} /> Success
            </p>
          ) : sandboxSuccess === false ? (
            sandboxErrorType === "test_fail" ? (
              <p className="mt-1 flex items-center gap-1 text-xl font-bold text-warning">
                <AlertTriangle size={18} /> Unconfirmed
              </p>
            ) : sandboxErrorType === "compile_error" ? (
              <p className="mt-1 flex items-center gap-1 text-xl font-bold text-danger">
                <XCircle size={18} /> Compile Error
              </p>
            ) : sandboxErrorType === "import_gate_blocked" ? (
              <p className="mt-1 flex items-center gap-1 text-xl font-bold text-danger">
                <XCircle size={18} /> Import Blocked
              </p>
            ) : sandboxErrorType === "infra_error" || sandboxErrorType === "mcp_error" ? (
              <p className="mt-1 flex items-center gap-1 text-xl font-bold text-danger">
                <XCircle size={18} /> Infra Error
              </p>
            ) : (
              <p className="mt-1 flex items-center gap-1 text-xl font-bold text-danger">
                <XCircle size={18} /> Failed
              </p>
            )
          ) : (
            <p className="mt-1 text-xl font-bold text-text-muted-light dark:text-text-muted-dark">Skipped</p>
          )}
        </Card>
        <Card className="!p-3">
          <div className="flex items-center gap-2 text-xs text-text-muted-light dark:text-text-muted-dark">
            <Shield size={14} /> Pass Rate
          </div>
          <p className={`mt-1 text-xl font-bold ${
            report.passRate >= 80 ? "text-success" : report.passRate >= 50 ? "text-warning" : "text-danger"
          }`}>
            {report.passRate}%
          </p>
        </Card>
      </div>
      {sandboxErrorType && sandboxErrorType !== "quick_mode_skipped_docker" && (
        <div className={`rounded-app-sm px-3 py-2 text-xs ${
          sandboxErrorType === "test_fail"
            ? "border border-warning/30 bg-warning/10 text-warning"
            : "border border-danger/30 bg-danger/10 text-danger"
        }`}>
          {sandboxErrorType === "compile_error" ? (
            <><AlertTriangle size={12} className="inline mr-1" />PoC compilation failed — the generated exploit code has syntax or import errors.</>
          ) : sandboxErrorType === "test_fail" ? (
            <><AlertTriangle size={12} className="inline mr-1" />PoC compiled but assertions failed — the exploit did not trigger the expected vulnerability.</>
          ) : sandboxErrorType === "import_gate_blocked" ? (
            <><AlertTriangle size={12} className="inline mr-1" />Import gate blocked — the PoC imports libraries not available in the sandbox environment.</>
          ) : sandboxErrorType === "infra_error" || sandboxErrorType === "mcp_error" ? (
            <><AlertTriangle size={12} className="inline mr-1" />Sandbox infrastructure error — Docker or Foundry may be unavailable.</>
          ) : (
            <><AlertTriangle size={12} className="inline mr-1" />Sandbox error: {sandboxErrorType}</>
          )}
        </div>
      )}
      {testSummary && (
        <div className="rounded-app-sm border border-slate-300 bg-white p-3 text-xs text-slate-900 shadow-sm font-code">
          <p className="mb-1 text-text-muted-light dark:text-text-muted-dark">Test Summary:</p>
          {testSummary}
        </div>
      )}
      {sandboxSuccess === false && !hasFallback && (
        <div className={`rounded-app-sm p-3 text-xs text-text-main-light dark:text-text-main-dark ${
          sandboxErrorType === "test_fail"
            ? "border border-warning/30 bg-warning/10"
            : "border border-danger/30 bg-danger/10"
        }`}>
          <div className={`mb-2 flex items-center gap-2 font-semibold ${
            sandboxErrorType === "test_fail" ? "text-warning" : "text-danger"
          }`}>
            <AlertTriangle size={14} />
            Verification report
          </div>
          <p className="text-text-muted-light dark:text-text-muted-dark">
            {sandboxErrorType === "compile_error"
              ? "The generated PoC failed to compile in the Foundry sandbox. This usually indicates issues with the generated Solidity code, such as incorrect import paths, missing dependencies, or syntax errors. The self-healing mechanism attempted to repair the PoC but was unsuccessful."
              : sandboxErrorType === "test_fail"
                ? "The PoC compiled successfully but the forge test assertions did not pass. This means the exploit code ran but did not produce the expected vulnerable state change. The finding may still be valid — it just lacks execution-confirmed evidence. Consider reviewing the PoC logic manually."
                : "The sandbox executed the generated PoC but did not produce execution-confirmed evidence. Treat this finding as unconfirmed until a passing PoC or manual review supports it."}
          </p>
        </div>
      )}
      {sandboxSuccess === false && (
        <div className="rounded-app-sm border border-border-light p-3 text-xs dark:border-border-dark">
          <div className="mb-2 flex items-center gap-2 font-semibold">
            <ShieldCheck size={14} />
            Verification follow-up
          </div>
          <p className="text-text-muted-light dark:text-text-muted-dark">
            The audit workflow did not modify the target contract. This section only explains whether the sandbox proof needs PoC review before you start the Fix workflow.
          </p>
          <div className="mt-3 grid gap-2 md:grid-cols-2">
            <div className="rounded-app-sm bg-background-light p-2 dark:bg-background-dark">
              <p className="font-medium">PoC verification outcome</p>
              <p className="mt-1 text-text-muted-light dark:text-text-muted-dark">
                {hasFallback
                  ? "The final sandbox proof remains unconfirmed."
                  : sandboxErrorType === "compile_error"
                    ? "PoC failed to compile — the generated code has errors that could not be auto-repaired."
                    : sandboxErrorType === "test_fail"
                      ? "PoC compiled but exploit assertions failed — the vulnerability may still exist but the proof is unconfirmed."
                      : "PoC did not pass sandbox verification in this report."}
              </p>
            </div>
            <div className="rounded-app-sm bg-background-light p-2 dark:bg-background-dark">
              <p className="font-medium">Suggested next action</p>
              <p className="mt-1 text-text-muted-light dark:text-text-muted-dark">
                Click Start Fix to generate target-contract repair advice or a candidate patch. You can also manually review the PoC caller identity, msg.sender balances, funding, and fallback behavior.
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function ReportRepairPanel({ report }: { report: AuditReport }) {
  const blocking = report.gate?.blocking_findings ?? [];
  const failedSandbox = report.sandbox?.sandboxSuccess === false;

  return (
    <Card>
      <h3 className="mb-3 text-base font-semibold">Audit Verification Result</h3>
      <div className="grid gap-3 lg:grid-cols-3">
        <div className="rounded-app-sm border border-border-light p-3 text-sm dark:border-border-dark">
          <p className="text-xs text-text-muted-light dark:text-text-muted-dark">Gate verdict</p>
          <p className={`mt-1 text-xl font-bold ${
            report.gate?.status === "passed" ? "text-success" :
            report.gate?.status === "failed" ? "text-danger" : "text-warning"
          }`}>
            {report.gate?.status ?? report.jobStatus ?? "—"}
          </p>
          <p className="mt-2 text-xs text-text-muted-light dark:text-text-muted-dark">
            {report.gate?.summary || "No gate summary available."}
          </p>
        </div>
        <div className="rounded-app-sm border border-border-light p-3 text-sm dark:border-border-dark">
          <p className="text-xs text-text-muted-light dark:text-text-muted-dark">Sandbox proof</p>
          <p className={`mt-1 text-xl font-bold ${report.sandbox?.sandboxSuccess ? "text-success" : failedSandbox ? "text-warning" : ""}`}>
            {report.sandbox?.sandboxSuccess === true ? "Confirmed" : failedSandbox ? "Unconfirmed" : "—"}
          </p>
          <p className="mt-2 text-xs text-text-muted-light dark:text-text-muted-dark">
            {failedSandbox ? "Final proof is not execution-confirmed." : report.sandbox?.testSummary || "No sandbox details available."}
          </p>
        </div>
        <div className="rounded-app-sm border border-border-light p-3 text-sm dark:border-border-dark">
          <p className="text-xs text-text-muted-light dark:text-text-muted-dark">PoC verification state</p>
          <p className="mt-1 text-xl font-bold text-warning">
            {failedSandbox ? "Needs Fix or review" : "No action needed"}
          </p>
          <p className="mt-2 text-xs text-text-muted-light dark:text-text-muted-dark">
            {failedSandbox
              ? "Click Start Fix to repair the target contract, or use manual review before treating the candidate as confirmed."
              : "The audit result does not require a target-contract fix from this panel."}
          </p>
        </div>
      </div>

      {blocking.length > 0 && (
        <div className="mt-3 rounded-app-sm border border-danger/30 bg-danger/5 p-3 text-sm">
          <p className="mb-2 font-semibold text-danger">Blocking findings</p>
          <div className="space-y-2">
            {blocking.map((finding, index) => (
              <div key={`${finding.title}-${index}`} className="rounded-app-sm bg-background-light p-2 dark:bg-background-dark">
                <p className="font-medium">{finding.title}</p>
                <p className="text-xs uppercase text-danger">{finding.severity}</p>
                <p className="mt-1 text-xs text-text-muted-light dark:text-text-muted-dark">{finding.rationale}</p>
              </div>
            ))}
          </div>
        </div>
      )}

    </Card>
  );
}

function EvidenceTable({ values }: { values?: Record<string, string> }) {
  const entries = Object.entries(values ?? {});
  if (entries.length === 0) return <p className="text-xs text-text-muted-light dark:text-text-muted-dark">No structured values captured.</p>;
  return (
    <div className="overflow-auto rounded-app-sm border border-border-light dark:border-border-dark">
      <table className="w-full text-left text-xs">
        <tbody>
          {entries.map(([label, value]) => (
            <tr key={label} className="border-b border-border-light last:border-0 dark:border-border-dark">
              <th className="w-1/2 px-2 py-1.5 font-medium text-text-muted-light dark:text-text-muted-dark">{label}</th>
              <td className="px-2 py-1.5 font-code">{value}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DifferentialEvidencePanel({ report }: { report: AuditReport }) {
  const evidence = report.differentialEvidence;
  if (!evidence && !report.verificationPlan) return null;
  const plan = report.verificationPlan;

  return (
    <div className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-3">
        <Card className="!p-3">
          <div className="flex items-center gap-2 text-xs text-text-muted-light dark:text-text-muted-dark">
            <GitCompareArrows size={14} /> Differential
          </div>
          {evidence?.confirmed ? (
            <p className="mt-1 flex items-center gap-1 text-xl font-bold text-danger">
              <AlertTriangle size={18} /> Confirmed
            </p>
          ) : (
            <p className="mt-1 text-xl font-bold text-text-muted-light dark:text-text-muted-dark">
              {evidence ? "Inconclusive" : "Planned"}
            </p>
          )}
        </Card>
        <Card className="!p-3">
          <p className="text-xs text-text-muted-light dark:text-text-muted-dark">Confidence</p>
          <p className="mt-1 text-xl font-bold">{evidence?.confidence ?? "—"}</p>
        </Card>
        <Card className="!p-3">
          <p className="text-xs text-text-muted-light dark:text-text-muted-dark">Assertions</p>
          <p className="mt-1 text-xl font-bold">{evidence?.assertion_count ?? "—"}</p>
        </Card>
      </div>

      {(plan?.target_action || evidence?.target_action) && (
        <p className="text-sm">
          <span className="font-medium">Target action:</span> {plan?.target_action ?? evidence?.target_action}
        </p>
      )}
      {(plan?.expected_delta || evidence?.expected_delta) && (
        <p className="text-sm">
          <span className="font-medium">Expected delta:</span> {plan?.expected_delta ?? evidence?.expected_delta}
        </p>
      )}
      {evidence?.reason && (
        <p className="rounded-app-sm bg-background-light px-3 py-2 text-sm text-text-muted-light dark:bg-background-dark dark:text-text-muted-dark">
          {evidence.reason}
        </p>
      )}

      <div className="grid gap-3 md:grid-cols-3">
        <div>
          <p className="mb-1 text-xs font-medium text-text-muted-light dark:text-text-muted-dark">Pre State</p>
          <EvidenceTable values={evidence?.pre} />
        </div>
        <div>
          <p className="mb-1 text-xs font-medium text-text-muted-light dark:text-text-muted-dark">Post State</p>
          <EvidenceTable values={evidence?.post} />
        </div>
        <div>
          <p className="mb-1 text-xs font-medium text-text-muted-light dark:text-text-muted-dark">Delta</p>
          <EvidenceTable values={evidence?.deltas} />
        </div>
      </div>
    </div>
  );
}

function DebateReviewPanel({ report }: { report: AuditReport }) {
  const [room, setRoom] = useState<DebateRoomDto | null>(null);
  const [loadingRoom, setLoadingRoom] = useState(false);
  const [roomUnavailable, setRoomUnavailable] = useState(false);
  const [transcriptOpen, setTranscriptOpen] = useState(false);
  const [exactTokenStats, setExactTokenStats] = useState<{
    summaryTokens: number;
    transcriptTokens: number;
    totalTokens: number;
    messageTokens: Array<{ id: number; tokens: number }>;
  } | null>(null);
  const [tokenStatsLoading, setTokenStatsLoading] = useState(false);

  useEffect(() => {
    if (!report.jobId) return;
    let cancelled = false;
    setRoom(null);
    setLoadingRoom(true);
    setRoomUnavailable(false);
    void getAuditDebate(report.jobId)
      .then((data) => {
        if (!cancelled) setRoom(data);
      })
      .catch(() => {
        if (!cancelled) setRoomUnavailable(true);
      })
      .finally(() => {
        if (!cancelled) setLoadingRoom(false);
      });
    return () => {
      cancelled = true;
    };
  }, [report.jobId]);

  const roomSummary = room?.summary && typeof room.summary === "object" ? room.summary as DebateSummary : undefined;
  const debate = report.debateSummary ?? roomSummary;
  const judge = debate?.judge;
  const attackerClaims = debate?.attacker?.claims ?? [];
  const defenderResponses = debate?.defender?.responses ?? [];
  const confirmed = judge?.confirmed_findings ?? [];
  const disputed = judge?.disputed_findings ?? [];
  const messages = room?.messages ?? [];
  const debateRoomId = report.debateRoomId ?? room?.id;
  const debateStatus = report.debateStatus ?? room?.status;

  const estimatedTokenStats = useMemo(() => {
    const summaryTokens = estimateTokens(debate);
    const messageTokens = messages.map((message) => ({
      id: message.id,
      tokens: estimateTokens(message.content || message.payload_json),
    }));
    const transcriptTokens = messageTokens.reduce((total, message) => total + message.tokens, 0);
    return {
      summaryTokens,
      transcriptTokens,
      totalTokens: summaryTokens + transcriptTokens,
      messageTokens,
    };
  }, [debate, messages]);

  useEffect(() => {
    if (!debate && messages.length === 0) {
      setExactTokenStats(null);
      setTokenStatsLoading(false);
      return;
    }
    let cancelled = false;
    setTokenStatsLoading(true);
    void Promise.all([
      countTokens(debate),
      Promise.all(messages.map(async (message) => ({
        id: message.id,
        tokens: await countTokens(message.content || message.payload_json),
      }))),
    ]).then(([summaryTokens, messageTokens]) => {
      if (cancelled) return;
      const transcriptTokens = messageTokens.reduce((total, message) => total + message.tokens, 0);
      setExactTokenStats({
        summaryTokens,
        transcriptTokens,
        totalTokens: summaryTokens + transcriptTokens,
        messageTokens,
      });
    }).finally(() => {
      if (!cancelled) setTokenStatsLoading(false);
    });
    return () => {
      cancelled = true;
    };
  }, [debate, messages]);

  const tokenStats = exactTokenStats ?? estimatedTokenStats;
  const messageTokenById = useMemo(
    () => new Map(tokenStats.messageTokens.map((message) => [message.id, message.tokens])),
    [tokenStats.messageTokens]
  );
  if (!debate && !report.debateStatus && !room && !loadingRoom) return null;

  const roleClass = (role: string) => {
    if (role === "attacker") return "border-warning/30 bg-warning/10 text-warning";
    if (role === "defender") return "border-brand-dark/30 bg-brand-dark/10 text-brand-dark";
    if (role === "judge") return "border-success/30 bg-success/10 text-success";
    return "border-border-light bg-background-light text-text-muted-light dark:border-border-dark dark:bg-background-dark dark:text-text-muted-dark";
  };

  return (
    <Card>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-base font-semibold">
          <MessageSquare size={16} />
          Debate Review
        </h3>
        <div className="flex flex-wrap gap-2 text-xs">
          {debateRoomId && (
            <span className="rounded-app-sm bg-background-light px-2 py-1 font-code dark:bg-background-dark">
              #{debateRoomId}
            </span>
          )}
          {debateStatus && (
            <span className={`rounded-app-sm px-2 py-1 font-medium ${
              debateStatus === "succeeded"
                ? "bg-success/10 text-success"
                : debateStatus === "failed"
                  ? "bg-danger/10 text-danger"
                  : "bg-warning/10 text-warning"
            }`}>
              {debateStatus}
            </span>
          )}
          {loadingRoom && (
            <span className="rounded-app-sm bg-background-light px-2 py-1 text-text-muted-light dark:bg-background-dark dark:text-text-muted-dark">
              loading transcript
            </span>
          )}
        </div>
      </div>

      {judge && (
        <div className="mb-3 grid gap-3 md:grid-cols-3">
          <div className="rounded-app-sm border border-border-light p-3 text-sm dark:border-border-dark">
            <p className="text-xs text-text-muted-light dark:text-text-muted-dark">Judge verdict</p>
            <p className={`mt-1 text-xl font-bold ${
              judge.verdict === "safe" ? "text-success" :
              judge.verdict === "critical" || judge.verdict === "vulnerable" ? "text-danger" : "text-warning"
            }`}>
              {judge.verdict ?? "—"}
            </p>
          </div>
          <div className="rounded-app-sm border border-border-light p-3 text-sm dark:border-border-dark">
            <p className="text-xs text-text-muted-light dark:text-text-muted-dark">Confidence</p>
            <p className="mt-1 text-xl font-bold">{typeof judge.confidence === "number" ? judge.confidence : "—"}</p>
          </div>
          <div className="rounded-app-sm border border-border-light p-3 text-sm dark:border-border-dark">
            <p className="text-xs text-text-muted-light dark:text-text-muted-dark">Required action</p>
            <p className="mt-1 text-xl font-bold">{judge.required_action ?? "—"}</p>
          </div>
        </div>
      )}

      {judge?.final_summary && (
        <p className="mb-3 rounded-app-sm bg-background-light px-3 py-2 text-sm text-text-muted-light dark:bg-background-dark dark:text-text-muted-dark">
          {judge.final_summary}
        </p>
      )}

      <div className="grid gap-3 xl:grid-cols-3">
        <div className="rounded-app-sm border border-border-light p-3 dark:border-border-dark">
          <p className="mb-2 font-semibold">Attacker claims</p>
          {attackerClaims.length > 0 ? (
            <div className="space-y-2">
              {attackerClaims.map((claim, index) => (
                <div key={`${claim.title}-${index}`} className="rounded-app-sm bg-background-light p-2 text-xs dark:bg-background-dark">
                  <div className="mb-1 flex items-center justify-between gap-2">
                    <p className="font-medium">{claim.title ?? `Claim ${index + 1}`}</p>
                    <span className="uppercase text-warning">{claim.risk ?? claim.severity ?? "risk"}</span>
                  </div>
                  {claim.evidence && <p className="text-text-muted-light dark:text-text-muted-dark">{claim.evidence}</p>}
                  {claim.exploit_path && <p className="mt-1 text-text-muted-light dark:text-text-muted-dark">Path: {claim.exploit_path}</p>}
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-text-muted-light dark:text-text-muted-dark">No attacker claims recorded.</p>
          )}
        </div>

        <div className="rounded-app-sm border border-border-light p-3 dark:border-border-dark">
          <p className="mb-2 font-semibold">Defender responses</p>
          {defenderResponses.length > 0 ? (
            <div className="space-y-2">
              {defenderResponses.map((response, index) => (
                <div key={`${response.claim_title}-${index}`} className="rounded-app-sm bg-background-light p-2 text-xs dark:bg-background-dark">
                  <div className="mb-1 flex items-center justify-between gap-2">
                    <p className="font-medium">{response.claim_title ?? `Response ${index + 1}`}</p>
                    <span className="uppercase text-brand-dark">{response.assessment ?? "assessment"}</span>
                  </div>
                  {response.reason && <p className="text-text-muted-light dark:text-text-muted-dark">{response.reason}</p>}
                  {response.recommended_fix && <p className="mt-1 text-text-muted-light dark:text-text-muted-dark">Fix: {response.recommended_fix}</p>}
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-text-muted-light dark:text-text-muted-dark">No defender responses recorded.</p>
          )}
        </div>

        <div className="rounded-app-sm border border-border-light p-3 dark:border-border-dark">
          <p className="mb-2 font-semibold">Judge findings</p>
          {confirmed.length > 0 && (
            <div className="mb-3 space-y-2">
              <p className="text-xs font-medium text-success">Confirmed</p>
              {confirmed.map((finding, index) => (
                <div key={`${finding.title}-confirmed-${index}`} className="rounded-app-sm bg-success/5 p-2 text-xs">
                  <div className="mb-1 flex items-center justify-between gap-2">
                    <p className="font-medium">{finding.title ?? `Finding ${index + 1}`}</p>
                    <span className="uppercase text-success">{finding.severity ?? "severity"}</span>
                  </div>
                  <p className="text-text-muted-light dark:text-text-muted-dark">{finding.rationale ?? finding.reason ?? ""}</p>
                </div>
              ))}
            </div>
          )}
          {disputed.length > 0 && (
            <div className="space-y-2">
              <p className="text-xs font-medium text-warning">Disputed / needs review</p>
              {disputed.map((finding, index) => (
                <div key={`${finding.title}-disputed-${index}`} className="rounded-app-sm bg-warning/10 p-2 text-xs">
                  <p className="font-medium">{finding.title ?? `Dispute ${index + 1}`}</p>
                  <p className="mt-1 text-text-muted-light dark:text-text-muted-dark">{finding.reason ?? finding.rationale ?? ""}</p>
                </div>
              ))}
            </div>
          )}
          {confirmed.length === 0 && disputed.length === 0 && (
            <p className="text-xs text-text-muted-light dark:text-text-muted-dark">No judge findings recorded.</p>
          )}
        </div>
      </div>

      {(debate?.attacker?.overall_attacker_view || debate?.defender?.overall_defender_view) && (
        <div className="mt-3 grid gap-3 md:grid-cols-2">
          {debate.attacker?.overall_attacker_view && (
            <div className="rounded-app-sm bg-background-light p-3 text-xs text-text-muted-light dark:bg-background-dark dark:text-text-muted-dark">
              <p className="mb-1 font-semibold text-text-main-light dark:text-text-main-dark">Attacker summary</p>
              {debate.attacker.overall_attacker_view}
            </div>
          )}
          {debate.defender?.overall_defender_view && (
            <div className="rounded-app-sm bg-background-light p-3 text-xs text-text-muted-light dark:bg-background-dark dark:text-text-muted-dark">
              <p className="mb-1 font-semibold text-text-main-light dark:text-text-main-dark">Defender summary</p>
              {debate.defender.overall_defender_view}
            </div>
          )}
        </div>
      )}

      {messages.length > 0 && (
        <div className="mt-3 rounded-app-sm border border-border-light dark:border-border-dark">
          <button
            type="button"
            className="flex w-full items-center justify-between gap-3 px-3 py-2 text-left text-sm font-semibold"
            onClick={() => setTranscriptOpen((value) => !value)}
          >
            <span className="flex items-center gap-2">
              {transcriptOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
              Debate transcript
            </span>
            <span className="text-xs font-normal text-text-muted-light dark:text-text-muted-dark">
              {messages.length} messages · {formatTokenCount(tokenStats.totalTokens)} visible tokens
              {tokenStatsLoading ? " · calculating" : ""}
            </span>
          </button>
          {transcriptOpen && (
            <div className="max-h-[520px] space-y-2 overflow-auto border-t border-border-light p-3 dark:border-border-dark">
              {messages.map((message) => (
                <div key={message.id} className="rounded-app-sm bg-background-light p-3 text-xs dark:bg-background-dark">
                  <div className="mb-2 flex flex-wrap items-center gap-2">
                    <span className={`rounded-app-sm border px-2 py-0.5 font-semibold uppercase ${roleClass(message.role)}`}>
                      {message.role}
                    </span>
                    <span className="font-code text-text-muted-light dark:text-text-muted-dark">#{message.seq}</span>
                    <span className="rounded-app-sm bg-surface-light px-2 py-0.5 font-code text-text-muted-light dark:bg-surface-dark dark:text-text-muted-dark">
                      {formatTokenCount(messageTokenById.get(message.id) ?? 0)} tokens
                    </span>
                    <span className="text-text-muted-light dark:text-text-muted-dark">
                      {new Date(message.created_at).toLocaleString()}
                    </span>
                  </div>
                  <pre className="whitespace-pre-wrap break-words font-sans leading-relaxed text-text-main-light dark:text-text-main-dark">
                    {message.content || stringifyForTokenCount(message.payload_json)}
                  </pre>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {roomUnavailable && report.debateRoomId && (
        <p className="mt-3 rounded-app-sm border border-warning/30 bg-warning/10 px-3 py-2 text-xs text-warning">
          Debate transcript is unavailable for this report, but the stored debate summary is shown above.
        </p>
      )}
    </Card>
  );
}

function ProcessTimelinePanel({ report }: { report: AuditReport }) {
  const [open, setOpen] = useState(false);
  const steps = report.processTimeline ?? [];
  if (steps.length === 0) return null;

  const statusClass = (status: string) => {
    if (status === "completed") return "border-success bg-success text-white";
    if (status === "failed") return "border-danger bg-danger text-white";
    if (status === "warning") return "border-warning bg-warning text-white";
    if (status === "running") return "border-brand-dark bg-brand-dark text-white";
    return "border-slate-300 bg-slate-100 text-slate-500 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400";
  };

  const statusTextClass = (status: string) => {
    if (status === "completed") return "text-success";
    if (status === "failed") return "text-danger";
    if (status === "warning") return "text-warning";
    if (status === "running") return "text-brand-dark";
    return "text-text-muted-light dark:text-text-muted-dark";
  };

  return (
    <Card>
      <button
        type="button"
        className="flex w-full items-center justify-between gap-3 text-left"
        onClick={() => setOpen((value) => !value)}
      >
        <div>
          <h3 className="flex items-center gap-2 text-base font-semibold">
            <ListChecks size={16} />
            Process Timeline
          </h3>
          <p className="mt-1 text-sm text-text-muted-light dark:text-text-muted-dark">
            Audit steps inferred from events, verification evidence, debate, and gate output.
          </p>
        </div>
        <span className="flex items-center gap-2 text-sm text-text-muted-light dark:text-text-muted-dark">
          {open ? "Hide" : "Show"}
          {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
        </span>
      </button>

      {open && (
        <div className="mt-4 space-y-3">
          {steps.map((step, index) => (
            <div key={step.key} className="grid grid-cols-[24px_minmax(0,1fr)] gap-3">
              <div className="flex flex-col items-center">
                <div className={`mt-0.5 flex h-6 w-6 items-center justify-center rounded-full border ${statusClass(step.status)}`}>
                  {step.status === "completed" ? <Check size={13} /> : step.status === "failed" ? <XCircle size={13} /> : step.status === "warning" ? <AlertTriangle size={13} /> : <Circle size={11} />}
                </div>
                {index < steps.length - 1 && <div className="mt-1 h-full min-h-8 w-px bg-border-light dark:bg-border-dark" />}
              </div>
              <div className="rounded-app-sm border border-border-light p-3 text-sm dark:border-border-dark">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <p className="font-semibold">{step.label}</p>
                    <p className="mt-1 text-text-muted-light dark:text-text-muted-dark">{step.summary}</p>
                  </div>
                  <div className="text-right">
                    <p className={`text-xs font-semibold uppercase ${statusTextClass(step.status)}`}>{step.status}</p>
                    {step.timestamp && (
                      <p className="mt-1 text-xs text-text-muted-light dark:text-text-muted-dark">
                        {new Date(step.timestamp).toLocaleString()}
                      </p>
                    )}
                  </div>
                </div>
                {step.detail && Object.keys(step.detail).length > 0 && (
                  <details className="mt-2">
                    <summary className="cursor-pointer text-xs text-brand-dark">Details</summary>
                    <pre className="mt-2 max-h-56 overflow-auto rounded-app-sm bg-background-light p-2 text-xs text-text-main-light dark:bg-background-dark dark:text-text-main-dark">
                      {JSON.stringify(step.detail, null, 2)}
                    </pre>
                  </details>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}

function PoCCodeBlock({ code }: { code: string }) {
  const [copied, setCopied] = useState(false);
  const handleCopy = useCallback(() => {
    void navigator.clipboard.writeText(code).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  }, [code]);

  return (
    <div className="relative">
      <Button size="sm" variant="secondary" className="absolute right-2 top-2 z-10" onClick={handleCopy}>
        {copied ? <Check size={14} /> : <Copy size={14} />}
        {copied ? "Copied" : "Copy"}
      </Button>
      <pre className="max-h-[500px] overflow-auto rounded-app-md border border-slate-300 bg-white p-4 text-sm text-slate-900 shadow-sm font-code">
        {code || "(No PoC code generated)"}
      </pre>
    </div>
  );
}

function formatReportDate(value: string | undefined): string {
  return formatPrintDate(value);
}

function renderTextList(items: Array<unknown> | undefined): string {
  if (!items || items.length === 0) return "None recorded.";
  return items.map((item) => `- ${String(item ?? "")}`).join("\n");
}

function renderFindingCards(findings: Array<{
  title?: string;
  severity?: string;
  risk?: string;
  rationale?: string;
  reason?: string;
  description?: string;
  evidence?: string;
  exploit_path?: string;
  recommended_fix?: string;
  recommendation?: string;
}>): string {
  if (findings.length === 0) return "<p class=\"muted\">No findings recorded.</p>";
  return findings.map((finding, index) => {
    const severity = finding.severity ?? finding.risk ?? "unknown";
    const body = finding.rationale ?? finding.reason ?? finding.description ?? finding.evidence ?? "";
    const fix = finding.recommended_fix ?? finding.recommendation ?? "";
    return `
      <article class="finding">
        <div class="finding-title">
          <span>${index + 1}. ${escapeHtml(finding.title ?? "Finding")}</span>
          <span class="pill">${escapeHtml(severity)}</span>
        </div>
        ${body ? `<p>${escapeHtml(body)}</p>` : ""}
        ${finding.exploit_path ? `<p><strong>Exploit path:</strong> ${escapeHtml(finding.exploit_path)}</p>` : ""}
        ${fix ? `<p><strong>Recommended fix:</strong> ${escapeHtml(fix)}</p>` : ""}
      </article>
    `;
  }).join("");
}

function downloadAuditReport(report: AuditReport): void {
  const gate = report.gate;
  const sandbox = report.sandbox;
  const debate = report.debateSummary;
  const judge = debate?.judge;
  const attackerClaims = debate?.attacker?.claims ?? [];
  const defenderResponses = debate?.defender?.responses ?? [];
  const confirmedFindings = judge?.confirmed_findings ?? [];
  const disputedFindings = judge?.disputed_findings ?? [];
  const blockingFindings = gate?.blocking_findings ?? [];
  const vulnerabilities = report.vulnerabilities ?? [];
  const pocPreview = report.pocCode ? report.pocCode : "";

  openPrintableDocument({
    title: `Audit Report ${report.jobId ? `#${report.jobId}` : ""}`,
    subtitle: `Generated at ${formatReportDate(report.generatedAt)}`,
    meta: [
      ["Contract hash", report.contractHash],
      ["Job status", report.jobStatus ?? "—"],
      ["Gate", gate?.status ?? "—"],
      ["Risk level", gate?.risk_level ?? "—"],
    ],
    sections: [
      {
        title: "Summary",
        html: renderKeyValueTable([
          ["Overall score", `${report.passRate}%`],
          ["High/Critical", report.dangerCount],
          ["Warnings", report.warningCount],
          ["Gate status", gate?.status ?? "—"],
          ["Gate summary", gate?.summary ?? "No gate summary available."],
        ]),
      },
      {
        title: "Blocking Findings",
        html: blockingFindings.length > 0 ? renderFindingCards(blockingFindings) : `<p class="muted">No blocking findings.</p>`,
      },
      {
        title: "Vulnerabilities",
        html: renderFindingCards(vulnerabilities.map((finding) => ({
          title: finding.title,
          severity: finding.severity,
          description: finding.description,
          recommended_fix: finding.recommendation,
        }))),
      },
      {
        title: "Sandbox & Differential Evidence",
        html: renderKeyValueTable([
          ["RAG context", sandbox?.ragContextCount ?? "—"],
          ["Sandbox success", sandbox?.sandboxSuccess ?? "—"],
          ["Sandbox error", sandbox?.sandboxErrorType ?? "—"],
          ["Test summary", sandbox?.testSummary ?? "—"],
          ["Differential confirmed", report.differentialEvidence?.confirmed ?? "—"],
          ["Differential reason", report.differentialEvidence?.reason ?? "—"],
          ["Target action", report.verificationPlan?.target_action ?? report.differentialEvidence?.target_action ?? "—"],
          ["Expected delta", report.verificationPlan?.expected_delta ?? report.differentialEvidence?.expected_delta ?? "—"],
        ]),
      },
      {
        title: "Debate Review",
        pageBreakBefore: true,
        html: [
          renderKeyValueTable([
            ["Status", report.debateStatus ?? "—"],
            ["Room", report.debateRoomId ?? "—"],
            ["Judge verdict", judge?.verdict ?? "—"],
            ["Judge confidence", judge?.confidence ?? "—"],
            ["Final summary", judge?.final_summary ?? "—"],
          ]),
          `<h3>Attacker claims</h3>${renderFindingCards(attackerClaims)}`,
          `<h3>Defender responses</h3>${renderFindingCards(defenderResponses.map((response) => ({
            title: response.claim_title ?? response.title,
            severity: response.assessment,
            reason: response.reason,
            recommended_fix: response.recommended_fix,
          })))}`,
          `<h3>Judge confirmed findings</h3>${renderFindingCards(confirmedFindings)}`,
          `<h3>Judge disputed findings</h3>${renderFindingCards(disputedFindings)}`,
        ].join(""),
      },
      ...(report.verificationPlan ? [{
        title: "Verification Plan",
        html: renderKeyValueTable([
          ["Target action", report.verificationPlan.target_action ?? "—"],
          ["Expected delta", report.verificationPlan.expected_delta ?? "—"],
          ["Pre-state queries", renderTextList(report.verificationPlan.pre_state_queries)],
          ["Post-state queries", renderTextList(report.verificationPlan.post_state_queries)],
        ]),
      }] : []),
      ...(pocPreview ? [{
        title: "Generated PoC",
        pageBreakBefore: true,
        html: renderCodeBlock(pocPreview),
      }] : []),
      ...(report.markdownReport ? [{
        title: "Raw Markdown Report",
        pageBreakBefore: true,
        html: renderCodeBlock(report.markdownReport),
      }] : []),
    ],
  });
}

interface Props {
  report: AuditReport;
}

export function AuditReportView({ report }: Props) {
  const handleDownloadPdf = useCallback(() => {
    downloadAuditReport(report);
  }, [report]);

  return (
    <div className="space-y-4" id="audit-report">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-lg font-semibold">Audit Report</h3>
          <p className="text-sm text-text-muted-light dark:text-text-muted-dark">
            {report.jobId ? `Job #${report.jobId}` : "Current audit"} · {formatReportDate(report.generatedAt)}
          </p>
        </div>
        <Button type="button" variant="secondary" onClick={handleDownloadPdf}>
          <Download size={16} />
          Download PDF
        </Button>
      </div>

      {/* Summary cards */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="!p-4">
          <p className="text-xs text-text-muted-light dark:text-text-muted-dark">Overall Score</p>
          <p className={`mt-1 text-2xl font-bold ${
            report.passRate >= 80 ? "text-success" : report.passRate >= 50 ? "text-warning" : "text-danger"
          }`}>
            {report.passRate}%
          </p>
        </Card>
        <Card className="!p-4">
          <p className="text-xs text-text-muted-light dark:text-text-muted-dark">High/Critical</p>
          <p className="mt-1 text-2xl font-bold text-danger">{report.dangerCount}</p>
        </Card>
        <Card className="!p-4">
          <p className="text-xs text-text-muted-light dark:text-text-muted-dark">Warnings</p>
          <p className="mt-1 text-2xl font-bold text-warning">{report.warningCount}</p>
        </Card>
        <Card className="!p-4">
          <p className="text-xs text-text-muted-light dark:text-text-muted-dark">Gate Status</p>
          <p className={`mt-1 text-2xl font-bold ${
            report.gate?.status === "passed" ? "text-success" :
            report.gate?.status === "failed" ? "text-danger" : "text-warning"
          }`}>
            {report.gate?.status?.replace("_", " ") ?? report.jobStatus ?? "—"}
          </p>
        </Card>
      </div>

      {/* Failed error */}
      {report.jobStatus === "failed" && report.errorDetail && (
        <Card className="border border-danger/40 text-sm text-danger">
          <p className="font-semibold">Audit Failed</p>
          <p className="mt-1">{report.errorDetail}</p>
        </Card>
      )}

      {/* Vulnerability table */}
      <Card>
        <h3 className="mb-3 text-base font-semibold">Vulnerabilities</h3>
        {report.vulnerabilities.length > 0 ? (
          <VulnerabilityTable rows={report.vulnerabilities} />
        ) : (
          <p className="text-sm text-text-muted-light dark:text-text-muted-dark">No vulnerabilities detected.</p>
        )}
      </Card>

      <PostAuditDecisionPanel report={report} />

      <DebateReviewPanel report={report} />

      <ReportRepairPanel report={report} />

      {/* PoC Code */}
      {report.pocCode && (
        <Card>
          <h3 className="mb-3 text-base font-semibold">PoC Code</h3>
          <PoCCodeBlock code={report.pocCode} />
        </Card>
      )}

      {/* Differential Evidence */}
      {(report.differentialEvidence || report.verificationPlan) && (
        <Card>
          <h3 className="mb-3 text-base font-semibold">Exploit Evidence</h3>
          <DifferentialEvidencePanel report={report} />
        </Card>
      )}

      {/* Sandbox Details */}
      {report.sandbox && (
        <Card>
          <h3 className="mb-3 text-base font-semibold">Sandbox Verification</h3>
          <SandboxPanel report={report} />
        </Card>
      )}

      <ProcessTimelinePanel report={report} />
    </div>
  );
}
