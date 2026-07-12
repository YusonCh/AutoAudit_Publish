import { translateError } from "@/utils/format";
import type { AuditEventDto, AuditJobDto, AuditGateResult, AuditLog, AuditProcessStep, AuditReport, AuditStage, DebateSummary, DifferentialEvidence, ImportGateResult, SandboxDetails, VerificationPlan, Vulnerability } from "@/types";

function normalizeRiskLevel(raw: string): AuditGateResult["risk_level"] {
  const v = raw.toLowerCase();
  if (v === "low" || v === "medium" || v === "high" || v === "critical") return v;
  return "unknown";
}

function severityFromVulnType(vulnType: string): Vulnerability["severity"] {
  const t = vulnType.toLowerCase();
  if (t.includes("critical") || t.includes("High Risk") || t.includes("reentrancy")) return "danger";
  return "warning";
}

function mapSeverity(s: string): Vulnerability["severity"] {
  const v = s.toLowerCase();
  if (v === "critical" || v === "high") return "danger";
  if (v === "medium") return "warning";
  return "warning";
}

function isPocDependentFinding(text: string): boolean {
  const v = text.toLowerCase();
  return [
    "poc",
    "sandbox",
    "donation",
    "profit",
    "redeem",
    "share price",
    "differential",
  ].some((token) => v.includes(token));
}

function pickResultEvent(events: AuditEventDto[]) {
  return [...events].reverse().find((e) => e.message === "audit_graph_result" || e.message === "Audit result");
}

function pickFailEvent(events: AuditEventDto[]) {
  return [...events].reverse().find(
    (e) => e.message === "audit_graph_failed" || e.message === "Audit failed"
  );
}

function pickCompletedEvent(events: AuditEventDto[]) {
  return [...events].reverse().find(
    (e) => e.message === "Audit completed" || e.message === "Embedded audit completed"
  );
}

function latestEventMatching(events: AuditEventDto[], patterns: string[]): AuditEventDto | undefined {
  return [...events].reverse().find((event) => {
    const value = `${event.message} ${event.source}`.toLowerCase();
    return patterns.some((pattern) => value.includes(pattern));
  });
}

function buildAuditProcessTimeline(
  job: AuditJobDto,
  events: AuditEventDto[],
  finalReport: Record<string, unknown>,
  gate?: AuditGateResult
): AuditProcessStep[] {
  const isDone = job.status === "succeeded" || job.status === "failed" || job.status === "cancelled";
  const failed = job.status === "failed" || job.status === "cancelled";
  const sandboxSuccess = finalReport.sandbox_success as boolean | null | undefined;
  const debateStatus = String(finalReport.debate_status ?? "");

  const createdEvent = latestEventMatching(events, ["audit job created", "embedded audit job created"]);
  const startedEvent = latestEventMatching(events, ["audit started", "embedded audit started"]);
  const kgEvent = latestEventMatching(events, ["kg", "context-extractor"]);
  const candidateEvent = latestEventMatching(events, ["candidate", "finding"]);
  const sandboxEvent = latestEventMatching(events, ["sandbox", "foundry"]);
  const debateEvent = latestEventMatching(events, ["debate"]);
  const resultEvent = pickResultEvent(events);
  const gateEvent = latestEventMatching(events, ["gate"]);

  const steps: AuditProcessStep[] = [
    {
      key: "input",
      label: "Input accepted",
      status: createdEvent || startedEvent || isDone ? "completed" : "running",
      summary: createdEvent?.message ?? "Audit job was created.",
      timestamp: createdEvent?.ts ?? job.created_at,
      detail: createdEvent?.payload_json,
    },
    {
      key: "analysis",
      label: "Knowledge and finding analysis",
      status: kgEvent || candidateEvent || resultEvent || isDone ? "completed" : "running",
      summary: candidateEvent?.message ?? kgEvent?.message ?? "RAG, KG, and candidate finding analysis.",
      timestamp: candidateEvent?.ts ?? kgEvent?.ts,
      detail: candidateEvent?.payload_json ?? kgEvent?.payload_json,
    },
    {
      key: "verification",
      label: "PoC and sandbox verification",
      status:
        sandboxSuccess === true
          ? "completed"
          : sandboxSuccess === false
            ? "warning"
            : job.mode === "quick"
              ? "skipped"
              : sandboxEvent
                ? "warning"
                : isDone
                  ? "skipped"
                  : "running",
      summary:
        sandboxSuccess === true
          ? "Sandbox produced execution evidence."
          : sandboxSuccess === false
            ? String(finalReport.sandbox_error_type ?? "Sandbox did not confirm the PoC.")
            : job.mode === "quick"
              ? "Quick mode skipped Docker sandbox verification."
              : sandboxEvent?.message ?? "Sandbox verification pending or unavailable.",
      timestamp: sandboxEvent?.ts,
      detail: sandboxEvent?.payload_json,
    },
    {
      key: "debate",
      label: "Debate review",
      status:
        debateStatus === "succeeded"
          ? "completed"
          : debateStatus === "failed"
            ? "warning"
            : debateEvent
              ? "warning"
              : isDone
                ? "skipped"
                : "running",
      summary:
        debateStatus === "succeeded"
          ? "Attacker, defender, and judge review completed."
          : debateStatus
            ? `Debate status: ${debateStatus}.`
            : debateEvent?.message ?? "No structured debate result was recorded.",
      timestamp: debateEvent?.ts,
      detail: debateEvent?.payload_json,
    },
    {
      key: "gate",
      label: "Security gate",
      status:
        gate?.status === "passed"
          ? "completed"
          : gate?.status === "failed"
            ? "failed"
            : gate?.status === "needs_review"
              ? "warning"
              : failed
                ? "failed"
                : gateEvent
                  ? "warning"
                  : "running",
      summary: gate?.summary ?? gateEvent?.message ?? "Gate evaluation pending.",
      timestamp: gateEvent?.ts ?? job.finished_at ?? undefined,
      detail: gateEvent?.payload_json ?? job.gate_summary ?? undefined,
    },
    {
      key: "final",
      label: "Final report",
      status: failed ? "failed" : isDone ? "completed" : "running",
      summary: failed ? "Audit ended before a safe report could be completed." : isDone ? "Audit report is ready." : "Report generation is in progress.",
      timestamp: job.finished_at ?? resultEvent?.ts,
      detail: resultEvent?.payload_json,
    },
  ];

  return steps;
}

/** Derive the current audit stage from events */
export function deriveStage(events: AuditEventDto[], jobStatus: string): AuditStage {
  if (jobStatus === "queued") return "queued";
  if (jobStatus === "succeeded") return "done";
  if (jobStatus === "failed" || jobStatus === "cancelled") return "done";

  const messages = events.map((e) => e.message);
  if (messages.some((m) => m.includes("gate evaluated") || m.includes("Audit gate"))) return "reporting";
  if (messages.some((m) => m.includes("debate") || m.includes("Debate"))) return "debate";
  if (messages.some((m) => m.includes("sandbox") || m.includes("Sandbox") || m.includes("Foundry"))) return "sandbox";
  if (messages.some((m) => m.includes("Audit started") || m.includes("analyzing") || m.includes("RAG"))) return "analyzing";
  if (messages.some((m) => m.includes("Audit job created"))) return "queued";
  return "analyzing";
}

export function buildReportFromJobAndEvents(job: AuditJobDto, events: AuditEventDto[]): AuditReport {
  const resultEv = pickResultEvent(events);
  const failEv = pickFailEvent(events);
  const completedEv = pickCompletedEvent(events);

  const payload = resultEv?.payload_json as
    | { result?: Record<string, unknown>; final_report?: Record<string, unknown> }
    | undefined;
  const result = payload?.result ?? {};
  const finalReport = (payload?.final_report ?? {}) as Record<string, unknown>;

  const vulnType = String(result.vuln_type ?? "Unclassified");
  const attack = String(result.attack_mechanism ?? "");
  const poc = String(result.poc_code ?? "");
  const raw = (result.raw as Record<string, unknown> | undefined) ?? finalReport;
  const differentialEvidence = (finalReport.differential_evidence ?? raw?.differential_evidence ?? undefined) as DifferentialEvidence | undefined;
  const debateSummary = finalReport?.debate_summary as DebateSummary | undefined;
  const debateRoomIdRaw = finalReport?.debate_room_id;
  const debateRoomId = typeof debateRoomIdRaw === "number" ? debateRoomIdRaw : Number(debateRoomIdRaw);
  const debateStatus = String(finalReport?.debate_status ?? "");

  const failed = job.status === "failed";
  const errDetail = failEv
    ? (typeof failEv.payload_json === "object" && failEv.payload_json != null
        ? String((failEv.payload_json as Record<string, unknown>).error || failEv.message || "")
        : failEv.message || "")
    : "";
  const errMsg = failed ? translateError(errDetail) : "";

  // === Extract multiple vulnerabilities from debate_summary ===
  const vulnerabilities: Vulnerability[] = [];
  if (!failed) {
    const sandboxSuccessForFindings = (finalReport.sandbox_success ?? null) as boolean | null;
    const executionConfirmed = sandboxSuccessForFindings === true && differentialEvidence?.confirmed === true;
    if (debateSummary && typeof debateSummary === "object") {
      const judge = debateSummary.judge as Record<string, unknown> | undefined;
      const confirmedFindings = (judge?.confirmed_findings ?? []) as Array<Record<string, unknown>>;
      if (Array.isArray(confirmedFindings) && confirmedFindings.length > 0) {
        confirmedFindings.forEach((f, i) => {
          const title = String(f.title ?? f.vuln_type ?? "Unknown");
          const description = String(f.description ?? f.rationale ?? "");
          const pocDependent = isPocDependentFinding(`${title} ${description}`);
          const downgraded = !executionConfirmed && pocDependent;
          vulnerabilities.push({
            id: `job-${job.id}-v${i + 1}`,
            title: downgraded ? `${title} (needs execution review)` : title,
            severity: downgraded ? "warning" : mapSeverity(String(f.severity ?? "medium")),
            description: downgraded
              ? `${description}\n\nExecution note: the generated PoC did not pass sandbox verification, so this finding should be treated as code-review evidence rather than sandbox-confirmed evidence.`
              : description,
            recommendation: String(f.recommendation ?? f.fix_suggestion ?? "Review and apply fixes per team guidelines."),
          });
        });
      }
    }
    // Fallback: single vulnerability from top-level fields
    if (vulnerabilities.length === 0) {
      vulnerabilities.push({
        id: `job-${job.id}-v1`,
        title: vulnType,
        severity: severityFromVulnType(vulnType),
        description: attack || "(No detailed description)",
        recommendation: "Combine PoC with team guidelines for fix and regression test.",
      });
    }
  }

  // === Sandbox details ===
  const sandboxCompletedPayload = completedEv?.payload_json as Record<string, unknown> | undefined;
  const sandboxDetails = {
    ragContextCount: (finalReport.rag_context_count ?? sandboxCompletedPayload?.rag_context_count ?? null) as number | null,
    sandboxSuccess: (finalReport.sandbox_success ?? sandboxCompletedPayload?.sandbox_success ?? null) as boolean | null,
    sandboxErrorType: (finalReport.sandbox_error_type ?? sandboxCompletedPayload?.sandbox_error_type ?? null) as string | null,
    testSummary: (finalReport.sandbox_test_summary ?? finalReport.test_summary ?? null) as string | null,
    repairSummary: (finalReport.sandbox_repair_summary ?? undefined) as SandboxDetails["repairSummary"],
    pocRepairFallback: (finalReport.poc_repair_fallback ?? undefined) as SandboxDetails["pocRepairFallback"],
    importGateResult: {
      passed: (finalReport.import_gate_passed ?? true) as boolean,
      unsupported_imports: (finalReport.import_gate_unsupported ?? []) as string[],
      message: (finalReport.import_gate_message ?? "") as string,
    } as ImportGateResult | undefined,
  };

  const verificationPlan = (finalReport.verification_plan ?? raw?.verification_plan ?? undefined) as VerificationPlan | undefined;

  // === Gate result ===
  const gateSummary = (job.gate_summary ?? {}) as Record<string, unknown>;
  const gate = job.gate_status
    ? {
        status: (job.gate_status as "passed" | "failed" | "needs_review") || "needs_review",
        risk_level: normalizeRiskLevel(String(gateSummary.risk_level ?? "")),
        summary: String(gateSummary.summary ?? ""),
        blocking_findings: (gateSummary.blocking_findings ?? []) as Array<{ title: string; severity: string; rationale: string }>,
      }
    : undefined;
  const processTimeline = buildAuditProcessTimeline(job, events, finalReport, gate);

  // === Build markdown report ===
  const sandboxLines =
    !failed && sandboxDetails.ragContextCount !== null
      ? [
          "",
          "### Sandbox & RAG",
          "",
          `- **RAG entries**: ${sandboxDetails.ragContextCount ?? "—"}`,
          `- **Sandbox success**: ${sandboxDetails.sandboxSuccess ?? "—"}`,
          `- **Sandbox error type**: ${sandboxDetails.sandboxErrorType ?? "—"}`,
          sandboxDetails.testSummary
            ? `- **Test summary**: ${sandboxDetails.testSummary}`
            : "",
        ].filter(Boolean)
      : [];

  const evidenceLines = !failed && differentialEvidence
    ? [
        "",
        "### Differential Evidence",
        "",
        `- **Confirmed**: ${differentialEvidence.confirmed}`,
        `- **Confidence**: ${differentialEvidence.confidence ?? "—"}`,
        `- **Reason**: ${differentialEvidence.reason ?? "—"}`,
        verificationPlan?.target_action || differentialEvidence.target_action
          ? `- **Target action**: ${verificationPlan?.target_action ?? differentialEvidence.target_action}`
          : "",
        verificationPlan?.expected_delta || differentialEvidence.expected_delta
          ? `- **Expected delta**: ${verificationPlan?.expected_delta ?? differentialEvidence.expected_delta}`
          : "",
      ].filter(Boolean)
    : [];

  const vulnLines = vulnerabilities.length > 0
    ? [
        "",
        "### Vulnerabilities Found",
        "",
        ...vulnerabilities.map(
          (v, i) => `**${i + 1}. ${v.title}** [${v.severity.toUpperCase()}]\n${v.description}\nRecommendation: ${v.recommendation}\n`
        ),
      ]
    : [];

  const gateLines = gate
    ? [
        "",
        "### Gate Evaluation",
        "",
        `- **Status**: ${gate.status}`,
        `- **Risk Level**: ${gate.risk_level}`,
        `- **Summary**: ${gate.summary}`,
      ]
    : [];

  const markdownReport = failed
    ? `## Audit Failed\n\n${errMsg || "Audit task failed."}`
    : [
        ...sandboxLines,
        ...evidenceLines,
        ...vulnLines,
        ...gateLines,
        "",
        "### Attack / Hypothesis",
        "",
        attack || "(None)",
        "",
        raw ? "### Raw Details\n\n" + (typeof raw === "object" ? Object.entries(raw).map(([k, v]) => `- **${k}**: ${typeof v === "object" ? JSON.stringify(v, null, 2) : v}`).join("\n") : String(raw)) : "",
      ].join("\n");

  // Heuristic pass rate based on vulnerabilities
  const maxSeverity = vulnerabilities.length > 0
    ? Math.max(...vulnerabilities.map((v) => (v.severity === "danger" ? 3 : 2)))
    : 0;
  const passRate = failed
    ? 0
    : maxSeverity >= 3
      ? Math.max(0, 100 - vulnerabilities.filter((v) => v.severity === "danger").length * 25 -
          vulnerabilities.filter((v) => v.severity === "warning").length * 10)
      : maxSeverity === 2
        ? 75
        : 90;

  return {
    jobId: job.id,
    jobStatus: job.status,
    passRate,
    dangerCount: failed ? 0 : vulnerabilities.filter((v) => v.severity === "danger").length,
    warningCount: failed ? 0 : vulnerabilities.filter((v) => v.severity === "warning").length,
    contractHash: `job-${job.id}`,
    generatedAt: job.finished_at ?? job.created_at,
    markdownReport,
    pocCode: poc,
    vulnerabilities,
    errorDetail: failed ? errMsg : undefined,
    gate,
    // Show sandbox panel whenever we have any meaningful signal, not just when
    // ragContextCount is set.  Otherwise import-gate-blocked warnings are
    // silently hidden from the user.
    sandbox: (
      sandboxDetails.ragContextCount !== null ||
      sandboxDetails.sandboxSuccess !== null ||
      sandboxDetails.sandboxErrorType !== null ||
      (sandboxDetails.importGateResult?.passed === false)
    ) ? sandboxDetails : undefined,
    verificationPlan,
    differentialEvidence,
    debateStatus: debateStatus || undefined,
    debateRoomId: Number.isFinite(debateRoomId) ? debateRoomId : undefined,
    debateSummary,
    processTimeline,
  };
}

export function eventsToLogs(events: AuditEventDto[]): AuditLog[] {
  return events.map((e, i) => {
    const lv = e.level?.toLowerCase() ?? "info";
    const level: AuditLog["level"] = lv === "error" ? "ERROR" : lv === "warn" || lv === "warning" ? "WARN" : "INFO";
    return {
      id: `${e.seq}-${i}`,
      level,
      message: `[${e.source}] ${e.message}`,
      timestamp: e.ts,
    };
  });
}
