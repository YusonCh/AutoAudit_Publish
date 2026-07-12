import Editor from "@monaco-editor/react";
import { Download, Play } from "lucide-react";
import { useEffect, useState } from "react";
import { useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { StatusPill } from "@/components/ui/StatusPill";
import { fetchJobReport } from "@/services/auditsApi";
import {
  createGenerationJob,
  getGenerationEvents,
  getGenerationJob,
  type GenerationEventDto,
  type GenerationJobDto
} from "@/services/generationApi";
import { http } from "@/services/http";
import { getApiErrorMessage } from "@/utils/apiError";
import { extractJsonSummary, formatDateTime, translateError } from "@/utils/format";
import { openPrintableDocument, renderCodeBlock, renderJsonBlock, renderKeyValueTable } from "@/utils/reportDownload";

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const EXTRA_REQUIREMENTS_PLACEHOLDER =
  "Optional: describe extra requirements such as permissions, token rules, upgradeability, events, and test requirements.";

function downloadGenerationResult(job: GenerationJobDto) {
  openPrintableDocument({
    title: `Generation Result #${job.id}`,
    subtitle: `Created at ${formatDateTime(job.created_at)}`,
    meta: [
      ["Status", job.status],
      ["Pattern", job.pattern_id ?? "—"],
      ["Output mode", job.output_mode ?? "—"],
      ["Support status", job.support_status ?? "—"],
      ["Draft status", job.draft_status ?? "—"],
      ["Post audit job", job.post_audit_job ? `#${job.post_audit_job}` : "—"],
      ["Audit gate", job.audit_gate_status ?? "—"],
    ],
    sections: [
      {
        title: "Request",
        html: renderKeyValueTable([
          ["Contract", job.contract_summary ?? job.contract_id ?? "—"],
          ["Input description", job.input_description || "—"],
          ["Refusal reason", job.refusal_reason || "—"],
          ["Error", job.error_message ? translateError(job.error_message) : "—"],
        ]),
      },
      {
        title: "Generated Contract",
        pageBreakBefore: true,
        html: renderCodeBlock(job.generated_contract || "No contract generated."),
      },
      ...(job.generated_test ? [{
        title: "Generated Test",
        pageBreakBefore: true,
        html: renderCodeBlock(job.generated_test),
      }] : []),
      ...(job.generated_deploy ? [{
        title: "Generated Deploy Script",
        html: renderCodeBlock(job.generated_deploy),
      }] : []),
      ...(job.sandbox_result ? [{
        title: "Sandbox Result",
        html: renderJsonBlock(job.sandbox_result),
      }] : []),
      ...(job.audit_gate_summary ? [{
        title: "Audit Gate Summary",
        html: renderJsonBlock(job.audit_gate_summary),
      }] : []),
      ...(job.final_package ? [{
        title: "Final Package",
        pageBreakBefore: true,
        html: renderJsonBlock(job.final_package),
      }] : []),
    ],
  });
}

export default function Generation() {
  const [params] = useSearchParams();
  const location = useLocation();
  const navigate = useNavigate();
  const urlId = params.get("id");
  const auditId = params.get("audit_id");
  const [description, setDescription] = useState("");
  const [current, setCurrent] = useState<GenerationJobDto | null>(null);
  const [events, setEvents] = useState<GenerationEventDto[]>([]);
  const [running, setRunning] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [flexibleDraft, setFlexibleDraft] = useState(false);
  const [patternId, setPatternId] = useState<string>("");
  const [supportedPatterns, setSupportedPatterns] = useState<Array<{pattern_id: string; label: string; description: string; keywords: string[]}>>([]);
  const selectedPattern = supportedPatterns.find((p) => p.pattern_id === patternId);
  const baseRequest = flexibleDraft
    ? "Flexible draft generation. Enter the full contract requirements below."
    : `Generate a certified ${selectedPattern?.label || patternId || "template"} template smart contract.`;

  async function loadJob(jobId: number, showLoading = false) {
    if (showLoading) setLoading(true);
    try {
      const [job, rows] = await Promise.all([getGenerationJob(jobId), getGenerationEvents(jobId)]);
      setCurrent(job);
      setEvents(rows);
    } catch { /* ignore */ }
    finally { if (showLoading) setLoading(false); }
  }

  useEffect(() => {
    const auditContext = (location.state as { auditContext?: string } | null)?.auditContext;
    if (auditContext) {
      setDescription((current) => current || auditContext);
    }
  }, [location.state]);

  useEffect(() => {
    if (urlId) {
      const jid = parseInt(urlId, 10);
      if (Number.isFinite(jid)) {
        loadJob(jid, true);
        getGenerationJob(jid).then(job => {
          if (job.input_description) setDescription(job.input_description);
        }).catch(() => {});
      }
    }
  }, [urlId]);

  useEffect(() => {
    if (!auditId || description.trim()) return;
    const jid = parseInt(auditId, 10);
    if (!Number.isFinite(jid)) return;
    void fetchJobReport(jid).then((report) => {
      const lines = [
        `Generate a Solidity contract using audit job #${jid} as context.`,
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
      setDescription(lines.join("\n"));
    }).catch(() => {});
  }, [auditId, description]);

  useEffect(() => {
    const fetchPatterns = async () => {
      let patterns: Array<{pattern_id: string; label: string; description: string; keywords: string[]}>;
      try {
        const res = await http.get("/workflows/patterns/");
        patterns = res.data.patterns || [];
      } catch {
        // Fallback: hardcoded patterns if API unavailable
        patterns = [
          { pattern_id: "erc20", label: "ERC-20 Token", description: "Standard ERC-20 fungible token", keywords: [] },
          { pattern_id: "vault", label: "Vault", description: "ERC-4626 compatible vault", keywords: [] },
          { pattern_id: "staking", label: "Staking", description: "Staking rewards contract", keywords: [] },
          { pattern_id: "escrow", label: "Escrow", description: "Escrow with arbitration", keywords: [] },
          { pattern_id: "timelock", label: "Timelock", description: "Timelock controller", keywords: [] },
          { pattern_id: "role_access", label: "Role-Based Access", description: "Access control with roles", keywords: [] },
        ];
      }
      setSupportedPatterns(patterns);
      setPatternId((current) => current || patterns[0]?.pattern_id || "");
    };
    fetchPatterns();
  }, []);

  async function start() {
    const selectedPatternId = flexibleDraft ? "" : patternId;
    const extraRequirements = description.trim();
    const submissionDescription = selectedPatternId
      ? [
          baseRequest,
          extraRequirements ? `Extra requirements: ${extraRequirements}` : "",
        ].filter(Boolean).join("\n")
      : extraRequirements;

    if (submissionDescription.trim().length < 10) {
      setError("Description must be at least 10 characters.");
      return;
    }
    setRunning(true);
    setError(null);
    try {
      const { job_id: jobId } = await createGenerationJob(
        submissionDescription.trim(),
        selectedPatternId,
        selectedPatternId ? "patterned" : "draft",
      );
      navigate(`/generation?id=${jobId}`, { replace: true });
      for (let i = 0; i < 400; i++) {
        await loadJob(jobId);
        const job = await getGenerationJob(jobId);
        if (["succeeded", "failed", "cancelled", "rejected", "needs_review"].includes(job.status)) {
          await loadJob(jobId);
          return;
        }
        await sleep(1500);
      }
      setError("Generation job timed out. Check backend logs.");
    } catch (e) {
      setError(getApiErrorMessage(e, "Generation job failed to start"));
    } finally { setRunning(false); }
  }

  return (
    <section className="space-y-4">
      {error && <Card className="py-4 text-sm text-danger">{error}</Card>}

      <div className="grid grid-cols-12 gap-4">
        <Card className="col-span-12 xl:col-span-5">
          <h2 className="mb-4 text-lg font-semibold">ContractGen</h2>

          <div className="mb-4 rounded-app-sm border border-slate-300 p-3 dark:border-slate-700">
            <h3 style={{ margin: "0 0 0.5rem 0", fontSize: "0.95rem", color: "var(--text-secondary)" }}>
              Generation Mode
            </h3>
            <div className="flex flex-col gap-2 sm:flex-row">
              <label className="min-w-0 flex-1">
                <span className="sr-only">Contract Template</span>
                <select
                  value={patternId}
                  onChange={(e) => {
                    setPatternId(e.target.value);
                    setFlexibleDraft(false);
                  }}
                  className={`h-11 w-full rounded-app-sm px-3 text-sm font-medium transition-all ${
                    !flexibleDraft
                      ? "border-2 border-brand-dark bg-brand-light text-white"
                      : "border border-slate-300 bg-white text-slate-800 hover:border-brand-dark dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                  }`}
                >
                  {supportedPatterns.map((p) => (
                    <option key={p.pattern_id} value={p.pattern_id}>
                      {p.label}
                    </option>
                  ))}
                </select>
              </label>
              <button
                type="button"
                onClick={() => setFlexibleDraft(true)}
                className={`h-11 shrink-0 rounded-app-sm px-4 text-sm font-medium transition-all ${
                  flexibleDraft
                    ? "border-2 border-brand-dark bg-brand-light text-white"
                    : "border border-slate-300 bg-white text-slate-800 hover:border-brand-dark dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                }`}
                title="Use flexible AI generation outside the certified template list."
              >
                Flexible Draft
              </button>
            </div>
            {!flexibleDraft ? (
              <div style={{ fontSize: "0.8rem", color: "var(--text-secondary)", marginTop: "0.25rem" }}>
                Template: {supportedPatterns.find(p => p.pattern_id === patternId)?.label}
                {supportedPatterns.find(p => p.pattern_id === patternId)?.description
                  ? ` · ${supportedPatterns.find(p => p.pattern_id === patternId)?.description}`
                  : ""}
              </div>
            ) : (
              <div className="mt-2 rounded-app-sm border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning">
                Flexible draft uses model-based generation outside certified templates. Model capability is limited and may not guarantee accuracy; review audit and sandbox output before use.
              </div>
            )}
          </div>

          <div className="mb-3 rounded-app-sm border border-slate-300 bg-slate-50 px-3 py-2 text-sm text-slate-800 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100">
            <span className="mb-1 block text-xs text-text-muted-light dark:text-text-muted-dark">
              Base request sent to generation
            </span>
            <p className="m-0">{baseRequest}</p>
          </div>
          <textarea
            className="min-h-40 w-full rounded-app-sm border border-slate-500 bg-transparent px-3 py-2 text-sm"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder={flexibleDraft ? "Describe the full smart contract requirements." : EXTRA_REQUIREMENTS_PLACEHOLDER}
          />
          {auditId && (
            <p className="mt-2 rounded-app-sm bg-warning/10 px-3 py-2 text-xs text-warning">
              Audit context attached from job #{auditId}. Review the warning and gate notes before starting generation.
            </p>
          )}
          <Button className="mt-3 w-full" onClick={start} disabled={running}>
            <Play size={16} /> {running ? "Generating..." : "Start Gen"}
          </Button>
        </Card>

        <div className="col-span-12 space-y-4 xl:col-span-7">
          <Card>
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-lg font-semibold">Gen Result</h2>
              <div className="flex items-center gap-2">
                {current && (
                  <Button type="button" size="sm" variant="secondary" onClick={() => downloadGenerationResult(current)}>
                    <Download size={14} /> Download PDF
                  </Button>
                )}
                {current && <StatusPill status={current.status} />}
              </div>
            </div>
            {loading ? (
              <p className="text-sm text-text-muted-light dark:text-text-muted-dark">Loading...</p>
            ) : current ? (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-3 text-xs text-text-muted-light dark:text-text-muted-dark">
                  <span>Job #{current.id}</span>
                  <span>Created: {formatDateTime(current.created_at)}</span>
                  {current.pattern_id && <span>Pattern: {current.pattern_id}</span>}
                  {current.audit_gate_status && <span>Audit gate: {current.audit_gate_status}</span>}
                  {current.post_audit_job && <span>Audit job #{current.post_audit_job}</span>}
                </div>
                {current.error_message && (
                  <p className="text-sm text-danger">{translateError(current.error_message)}</p>
                )}
                <div className="overflow-hidden rounded-app-md border border-slate-400 bg-white shadow-sm">
                  <Editor
                    height="400px"
                    defaultLanguage="sol"
                    value={current.generated_contract || "Waiting for generation result..."}
                    theme="vs"
                    options={{ readOnly: true, fontSize: 13, minimap: { enabled: false }, wordWrap: "on", scrollBeyondLastLine: false }}
                    loading={<p className="text-sm text-text-muted-light dark:text-text-muted-dark">Loading editor...</p>}
                  />
                </div>
                {current.generated_test && (
                  <details className="text-sm">
                    <summary className="cursor-pointer text-brand-dark">View Test Code</summary>
                    <pre className="mt-2 max-h-64 overflow-auto rounded-app-sm border border-slate-300 bg-white p-3 text-xs text-slate-900 shadow-sm whitespace-pre-wrap">
                      {current.generated_test}
                    </pre>
                  </details>
                )}
                {current.sandbox_result && (
                  <details className="text-sm">
                    <summary className="cursor-pointer text-brand-dark">View Sandbox Result</summary>
                    <div className="mt-2 max-h-64 overflow-auto rounded-app-sm border border-slate-300 bg-white p-3 text-xs text-slate-900 shadow-sm">
                      {extractJsonSummary(current.sandbox_result)}
                    </div>
                  </details>
                )}
              </div>
            ) : (
              <p className="text-sm text-text-muted-light dark:text-text-muted-dark">Enter requirements, then start generation.</p>
            )}
          </Card>

          {(current?.support_status === "rejected" || current?.status === "needs_review") && (
            <Card className="border border-danger/40 text-sm" style={{ background: "var(--danger-bg)" }}>
              <h3 style={{ margin: "0 0 0.5rem 0", fontSize: "0.95rem", color: "var(--danger)" }}>
                {current.status === "needs_review" ? "Generation Needs Review" : "Generation Rejected"}
              </h3>
              <p style={{ color: "var(--text-secondary)", fontSize: "0.85rem", margin: 0 }}>
                {current.refusal_reason || "The generated contract is available as a draft, but it has not passed all safety checks."}
              </p>
              <div style={{ marginTop: "0.75rem", fontSize: "0.8rem", color: "var(--text-secondary)" }}>
                {current.status === "needs_review"
                  ? "Review audit_gate_summary, sandbox output, and generated tests before using this code."
                  : `Supported patterns: ${supportedPatterns.map(p => p.label).join(', ')}`}
              </div>
              {current.audit_gate_summary && (
                <pre className="mt-3 max-h-48 overflow-auto rounded-app-sm border border-slate-300 bg-white p-3 text-xs text-slate-900 shadow-sm whitespace-pre-wrap">
                  {extractJsonSummary(current.audit_gate_summary)}
                </pre>
              )}
            </Card>
          )}

          {current?.draft_status && current.draft_status !== "" && current?.status !== "rejected" && (
            <Card className="border text-sm" style={{ borderColor: "var(--warning)" }}>
              <h3 style={{ margin: "0 0 0.25rem 0", fontSize: "0.9rem", color: "var(--warning)" }}>
                Draft Status: {current.draft_status}
              </h3>
              {current.support_status === "supported" && current.pattern_id && (
                <p style={{ margin: 0, fontSize: "0.8rem", color: "var(--text-secondary)" }}>
                  Pattern: {current.pattern_id}
                </p>
              )}
            </Card>
          )}

          <Card>
            <h2 className="mb-1 text-lg font-semibold">Activity Log</h2>
            <p className="mb-4 text-xs text-text-muted-light dark:text-text-muted-dark">
              Runtime events for the generation job, such as queued, started, completed, or failed.
            </p>
            <div className="space-y-2">
              {events.map((event) => (
                <div key={event.id} className="rounded-app-sm border border-slate-300 p-3 text-sm dark:border-slate-700">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium">{event.message}</span>
                    <span className="text-xs text-text-muted-light dark:text-text-muted-dark">{formatDateTime(event.ts)}</span>
                  </div>
                </div>
              ))}
              {events.length === 0 && (
                <p className="text-sm text-text-muted-light dark:text-text-muted-dark">
                  {current
                    ? "No runtime events have been recorded for this generation job yet."
                    : "Start generation or open an existing generation job to see runtime events here."}
                </p>
              )}
            </div>
          </Card>
        </div>
      </div>
    </section>
  );
}
