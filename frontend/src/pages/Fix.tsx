import { ChevronDown, ChevronRight, Download, FileSearch, Play, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { StatusPill } from "@/components/ui/StatusPill";
import {
  createFixJob,
  getFixEvents,
  getFixJob,
  listFixJobs,
  type FixEventDto,
  type FixJobDto
} from "@/services/fixApi";
import { fetchJobReport, getAuditJob, listAuditJobs } from "@/services/auditsApi";
import { getApiErrorMessage } from "@/utils/apiError";
import { extractJsonSummary, formatDateTime, translateError, truncateText } from "@/utils/format";
import { openPrintableDocument, renderCodeBlock, renderJsonBlock, renderKeyValueTable } from "@/utils/reportDownload";

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function buildVulnDescriptionFromReport(jobId: number, report: Awaited<ReturnType<typeof fetchJobReport>>): string {
  const lines = [`Source: Audit job #${jobId}`];
  if (report.gate) {
    lines.push(`Gate: ${report.gate.status} (${report.gate.risk_level} risk)`);
    if (report.gate.summary) lines.push(`Gate summary: ${report.gate.summary}`);
  }
  if (report.vulnerabilities.length > 0) {
    lines.push("Findings:");
    report.vulnerabilities.slice(0, 8).forEach((finding, index) => {
      lines.push(`${index + 1}. [${finding.severity}] ${finding.title}`);
      if (finding.description) lines.push(`   Description: ${finding.description}`);
      if (finding.recommendation) lines.push(`   Recommendation: ${finding.recommendation}`);
    });
  }
  if (report.debateSummary?.judge?.final_summary) {
    lines.push(`Debate judge summary: ${report.debateSummary.judge.final_summary}`);
  }
  return lines.join("\n");
}

function downloadFixResult(job: FixJobDto) {
  openPrintableDocument({
    title: `Fix Result #${job.id}`,
    subtitle: `Created at ${formatDateTime(job.created_at)}`,
    meta: [
      ["Status", job.status],
      ["Audit job", job.audit_job ? `#${job.audit_job}` : "—"],
      ["Output mode", job.output_mode ?? "—"],
      ["Repairable", job.repairable == null ? "—" : job.repairable ? "yes" : "no"],
      ["Issue class", job.issue_class ?? "—"],
      ["Re-audit gate", job.audit_gate_status || "—"],
      ["Post audit job", job.post_audit_job ? `#${job.post_audit_job}` : "—"],
    ],
    sections: [
      {
        title: "Summary",
        html: renderKeyValueTable([
          ["Contract", job.contract_summary ?? job.contract_id ?? "—"],
          ["Status", job.status],
          ["Error", job.error_message ? translateError(job.error_message) : "—"],
          ["Refusal reason", job.refusal_reason || "—"],
        ]),
      },
      {
        title: "Vulnerability Context",
        html: renderJsonBlock(job.vuln_report),
      },
      {
        title: "Fix Plan",
        html: renderCodeBlock(job.fix_plan || "No fix plan generated."),
      },
      {
        title: "Fixed Contract",
        pageBreakBefore: true,
        html: renderCodeBlock(job.fixed_contract || "No fixed contract generated."),
      },
      ...(job.fix_patch ? [{
        title: "Patch",
        html: renderCodeBlock(job.fix_patch),
      }] : []),
      ...(job.suggestions_json?.length ? [{
        title: "Suggestions",
        html: renderJsonBlock(job.suggestions_json),
      }] : []),
      ...(job.final_report ? [{
        title: "Final Report",
        pageBreakBefore: true,
        html: renderJsonBlock(job.final_report),
      }] : []),
      ...(job.re_audit_result ? [{
        title: "Re-audit Result",
        html: renderJsonBlock(job.re_audit_result),
      }] : []),
      ...(job.audit_gate_summary ? [{
        title: "Audit Gate Summary",
        html: renderJsonBlock(job.audit_gate_summary),
      }] : []),
    ],
  });
}

export default function Fix() {
  const [params] = useSearchParams();
  const urlId = params.get("id");
  const auditIdParam = params.get("audit_id");
  const [contractSource, setContractSource] = useState("");
  const [auditJobId, setAuditJobId] = useState("");
  const [auditReportContext, setAuditReportContext] = useState("");
  const [userRequirements, setUserRequirements] = useState("");
  const [jobs, setJobs] = useState<FixJobDto[]>([]);
  const [current, setCurrent] = useState<FixJobDto | null>(null);
  const [events, setEvents] = useState<FixEventDto[]>([]);
  const [running, setRunning] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [outputMode, setOutputMode] = useState<'advice' | 'patch'>('patch');

  const [auditOptions, setAuditOptions] = useState<Array<{
    value: string;
    label: string;
    status: string;
    mode: string;
    createdAt: string;
    contractId?: string;
  }>>([]);
  const [optionsLoading, setOptionsLoading] = useState(false);
  const [listExpanded, setListExpanded] = useState(false);

  const loadAuditOptions = useCallback(async () => {
    setOptionsLoading(true);
    try {
      const data = await listAuditJobs({ limit: 50 });
      const topLevelAudits = data.results.filter(job => !job.source_type);
      setAuditOptions(topLevelAudits.map(job => ({
        value: String(job.id),
        label: job.contract_summary
          ? job.contract_summary
          : job.contract_id || `Audit #${job.id}`,
        status: job.status,
        mode: job.mode,
        createdAt: job.created_at,
        contractId: job.contract_id,
      })));
    } catch { /* ignore */ } finally { setOptionsLoading(false); }
  }, []);

  useEffect(() => { void loadAuditOptions(); }, [loadAuditOptions]);

  // Selecting an audit job loads the hidden source and report context used by the fix prompt.
  useEffect(() => {
    const jid = parseInt(auditJobId, 10);
    if (!Number.isFinite(jid) || jid <= 0) {
      setContractSource("");
      setAuditReportContext("");
      return;
    }
    void (async () => {
      try {
        const [job, report] = await Promise.all([getAuditJob(jid), fetchJobReport(jid)]);
        if (job.source_type) {
          setError("This is an internal verification job from another workflow. Please select a top-level audit job.");
          setAuditJobId("");
          return;
        }
        if (job.input_contract) setContractSource(job.input_contract);
        if (job.status === "succeeded") setAuditReportContext(buildVulnDescriptionFromReport(jid, report));
      } catch { /* ignore */ }
    })();
  }, [auditJobId]);

  async function loadJobs() {
    const data = await listFixJobs({ limit: 50 });
    setJobs(data.results);
  }

  async function loadJob(jobId: number, showLoading = false) {
    if (showLoading) setLoading(true);
    const [job, rows] = await Promise.all([getFixJob(jobId), getFixEvents(jobId)]);
    setCurrent(job);
    setEvents(rows);
    if (showLoading) setLoading(false);
  }

  useEffect(() => {
    void (async () => {
      try { await loadJobs(); } catch (e) { setError(getApiErrorMessage(e, "Load failed")); }
      finally { setLoading(false); }
    })();
    if (auditIdParam) {
      const aid = parseInt(auditIdParam, 10);
      if (Number.isFinite(aid)) setAuditJobId(String(aid));
    }
    // Auto-load from URL param
    if (urlId) {
      const jid = parseInt(urlId, 10);
      if (Number.isFinite(jid)) {
        loadJob(jid);
        // Also fill the audit target so context can be loaded.
        getFixJob(jid).then(job => {
          if (job.audit_job) setAuditJobId(String(job.audit_job));
        }).catch(() => {});
      }
    }
  }, []);

  // Filter fix jobs by the selected audit job.
  const filteredJobs = useMemo(() => {
    const aid = parseInt(auditJobId, 10);
    if (Number.isFinite(aid) && aid > 0) {
      return jobs.filter(j => j.audit_job === aid);
    }
    return [];
  }, [jobs, auditJobId]);

  // Clear the current selection when it is no longer in the filtered list.
  useEffect(() => {
    if (current && !filteredJobs.some(j => j.id === current.id)) {
      if (urlId && String(current.id) === urlId) return;
      setCurrent(null);
      setEvents([]);
    }
  }, [filteredJobs, current, urlId]);

  // Expand the list after selecting an audit job.
  useEffect(() => {
    if (auditJobId) setListExpanded(true);
  }, [auditJobId]);

  async function start() {
    if (!auditJobId.trim()) {
      setError("Please select an audited target first. Fix can only run from an AutoAudit audit report.");
      return;
    }
    if (!contractSource.trim()) {
      setError("The selected audit job has no contract source to fix.");
      return;
    }
    setRunning(true);
    setError(null);
    try {
      const { job_id: jobId } = await createFixJob({
        audit_job_id: Number(auditJobId),
        vuln_report: {
          audit_report_context: auditReportContext,
          user_requirements: userRequirements.trim(),
        },
        output_mode: outputMode,
      });
      await loadJobs();
      while (true) {
        await loadJob(jobId);
        const job = await getFixJob(jobId);
        if (["succeeded", "failed", "cancelled", "needs_review"].includes(job.status)) {
          await loadJob(jobId);
          await loadJobs();
          return;
        }
        await sleep(1500);
      }
    } catch (e) {
      setError(getApiErrorMessage(e, "Fix job failed to start"));
    } finally { setRunning(false); }
  }

  return (
    <section className="space-y-4">
      {error && <Card className="py-4 text-sm text-danger">{error}</Card>}

      <div className="grid grid-cols-12 gap-4">
        {/* Input panel */}
        <Card className="col-span-12 xl:col-span-6">
          <h2 className="mb-4 text-lg font-semibold">Vulnerability Fix</h2>
          <div className="space-y-3">
            <div className="rounded-app-md border border-slate-300 dark:border-slate-700">
              <div className="flex items-center justify-between gap-3 border-b border-slate-300 px-3 py-2 dark:border-slate-700">
                <div>
                  <p className="text-sm font-medium">Audited Targets</p>
                  <p className="text-xs text-text-muted-light dark:text-text-muted-dark">
                    Select one audit report as the fix source.
                  </p>
                </div>
                <span className="text-xs text-text-muted-light dark:text-text-muted-dark">
                  {optionsLoading ? "Loading..." : `${auditOptions.length} available`}
                </span>
              </div>
              <div className="max-h-[360px] space-y-1 overflow-y-auto p-2">
                {optionsLoading ? (
                  <p className="px-2 py-3 text-sm text-text-muted-light dark:text-text-muted-dark">Loading audited targets...</p>
                ) : auditOptions.length === 0 ? (
                  <p className="px-2 py-3 text-sm text-text-muted-light dark:text-text-muted-dark">No audited targets found.</p>
                ) : (
                  auditOptions.map((option) => (
                    <button
                      key={option.value}
                      type="button"
                      onClick={() => setAuditJobId(option.value)}
                      className={`w-full rounded-app-sm border px-3 py-2 text-left transition-colors ${
                        auditJobId === option.value
                          ? "border-brand-dark bg-brand-dark/10"
                          : "border-transparent hover:border-slate-300 hover:bg-slate-100 dark:hover:border-slate-700 dark:hover:bg-slate-800"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <FileSearch size={15} className="shrink-0 text-brand-dark" />
                            <span className="truncate text-sm font-medium">{option.label}</span>
                          </div>
                          <p className="mt-1 text-xs text-text-muted-light dark:text-text-muted-dark">
                            Audit #{option.value} · {formatDateTime(option.createdAt)}
                            {option.contractId ? ` · ${option.contractId}` : ""}
                          </p>
                        </div>
                        <div className="flex shrink-0 items-center gap-2">
                          <span className="rounded-app-sm border border-slate-300 px-2 py-0.5 text-[11px] uppercase text-text-muted-light dark:border-slate-700 dark:text-text-muted-dark">
                            {option.mode}
                          </span>
                          <StatusPill status={option.status} />
                        </div>
                      </div>
                    </button>
                  ))
                )}
              </div>
            </div>
            <p className="rounded-app-sm border border-warning/40 bg-warning/10 px-3 py-2 text-xs leading-5 text-warning">
              Fix only accepts top-level targets produced by AutoAudit reports. The model will generate repair advice and, in Full Patch mode, candidate code; model capability is limited, so review the result before deploying.
            </p>
            {auditIdParam && (
              <p className="rounded-app-sm bg-warning/10 px-3 py-2 text-xs text-warning">
                Audit context attached from job #{auditIdParam}. Review the findings before starting a patch.
              </p>
            )}
            <textarea
              className="min-h-28 w-full rounded-app-sm border border-slate-500 bg-transparent px-3 py-2 text-sm"
              value={userRequirements}
              onChange={(e) => setUserRequirements(e.target.value)}
              placeholder="Optional: describe your repair preference, constraints, or compatibility requirements. Example: keep the existing public API unchanged and avoid adding external imports."
            />
            <div style={{ marginTop: '0.75rem' }}>
              <label style={{ display: 'block', marginBottom: '0.35rem', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                Output Mode
              </label>
              <div style={{ display: 'flex', gap: '0.5rem' }}>
                <button
                  onClick={() => setOutputMode('advice')}
                  style={{
                    padding: '0.4rem 1rem',
                    borderRadius: '8px',
                    border: outputMode === 'advice' ? '2px solid var(--brand-dark)' : '1px solid var(--border)',
                    background: outputMode === 'advice' ? 'var(--brand-light)' : 'var(--bg-secondary)',
                    color: outputMode === 'advice' ? '#fff' : 'var(--text-primary)',
                    cursor: 'pointer',
                    fontWeight: outputMode === 'advice' ? 600 : 400,
                    fontSize: '0.82rem',
                    transition: 'all 0.15s',
                    flex: 1,
                  }}
                >
                  Advice
                </button>
                <button
                  onClick={() => setOutputMode('patch')}
                  style={{
                    padding: '0.4rem 1rem',
                    borderRadius: '8px',
                    border: outputMode === 'patch' ? '2px solid var(--brand-dark)' : '1px solid var(--border)',
                    background: outputMode === 'patch' ? 'var(--brand-light)' : 'var(--bg-secondary)',
                    color: outputMode === 'patch' ? '#fff' : 'var(--text-primary)',
                    cursor: 'pointer',
                    fontWeight: outputMode === 'patch' ? 600 : 400,
                    fontSize: '0.82rem',
                    transition: 'all 0.15s',
                    flex: 1,
                  }}
                >
                  Full Patch (Recommended)
                </button>
              </div>
            </div>
            <Button className="w-full" onClick={start} disabled={running || !auditJobId}>
              <Play size={16} /> {running ? "Fixing..." : "Start Fix"}
            </Button>

            {/* Collapsible task list */}
            <div className="rounded-app-md border border-slate-300 dark:border-slate-700">
              <button
                type="button"
                onClick={() => setListExpanded(v => !v)}
                className="flex w-full items-center justify-between rounded-app-md px-3 py-2 text-sm hover:bg-slate-100 dark:hover:bg-slate-700"
              >
                <span className="font-medium">
                  Fix History {auditJobId ? `(Audit #${auditJobId})` : "(Select an audit target)"}
                  <span className="ml-2 text-text-muted-light dark:text-text-muted-dark">({filteredJobs.length} entries)</span>
                </span>
                {listExpanded ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
              </button>
              {listExpanded && (
                <div className="max-h-[240px] space-y-1 overflow-y-auto border-t border-slate-300 px-2 pb-2 pt-1 dark:border-slate-700">
                  {loading ? (
                    <p className="p-2 text-sm text-text-muted-light dark:text-text-muted-dark">Loading...</p>
                  ) : filteredJobs.length === 0 ? (
                    <p className="p-2 text-sm text-text-muted-light dark:text-text-muted-dark">No fix records.</p>
                  ) : (
                    filteredJobs.map(job => (
                      <button
                        key={job.id}
                        type="button"
                        onClick={() => loadJob(job.id)}
                        className={`w-full rounded-app-sm px-2 py-1.5 text-left text-sm ${
                          current?.id === job.id
                            ? "bg-brand-dark text-white"
                            : "hover:bg-slate-100 dark:hover:bg-slate-700"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono">#{job.id}</span>
                          <StatusPill status={job.status} />
                        </div>
                        {job.vuln_report && (
                          <p className="mt-1 text-xs opacity-70">
                            {truncateText(
                              typeof job.vuln_report === "object"
                                ? (job.vuln_report as Record<string,unknown>).description as string || JSON.stringify(job.vuln_report).slice(0, 60)
                                : String(job.vuln_report), 50
                            )}
                          </p>
                        )}
                      </button>
                    ))
                  )}
                </div>
              )}
            </div>
          </div>
        </Card>

        {/* Result panel */}
        <div className="col-span-12 space-y-4 xl:col-span-6">
          <Card>
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-lg font-semibold">Fix Result</h2>
              <div className="flex items-center gap-2">
                {current && (
                  <Button type="button" size="sm" variant="secondary" onClick={() => downloadFixResult(current)}>
                    <Download size={14} /> Download PDF
                  </Button>
                )}
                {current && <StatusPill status={current.status} />}
              </div>
            </div>
            {current ? (
              <div className="space-y-3">
                <p className="text-xs text-text-muted-light dark:text-text-muted-dark">Created: {formatDateTime(current.created_at)}</p>
                {(current.audit_gate_status || current.post_audit_job) && (
                  <div className="grid gap-2 rounded-app-sm border border-slate-300 p-3 text-xs dark:border-slate-700 sm:grid-cols-3">
                    <div>
                      <p className="text-text-muted-light dark:text-text-muted-dark">Re-audit Gate</p>
                      <StatusPill status={current.audit_gate_status || "pending"} />
                    </div>
                    <div>
                      <p className="text-text-muted-light dark:text-text-muted-dark">Post Audit</p>
                      <p className="font-mono">{current.post_audit_job ? `#${current.post_audit_job}` : "-"}</p>
                    </div>
                    <div>
                      <p className="text-text-muted-light dark:text-text-muted-dark">Repair Rounds</p>
                      <p className="font-mono">
                        {typeof current.final_report?.audit_repair_round === "number"
                          ? current.final_report.audit_repair_round
                          : 0}
                      </p>
                    </div>
                  </div>
                )}
                {current.error_message && (
                  <p className="text-sm text-danger">{translateError(current.error_message)}</p>
                )}
                <pre className="max-h-80 overflow-auto rounded-app-sm border border-slate-300 bg-white p-3 text-xs text-slate-900 shadow-sm">
                  {current.fixed_contract || "Waiting for fix result..."}
                </pre>
                {current.fix_plan && (
                  <details className="text-sm">
                    <summary className="cursor-pointer text-brand-dark">View Fix Plan</summary>
                    <pre className="mt-2 max-h-56 overflow-auto rounded-app-sm border border-slate-300 bg-white p-3 text-xs text-slate-900 shadow-sm">
                      {current.fix_plan}
                    </pre>
                  </details>
                )}
                {current.final_report && (
                  <details className="text-sm">
                    <summary className="inline-flex cursor-pointer items-center gap-1 text-brand-dark">
                      <ShieldCheck size={14} /> View Report Summary
                    </summary>
                    <div className="mt-2 max-h-56 overflow-auto rounded-app-sm border border-slate-300 bg-white p-3 text-xs text-slate-900 shadow-sm">
                      {extractJsonSummary(current.final_report)}
                    </div>
                  </details>
                )}
              </div>
            ) : (
              <p className="text-sm text-text-muted-light dark:text-text-muted-dark">Select a task to view results.</p>
            )}
          </Card>

          {current && (
            <div className="card" style={{ marginTop: '0.75rem' }}>
              <h3 style={{ margin: '0 0 0.5rem 0', fontSize: '0.95rem', color: 'var(--text-secondary)' }}>
                Repairability Analysis
              </h3>

              {current.repairable === false || current.status === 'rejected' ? (
                // NOT repairable - show refusal
                <div style={{ padding: '0.75rem', background: 'var(--danger-bg)', borderRadius: '8px', border: '1px solid var(--danger)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.5rem' }}>
                    <span style={{
                      width: '8px', height: '8px', borderRadius: '50%', background: 'var(--danger)', display: 'inline-block'
                    }} />
                    <span style={{ fontWeight: 600, color: 'var(--danger)' }}>Not Repairable</span>
                  </div>
                  <p style={{ margin: '0 0 0.5rem 0', fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                    {current.refusal_reason || 'This vulnerability cannot be safely repaired within the current mode.'}
                  </p>
                  {current.suggestions_json && Array.isArray(current.suggestions_json) && current.suggestions_json.length > 0 && (
                    <div style={{ marginTop: '0.5rem' }}>
                      <strong style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>Suggestions:</strong>
                      {current.suggestions_json.map((s: any, i: number) => (
                        <div key={i} style={{
                          marginTop: '0.35rem', padding: '0.5rem',
                          background: 'var(--bg-secondary)', borderRadius: '6px',
                          fontSize: '0.8rem', color: 'var(--text-secondary)'
                        }}>
                          {s.detail || s.recommendation || JSON.stringify(s)}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ) : current.repairable === true ? (
                // Repairable - show advice and suggestions
                <div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.5rem' }}>
                    <span style={{
                      width: '8px', height: '8px', borderRadius: '50%', background: 'var(--success)', display: 'inline-block'
                    }} />
                    <span style={{ fontWeight: 600, color: 'var(--success)' }}>
                      Repairable
                      {current.issue_class ? ` - ${current.issue_class}` : ''}
                    </span>
                  </div>

                  {current.output_mode === 'advice' && current.suggestions_json && Array.isArray(current.suggestions_json) && (
                    <div style={{ marginTop: '0.5rem' }}>
                      <strong style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>Fix Suggestions:</strong>
                      {current.suggestions_json.map((s: any, i: number) => (
                        <div key={i} style={{
                          marginTop: '0.35rem', padding: '0.5rem',
                          background: 'var(--bg-secondary)', borderRadius: '6px',
                          fontSize: '0.8rem'
                        }}>
                          {s.advice_summary ? (
                            <>
                              <div style={{ fontWeight: 600, marginBottom: '0.25rem' }}>{s.advice_summary}</div>
                              {s.affected_lines && <div style={{ color: 'var(--text-secondary)' }}>Affected: {s.affected_lines}</div>}
                              {s.suggested_changes && <div style={{ marginTop: '0.25rem', whiteSpace: 'pre-wrap' }}>{s.suggested_changes}</div>}
                              {s.risk_notes && <div style={{ marginTop: '0.25rem', color: 'var(--warning)', fontSize: '0.78rem' }}>{s.risk_notes}</div>}
                            </>
                          ) : (
                            s.recommendation || s.detail || JSON.stringify(s)
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ) : (
                // repairable is null/undefined - unknown
                <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                  Repairability analysis pending...
                </div>
              )}
            </div>
          )}

          <Card>
            <h2 className="mb-4 text-lg font-semibold">Events</h2>
            <div className="space-y-2">
              {events.map((event) => (
                <div key={event.id} className="rounded-app-sm border border-slate-300 p-3 text-sm dark:border-slate-700">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium">{event.message}</span>
                    <span className="text-xs text-text-muted-light dark:text-text-muted-dark">{formatDateTime(event.ts)}</span>
                  </div>
                </div>
              ))}
              {events.length === 0 && <p className="text-sm text-text-muted-light dark:text-text-muted-dark">No events.</p>}
            </div>
          </Card>
        </div>
      </div>
    </section>
  );
}
