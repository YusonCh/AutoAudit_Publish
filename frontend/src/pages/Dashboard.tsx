import { Code2, Hammer, PlusSquare, ChevronLeft, ChevronRight, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AuditReportView } from "@/components/Audit/AuditReportView";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { Modal } from "@/components/ui/Modal";
import { deleteAuditJob, getAuditStats, listAuditJobs } from "@/services/auditsApi";
import { listFixJobs, type FixJobDto } from "@/services/fixApi";
import { listGenerationJobs, type GenerationJobDto } from "@/services/generationApi";
import { useAuditStore } from "@/stores/auditStore";
import { translateError } from "@/utils/format";
import type { AuditJobDto, AuditStatsResponse } from "@/types";

const PAGE_SIZE = 10;
type HistoryTab = "audit" | "fix" | "generation";

function statusBadge(status: string) {
  switch (status) {
    case "succeeded":
      return { severity: "success" as const, text: "Success" };
    case "failed":
      return { severity: "danger" as const, text: "Failed" };
    case "running":
      return { severity: "info" as const, text: "Running" };
    case "queued":
      return { severity: "info" as const, text: "Queued" };
    default:
      return { severity: "warning" as const, text: status };
  }
}

function TabButton({ tab, current, label, onClick }: { tab: HistoryTab; current: HistoryTab; label: string; onClick: () => void }) {
  return (
    <Button variant={tab === current ? "primary" : "secondary"} size="sm" onClick={onClick}>
      {label}
    </Button>
  );
}

function generationModeLabel(job: GenerationJobDto) {
  if (job.output_mode === "patterned" || job.pattern_id) return job.pattern_id ? `Template: ${job.pattern_id}` : "Template";
  return "Flexible Draft";
}

function generationFoundryStatus(job: GenerationJobDto) {
  const sandbox = job.sandbox_result;
  if (!sandbox) return { severity: "info" as const, text: "Foundry Pending" };
  if (sandbox.skipped === true) return { severity: "warning" as const, text: "Foundry Skipped" };
  if (sandbox.success === true) return { severity: "success" as const, text: "Foundry Passed" };
  return { severity: "danger" as const, text: "Foundry Failed" };
}

export default function Dashboard() {
  const navigate = useNavigate();
  const [tab, setTab] = useState<HistoryTab>("audit");
  const [error, setError] = useState<string | null>(null);

  // Audit
  const [auditRows, setAuditRows] = useState<AuditJobDto[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditPage, setAuditPage] = useState(0);
  const [deletingAudit, setDeletingAudit] = useState<number | null>(null);
  const [reportModal, setReportModal] = useState(false);
  const [reportLoading, setReportLoading] = useState(false);
  const { report, loadJobReport } = useAuditStore();

  async function viewReport(jobId: number) {
    setReportLoading(true);
    try { await loadJobReport(jobId); setReportModal(true); }
    catch { setError("Report load failed"); }
    finally { setReportLoading(false); }
  }

  // Fix
  const [fixRows, setFixRows] = useState<FixJobDto[]>([]);
  const [fixTotal, setFixTotal] = useState(0);
  const [fixPage, setFixPage] = useState(0);

  // Generation
  const [genRows, setGenRows] = useState<GenerationJobDto[]>([]);
  const [genTotal, setGenTotal] = useState(0);
  const [genPage, setGenPage] = useState(0);

  // Stats
  const [auditStats, setAuditStats] = useState<AuditStatsResponse | null>(null);
  const [fixStats, setFixStats] = useState<{ ok: number; fail: number }>({ ok: 0, fail: 0 });
  const [genStats, setGenStats] = useState<{ ok: number; fail: number }>({ ok: 0, fail: 0 });

  // Load audit
  const loadAudit = useCallback(async (p: number) => {
    try {
      const jobs = await listAuditJobs({ limit: PAGE_SIZE, offset: p * PAGE_SIZE });
      setAuditRows(jobs.results);
      setAuditTotal(jobs.count);
    } catch { /* ignore */ }
  }, []);

  // Load fix
  const loadFix = useCallback(async (p: number) => {
    try {
      const data = await listFixJobs({ limit: PAGE_SIZE, offset: p * PAGE_SIZE });
      setFixRows(data.results);
      setFixTotal(data.count);
    } catch { /* ignore */ }
  }, []);

  // Load generation
  const loadGen = useCallback(async (p: number) => {
    try {
      const data = await listGenerationJobs({ limit: PAGE_SIZE, offset: p * PAGE_SIZE });
      setGenRows(data.results);
      setGenTotal(data.count);
    } catch { /* ignore */ }
  }, []);

  useEffect(() => {
    void loadAudit(0);
    void loadFix(0);
    void loadGen(0);
    // Load stats
    getAuditStats().then(s => setAuditStats(s)).catch(() => {});
    listFixJobs({ limit: 200 }).then(d => {
      let ok=0, fail=0;
      d.results.forEach(r => { if(r.status==='succeeded')ok++; else if(r.status==='failed')fail++; });
      setFixStats({ ok, fail });
    }).catch(() => {});
    listGenerationJobs({ limit: 200 }).then(d => {
      let ok=0, fail=0;
      d.results.forEach(r => { if(r.status==='succeeded')ok++; else if(r.status==='failed')fail++; });
      setGenStats({ ok, fail });
    }).catch(() => {});
  }, []);

  // Reload current tab's page when tab changes
  useEffect(() => {
    if (tab === "audit") loadAudit(auditPage);
    else if (tab === "fix") loadFix(fixPage);
    else loadGen(genPage);
  }, [tab]);

  // Delete audit
  async function handleDeleteAudit(jobId: number) {
    if (deletingAudit != null) return;
    setDeletingAudit(jobId);
    try {
      await deleteAuditJob(jobId);
      const jobs = await listAuditJobs({ limit: PAGE_SIZE, offset: auditPage * PAGE_SIZE });
      if (jobs.results.length === 0 && auditPage > 0) {
        setAuditPage(auditPage - 1);
      } else {
        setAuditRows(jobs.results);
        setAuditTotal(jobs.count);
      }
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Delete failed");
    } finally {
      setDeletingAudit(null);
    }
  }

  // Helpers
  const auditPages = Math.max(1, Math.ceil(auditTotal / PAGE_SIZE));
  const fixPages = Math.max(1, Math.ceil(fixTotal / PAGE_SIZE));
  const genPages = Math.max(1, Math.ceil(genTotal / PAGE_SIZE));

  function currentPage() { return tab === "audit" ? auditPage : tab === "fix" ? fixPage : genPage; }
  function setCurrentPage(v: number) { if (tab === "audit") setAuditPage(v); else if (tab === "fix") setFixPage(v); else setGenPage(v); }
  function totalPages() { return tab === "audit" ? auditPages : tab === "fix" ? fixPages : genPages; }
  function tabTotal() { return tab === "audit" ? auditTotal : tab === "fix" ? fixTotal : genTotal; }

  function changeTab(t: HistoryTab, p: number) {
    setTab(t);
    if (t === "audit") { setAuditPage(p); loadAudit(p); }
    else if (t === "fix") { setFixPage(p); loadFix(p); }
    else { setGenPage(p); loadGen(p); }
  }

  function changePage(dir: number) {
    const p = currentPage() + dir;
    if (p < 0 || p >= totalPages()) return;
    setCurrentPage(p);
    if (tab === "audit") loadAudit(p);
    else if (tab === "fix") loadFix(p);
    else loadGen(p);
  }

  return (
    <div className="space-y-4">
      {error && <p className="text-sm text-danger">{error}</p>}

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">Audit</h3>
          <p className="mt-2 text-3xl font-bold">{auditTotal}</p>
          <div className="mt-2 flex gap-3 text-xs">
            <span className="text-success">✓ {auditStats?.by_status?.succeeded ?? 0}</span>
            <span className="text-danger">✗ {auditStats?.by_status?.failed ?? 0}</span>
          </div>
        </Card>
        <Card>
          <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">Fix</h3>
          <p className="mt-2 text-3xl font-bold">{fixTotal}</p>
          <div className="mt-2 flex gap-3 text-xs">
            <span className="text-success">✓ {fixStats.ok}</span>
            <span className="text-danger">✗ {fixStats.fail}</span>
          </div>
        </Card>
        <Card>
          <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">Gen</h3>
          <p className="mt-2 text-3xl font-bold">{genTotal}</p>
          <div className="mt-2 flex gap-3 text-xs">
            <span className="text-success">✓ {genStats.ok}</span>
            <span className="text-danger">✗ {genStats.fail}</span>
          </div>
        </Card>
      </div>
      <Card>
        <div className="flex flex-wrap gap-3">
          <Link
            className="inline-flex h-10 items-center justify-center gap-2 rounded-app-md bg-gradient-to-r from-brand-light to-brand-dark px-4 text-sm font-medium text-white transition-all duration-300 ease-smooth hover:brightness-110"
            to="/workbench"
          >
            <PlusSquare size={16} /> New Audit
          </Link>
          <Link
            className="inline-flex h-10 items-center justify-center gap-2 rounded-app-md bg-slate-200 px-4 text-sm font-medium text-slate-900 transition-all duration-300 ease-smooth hover:bg-slate-300 dark:bg-slate-700 dark:text-slate-100 dark:hover:bg-slate-600"
            to="/fix"
          >
            <Hammer size={16} /> Fix
          </Link>
          <Link
            className="inline-flex h-10 items-center justify-center gap-2 rounded-app-md bg-slate-200 px-4 text-sm font-medium text-slate-900 transition-all duration-300 ease-smooth hover:bg-slate-300 dark:bg-slate-700 dark:text-slate-100 dark:hover:bg-slate-600"
            to="/generation"
          >
            <Code2 size={16} /> Generate
          </Link>
        </div>
      </Card>

      {/* Tabs history */}
      <Card>
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <h2 className="text-lg font-semibold">Task History</h2>
            <TabButton tab="audit" current={tab} label="Audit" onClick={() => changeTab("audit", auditPage)} />
            <TabButton tab="fix" current={tab} label="Fix" onClick={() => changeTab("fix", fixPage)} />
            <TabButton tab="generation" current={tab} label="Gen" onClick={() => changeTab("generation", genPage)} />
          </div>
          <span className="text-sm text-text-muted-light dark:text-text-muted-dark">Total: {tabTotal()} entries</span>
        </div>

        <div className="overflow-x-auto">
          {tab === "audit" && (
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-600/50">
                  <th className="py-2 pr-4">Contract</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4">Mode</th>
                  <th className="py-2 pr-4">Created</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody>
                {auditRows.map((job) => {
                  const b = statusBadge(job.status);
                  return (
                    <tr key={job.id} className="border-b border-slate-700/30 hover:bg-slate-200/30 dark:hover:bg-slate-700/30">
                      <td className="py-2 pr-4 max-w-32 truncate text-sm">
                        {job.contract_summary || `#${job.id}`}
                      </td>
                      <td className="py-2 pr-4"><Badge severity={b.severity} text={b.text} /></td>
                      <td className="py-2 pr-4">{job.mode}</td>
                      <td className="py-2 pr-4 text-text-muted-light dark:text-text-muted-dark">
                        {new Date(job.created_at).toLocaleString()}
                      </td>
                      <td className="py-2 pr-4">
                        <div className="flex items-center gap-2">
                          <button type="button" onClick={() => viewReport(job.id)}
                            className="text-brand-dark hover:underline cursor-pointer" title="View Report">View</button>
                          <button type="button" onClick={() => handleDeleteAudit(job.id)} disabled={deletingAudit != null}
                            className="text-danger hover:underline disabled:opacity-50" title="Delete"><Trash2 size={14} /></button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}

          {tab === "fix" && (
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-600/50">
                  <th className="py-2 pr-4">Contract</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4">Mode</th>
                  <th className="py-2 pr-4">Validation</th>
                  <th className="py-2 pr-4">Created</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody>
                {fixRows.map((job) => {
                  const b = statusBadge(job.status);
                  return (
                    <tr key={job.id} className="border-b border-slate-700/30 hover:bg-slate-200/30 dark:hover:bg-slate-700/30">
                      <td className="py-2 pr-4 max-w-32 truncate text-sm">
                        {job.contract_summary || `#${job.id}`}
                      </td>
                      <td className="py-2 pr-4">
                        <Badge severity={b.severity} text={b.text} />
                        {job.status === "failed" && job.error_message && (
                          <p className="mt-1 text-xs text-danger">{translateError(job.error_message)}</p>
                        )}
                      </td>
                      <td className="py-2 pr-4 text-text-muted-light dark:text-text-muted-dark">
                        {new Date(job.created_at).toLocaleString()}
                      </td>
                      <td className="py-2 pr-4">
                        <button type="button" onClick={() => navigate(`/fix?id=${job.id}`)}
                          className="text-brand-dark hover:underline cursor-pointer">View</button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}

          {tab === "generation" && (
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-600/50">
                  <th className="py-2 pr-4">Contract</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4">Created</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody>
                {genRows.map((job) => {
                  const b = statusBadge(job.status);
                  const foundry = generationFoundryStatus(job);
                  return (
                    <tr key={job.id} className="border-b border-slate-700/30 hover:bg-slate-200/30 dark:hover:bg-slate-700/30">
                      <td className="py-2 pr-4 max-w-40 truncate text-sm">
                        {job.contract_summary || `#${job.id}`}
                      </td>
                      <td className="py-2 pr-4">
                        <Badge severity={b.severity} text={b.text} />
                        {job.status === "failed" && job.error_message && (
                          <p className="mt-1 text-xs text-danger">{translateError(job.error_message)}</p>
                        )}
                      </td>
                      <td className="py-2 pr-4 text-text-muted-light dark:text-text-muted-dark">
                        {generationModeLabel(job)}
                      </td>
                      <td className="py-2 pr-4">
                        <Badge severity={foundry.severity} text={foundry.text} />
                      </td>
                      <td className="py-2 pr-4 text-text-muted-light dark:text-text-muted-dark">
                        {new Date(job.created_at).toLocaleString()}
                      </td>
                      <td className="py-2 pr-4">
                        <button type="button" onClick={() => navigate(`/generation?id=${job.id}`)}
                          className="text-brand-dark hover:underline cursor-pointer">View</button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}

          {tabTotal() === 0 && (
            <p className="mt-4 text-sm text-text-muted-light dark:text-text-muted-dark">No records.</p>
          )}
        </div>

        {totalPages() > 1 && (
          <div className="mt-4 flex items-center justify-center gap-2">
            <Button variant="secondary" size="sm" onClick={() => changePage(-1)} disabled={currentPage() === 0}>
              <ChevronLeft size={14} /> Prev
            </Button>
            <span className="text-sm text-text-muted-light dark:text-text-muted-dark">
              {currentPage() + 1} / {totalPages()}
            </span>
            <Button variant="secondary" size="sm" onClick={() => changePage(1)} disabled={currentPage() >= totalPages() - 1}>
              Next <ChevronRight size={14} />
            </Button>
          </div>
        )}
      </Card>

      <Modal open={reportModal} title={report ? `Audit Report ##${report.jobId}` : ""} onClose={() => setReportModal(false)}>
        {report ? (
          <AuditReportView report={report} />
        ) : reportLoading ? (
          <p className="text-sm text-text-muted-light dark:text-text-muted-dark">Loading...</p>
        ) : null}
      </Modal>
    </div>
  );
}
