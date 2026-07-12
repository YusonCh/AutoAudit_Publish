import { Activity, Database, ServerCog } from "lucide-react";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { getAuditStats } from "@/services/auditsApi";
import { getOpsJobStats, getOpsLLMUsage, getOpsMetrics, type OpsJobStatsDto, type OpsLLMUsageDto, type OpsMetricsDto } from "@/services/opsApi";
import { getApiErrorMessage } from "@/utils/apiError";
import { formatDateTime } from "@/utils/format";
import type { AuditStatsResponse } from "@/types";

const STATUS_LABEL: Record<string, string> = {
  queued: "Queued", running: "Running", succeeded: "Success", failed: "Failed", cancelled: "Cancelled"
};

interface BarDatum {
  key: string;
  label: string;
  value: number;
  detail?: string;
  tone?: "info" | "success" | "danger" | "warning";
}

function barColor(tone: BarDatum["tone"]) {
  if (tone === "success") return "bg-success";
  if (tone === "danger") return "bg-danger";
  if (tone === "warning") return "bg-warning";
  return "bg-brand-dark";
}

function BarChartCard({ title, data }: { title: string; data: BarDatum[] }) {
  const max = Math.max(1, ...data.map((item) => item.value));
  return (
    <Card>
      <h2 className="mb-4 text-lg font-semibold">{title}</h2>
      <div className="space-y-3">
        {data.map((item) => {
          const width = Math.max(item.value > 0 ? 4 : 0, (item.value / max) * 100);
          return (
            <div key={item.key} className="grid grid-cols-[112px_minmax(0,1fr)] items-center gap-3">
              <div className="min-w-0">
                <p className="truncate text-sm font-medium">{item.label}</p>
                {item.detail && (
                  <p className="truncate text-xs text-text-muted-light dark:text-text-muted-dark">{item.detail}</p>
                )}
              </div>
              <div className="flex items-center gap-3">
                <div className="h-7 flex-1 overflow-hidden rounded-app-sm bg-slate-100 dark:bg-slate-800">
                  <div
                    className={`flex h-full items-center justify-end rounded-app-sm px-2 text-xs font-semibold text-white transition-all duration-300 ${barColor(item.tone)}`}
                    style={{ width: `${width}%` }}
                  >
                    {item.value > 0 && <span>{item.value}</span>}
                  </div>
                </div>
                <span className="w-10 text-right text-sm tabular-nums text-text-muted-light dark:text-text-muted-dark">
                  {item.value}
                </span>
              </div>
            </div>
          );
        })}
        {data.length === 0 && <p className="text-sm text-text-muted-light dark:text-text-muted-dark">No data.</p>}
      </div>
    </Card>
  );
}

export default function OpsCenter() {
  const [metrics, setMetrics] = useState<OpsMetricsDto | null>(null);
  const [llmUsage, setLlmUsage] = useState<OpsLLMUsageDto | null>(null);
  const [jobStats, setJobStats] = useState<OpsJobStatsDto | null>(null);
  const [auditStats, setAuditStats] = useState<AuditStatsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    try {
      const [m, l, j, a] = await Promise.all([getOpsMetrics(), getOpsLLMUsage(), getOpsJobStats(), getAuditStats()]);
      setMetrics(m);
      setLlmUsage(l);
      setJobStats(j);
      setAuditStats(a);
      setError(null);
    } catch (e) {
      setError(getApiErrorMessage(e, "Ops status load failed"));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  return (
    <section className="space-y-4">
      {error && <Card className="py-4 text-sm text-danger">{error}</Card>}

      <div className="flex justify-end">
        <Button variant="secondary" onClick={load} disabled={loading}>
          Refresh
        </Button>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <div className="flex items-center justify-between">
            <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">Database</h3>
            <Database size={18} className="text-brand-dark" />
          </div>
          <p className="mt-2 text-2xl font-bold">{jobStats?.db ?? "-"}</p>
          {jobStats && <Badge severity={jobStats.db === "connected" ? "success" : "danger"} text={jobStats.db} />}
        </Card>
        <Card>
          <div className="flex items-center justify-between">
            <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">Celery Mode</h3>
            <ServerCog size={18} className="text-brand-dark" />
          </div>
          <p className="mt-2 text-2xl font-bold">{jobStats?.celery_eager ? "Eager" : "Worker"}</p>
          <p className="mt-1 truncate text-xs text-text-muted-light dark:text-text-muted-dark">{jobStats?.broker_url ?? "-"}</p>
        </Card>
        <Card>
          <div className="flex items-center justify-between">
            <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">LLM Records</h3>
            <Activity size={18} className="text-brand-dark" />
          </div>
          <p className="mt-2 text-2xl font-bold">{llmUsage?.total_records ?? "-"}</p>
          <p className="mt-1 text-xs text-text-muted-light dark:text-text-muted-dark">
            24h in {llmUsage?.last_24h?.tokens_in ?? 0} / out {llmUsage?.last_24h?.tokens_out ?? 0}
          </p>
          <div className="mt-4 space-y-2">
            {(llmUsage?.by_model ?? []).slice(0, 3).map((row) => (
              <div key={row.model} className="rounded-app-sm border border-slate-300 bg-white px-2 py-1.5 text-xs text-slate-900 shadow-sm">
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-mono">{row.model}</span>
                  <span className="shrink-0 tabular-nums text-text-muted-light">{row.records}</span>
                </div>
                <p className="mt-1 text-[11px] text-text-muted-light">
                  in {row.tokens_in ?? 0} / out {row.tokens_out ?? 0}
                </p>
              </div>
            ))}
            {(llmUsage?.by_model ?? []).length === 0 && (
              <p className="text-xs text-text-muted-light dark:text-text-muted-dark">No model usage yet.</p>
            )}
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-12 gap-4">
        <Card className="col-span-12 xl:col-span-7">
          <h2 className="mb-4 text-lg font-semibold">Task Overview</h2>
          {metrics ? (
            <div className="space-y-4">
              {(["audits", "generation", "fix"] as const).map((key) => {
                const block = metrics[key];
                return (
                  <div key={key} className="rounded-app-md border border-slate-300 p-4 dark:border-slate-700">
                    <div className="mb-3 flex items-center justify-between">
                      <h3 className="font-semibold">{key}</h3>
                      <span className="text-sm text-text-muted-light dark:text-text-muted-dark">total {block.total}</span>
                    </div>
                    <div className="grid gap-2 md:grid-cols-5">
                      {Object.entries(block.by_status).map(([status, count]) => (
                        <div key={status} className="rounded-app-sm bg-slate-100 p-2 text-sm dark:bg-slate-900">
                          <p className="text-text-muted-light dark:text-text-muted-dark">{status}</p>
                          <p className="text-lg font-semibold">{count}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                );
              })}
              <p className="text-xs text-text-muted-light dark:text-text-muted-dark">Server time: {formatDateTime(metrics.server_time)}</p>
            </div>
          ) : (
            <p className="text-sm text-text-muted-light dark:text-text-muted-dark">Loading...</p>
          )}
        </Card>

        <Card className="col-span-12 xl:col-span-5">
          <h2 className="mb-4 text-lg font-semibold">LLM Usage</h2>
          <div className="grid gap-4 lg:grid-cols-2 xl:grid-cols-1">
            <div>
              <h3 className="mb-2 text-sm font-semibold text-text-muted-light dark:text-text-muted-dark">By App</h3>
              <div className="space-y-3">
                {(llmUsage?.by_app ?? []).map((row) => (
                  <div key={row.app} className="rounded-app-sm border border-slate-300 p-3 text-sm dark:border-slate-700">
                    <div className="flex justify-between gap-3">
                      <span className="font-medium">{row.app}</span>
                      <span className="text-text-muted-light dark:text-text-muted-dark">
                        in {row.tokens_in ?? 0} / out {row.tokens_out ?? 0}
                      </span>
                    </div>
                  </div>
                ))}
                {(llmUsage?.by_app ?? []).length === 0 && (
                  <p className="text-sm text-text-muted-light dark:text-text-muted-dark">No usage data.</p>
                )}
              </div>
            </div>

            <div>
              <h3 className="mb-2 text-sm font-semibold text-text-muted-light dark:text-text-muted-dark">By Model</h3>
              <div className="space-y-3">
                {(llmUsage?.by_model ?? []).map((row) => (
                  <div key={row.model} className="rounded-app-sm border border-slate-300 p-3 text-sm dark:border-slate-700">
                    <div className="flex justify-between gap-3">
                      <span className="truncate font-mono">{row.model}</span>
                      <span className="shrink-0 text-text-muted-light dark:text-text-muted-dark">{row.records} calls</span>
                    </div>
                    <p className="mt-1 text-xs text-text-muted-light dark:text-text-muted-dark">
                      in {row.tokens_in ?? 0} / out {row.tokens_out ?? 0}
                    </p>
                  </div>
                ))}
                {(llmUsage?.by_model ?? []).length === 0 && (
                  <p className="text-sm text-text-muted-light dark:text-text-muted-dark">No model usage data.</p>
                )}
              </div>
            </div>
          </div>
        </Card>

        {metrics && auditStats && (
          <div className="col-span-12 grid gap-4 xl:grid-cols-2">
            {(() => {
              const combined: Record<string, number> = {};
              const blocks = [metrics.audits, metrics.fix, metrics.generation];
              for (const block of blocks) {
                if (block?.by_status) {
                  for (const [status, count] of Object.entries(block.by_status)) {
                    combined[status] = (combined[status] || 0) + (count as number);
                  }
                }
              }
              const statusTone: Record<string, BarDatum["tone"]> = {
                succeeded: "success",
                failed: "danger",
                cancelled: "warning",
                rejected: "warning",
                needs_review: "warning",
                running: "info",
                queued: "info",
              };
              const order = ["succeeded", "failed", "running", "queued", "needs_review", "rejected", "cancelled"];
              const statusData = Object.entries(combined)
                .sort(([a], [b]) => {
                  const ai = order.indexOf(a);
                  const bi = order.indexOf(b);
                  if (ai === -1 && bi === -1) return a.localeCompare(b);
                  if (ai === -1) return 1;
                  if (bi === -1) return -1;
                  return ai - bi;
                })
                .map(([status, count]) => ({
                  key: status,
                  label: STATUS_LABEL[status] ?? status,
                  value: count,
                  tone: statusTone[status] ?? "info",
                }));

              const typeData: BarDatum[] = [
                {
                  key: "audit",
                  label: "Audit",
                  value: metrics.audits?.total ?? 0,
                  detail: `ok ${metrics.audits?.by_status?.succeeded ?? 0} / failed ${metrics.audits?.by_status?.failed ?? 0}`,
                  tone: "info",
                },
                {
                  key: "fix",
                  label: "Fix",
                  value: metrics.fix?.total ?? 0,
                  detail: `ok ${metrics.fix?.by_status?.succeeded ?? 0} / failed ${metrics.fix?.by_status?.failed ?? 0}`,
                  tone: "success",
                },
                {
                  key: "generation",
                  label: "Gen",
                  value: metrics.generation?.total ?? 0,
                  detail: `ok ${metrics.generation?.by_status?.succeeded ?? 0} / failed ${metrics.generation?.by_status?.failed ?? 0}`,
                  tone: "warning",
                },
              ];

              return (
                <>
                  <BarChartCard title="Task Status Distribution" data={statusData} />
                  <BarChartCard title="By Type" data={typeData} />
                </>
              );
            })()}
          </div>
        )}
      </div>
    </section>
  );
}
