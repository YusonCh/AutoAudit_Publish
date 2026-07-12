import { useEffect, useState } from "react";
import { Card } from "@/components/ui/Card";
import { getAuditStats } from "@/services/auditsApi";
import type { AuditStatsResponse } from "@/types";

const STATUS_LABEL: Record<string, string> = {
  queued: "Queued",
  running: "Running",
  succeeded: "Success",
  failed: "Failed",
  cancelled: "Cancelled"
};

export default function Analytics() {
  const [stats, setStats] = useState<AuditStatsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const data = await getAuditStats();
        if (!cancelled) setStats(data);
      } catch (e: unknown) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Load failed");
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  if (error) {
    return (
      <Card>
        <p className="text-danger">{error}</p>
      </Card>
    );
  }

  if (!stats) {
    return (
      <Card>
        <p className="text-text-muted-light dark:text-text-muted-dark">Loading...</p>
      </Card>
    );
  }

  const maxBar = Math.max(1, ...Object.values(stats.by_status));

  return (
    <div className="space-y-4">
      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">Total Tasks</h3>
          <p className="mt-2 text-3xl font-bold">{stats.total}</p>
        </Card>
        <Card>
          <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">Created in Last 7 Days</h3>
          <p className="mt-2 text-3xl font-bold text-brand-dark">{stats.last_7_days}</p>
        </Card>
        <Card>
          <h3 className="text-sm text-text-muted-light dark:text-text-muted-dark">Notes</h3>
          <p className="mt-2 text-sm text-text-muted-light dark:text-text-muted-dark">Task summary for the current user.</p>
        </Card>
      </div>

      <Card>
        <h2 className="mb-4 text-lg font-semibold">Status Distribution</h2>
        <div className="space-y-3">
          {Object.entries(stats.by_status).map(([status, count]) => (
            <div key={status}>
              <div className="mb-1 flex justify-between text-sm">
                <span>{STATUS_LABEL[status] ?? status}</span>
                <span className="text-text-muted-light dark:text-text-muted-dark">{count}</span>
              </div>
              <div className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-700">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-brand-light to-brand-dark transition-all duration-300"
                  style={{ width: `${(count / maxBar) * 100}%` }}
                />
              </div>
            </div>
          ))}
          {Object.keys(stats.by_status).length === 0 && (
            <p className="text-sm text-text-muted-light dark:text-text-muted-dark">No task data.</p>
          )}
        </div>
      </Card>
    </div>
  );
}
