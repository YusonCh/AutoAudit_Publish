import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Badge } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { listAuditJobs } from "@/services/auditsApi";
import type { AuditJobDto } from "@/types";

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

export default function AuditHistory() {
  const [rows, setRows] = useState<AuditJobDto[]>([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const data = await listAuditJobs({ limit: 100, offset: 0 });
        if (!cancelled) {
          setRows(data.results);
          setTotal(data.count);
        }
      } catch (e: unknown) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Load failed");
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <Card>
      <h2 className="mb-1 text-lg font-semibold">Audit History</h2>
      <p className="mb-4 text-sm text-text-muted-light dark:text-text-muted-dark">Total: {total} tasks for the current user.</p>
      {error && <p className="mb-4 text-sm text-danger">{error}</p>}
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-slate-600/50">
              <th className="py-2 pr-4">ID</th>
              <th className="py-2 pr-4">Status</th>
              <th className="py-2 pr-4">Mode</th>
              <th className="py-2 pr-4">Created</th>
              <th className="py-2">Action</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((job) => {
              const b = statusBadge(job.status);
              return (
                <tr key={job.id} className="border-b border-slate-700/30 hover:bg-slate-200/30 dark:hover:bg-slate-700/30">
                  <td className="py-2 pr-4 font-mono">{job.id}</td>
                  <td className="py-2 pr-4">
                    <Badge severity={b.severity} text={b.text} />
                  </td>
                  <td className="py-2 pr-4">{job.mode}</td>
                  <td className="py-2 pr-4 text-text-muted-light dark:text-text-muted-dark">
                    {new Date(job.created_at).toLocaleString()}
                  </td>
                  <td className="py-2">
                    <Link className="text-brand-dark underline" to={`/report?id=${job.id}`}>
                      View Report
                    </Link>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {rows.length === 0 && !error && (
          <p className="mt-4 text-sm text-text-muted-light dark:text-text-muted-dark">No records.</p>
        )}
      </div>
    </Card>
  );
}
