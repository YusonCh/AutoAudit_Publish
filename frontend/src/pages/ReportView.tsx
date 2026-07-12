import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { AuditReportView } from "@/components/Audit/AuditReportView";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useAuditStore } from "@/stores/auditStore";

export default function ReportView() {
  const [searchParams] = useSearchParams();
  const idParam = searchParams.get("id");
  const { report, loadJobReport, setReport } = useAuditStore();
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    if (!idParam) {
      setReport(null);
      setLoadError(null);
      return;
    }
    const jobId = Number(idParam);
    if (!Number.isFinite(jobId)) return;
    setLoadError(null);
    void loadJobReport(jobId).catch((e: unknown) => {
      setLoadError(e instanceof Error ? e.message : "Load failed");
      setReport(null);
    });
  }, [idParam, loadJobReport, setReport]);

  if (!report) {
    return (
      <Card>
        {loadError ? (
          <p className="text-danger">{loadError}</p>
        ) : (
          <p>
            No report. Go to{" "}
            <Link className="text-brand-dark underline" to="/workbench">
              Audit workbench
            </Link>{" "}
            to run an audit task, or use `?id=XX` to view history.
          </p>
        )}
      </Card>
    );
  }

  return (
    <div className="space-y-4">
      <AuditReportView report={report} />

      <div className="flex flex-wrap gap-2">
        <Link to="/workbench">
          <Button>Re-audit</Button>
        </Link>
      </div>
    </div>
  );
}
