import { useEffect, useRef, useState } from "react";
import { ContractEditor } from "@/components/Audit/ContractEditor";
import { DeployContract } from "@/components/Audit/DeployContract";
import { RealtimeLogPanel } from "@/components/Audit/RealtimeLogPanel";
import { RunConfigPanel } from "@/components/Audit/RunConfigPanel";
import { AuditReportView } from "@/components/Audit/AuditReportView";
import { Card } from "@/components/ui/Card";
import { useAuditStore } from "@/stores/auditStore";
import { ChevronDown, ChevronUp } from "lucide-react";
import { Button } from "@/components/ui/Button";

export default function AuditWorkbench() {
  const { report, running, currentJobId } = useAuditStore();
  const [logsExpanded, setLogsExpanded] = useState(true);
  const reportRef = useRef<HTMLDivElement>(null);

  // Auto-scroll to report when it appears
  useEffect(() => {
    if (report && reportRef.current) {
      reportRef.current.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, [report?.jobId]);

  return (
    <section className="space-y-4">
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_320px]">
        {/* Step 1: Contract Input */}
        <div className="min-w-0">
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-brand-dark text-xs font-bold text-white">1</span>
            <h2 className="text-lg font-semibold">Contract Input</h2>
            <span className="text-xs text-text-muted-light dark:text-text-muted-dark">
              Paste, type, or upload a Solidity smart contract
            </span>
          </div>
          <ContractEditor />
        </div>

        {/* Step 2: Configure & Run */}
        <div className="min-w-0">
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-brand-dark text-xs font-bold text-white">2</span>
            <h2 className="text-lg font-semibold">Configure & Run</h2>
            <span className="text-xs text-text-muted-light dark:text-text-muted-dark">
              Select audit mode and start analysis
            </span>
          </div>
          <RunConfigPanel
            onAuditComplete={async () => {
              // Report is already set by startAudit in the store
            }}
          />
        </div>
      </div>

      {/* Deploy Contract (optional step between audit setup and execution) */}
      <div>
        <div className="mb-2 flex items-center gap-2">
          <span className="flex h-6 w-6 items-center justify-center rounded-full bg-success text-xs font-bold text-white">3</span>
          <h2 className="text-lg font-semibold">Deploy Contract</h2>
          <span className="text-xs text-text-muted-light dark:text-text-muted-dark">
            Connect MetaMask and deploy contract to testnet
          </span>
        </div>
        <DeployContract />
      </div>

      {/* Step 4: Live Progress (only during audit) */}
      {(running || (currentJobId && !report)) && (
        <div>
          <div className="mb-2 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <span className="flex h-6 w-6 items-center justify-center rounded-full bg-warning text-xs font-bold text-white">4</span>
              <h2 className="text-lg font-semibold">Live Progress</h2>
            </div>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setLogsExpanded((v) => !v)}
            >
              {logsExpanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
              {logsExpanded ? "Collapse" : "Expand"}
            </Button>
          </div>
          {logsExpanded && <RealtimeLogPanel />}
        </div>
      )}

      {/* Step 3/4: Audit Report */}
      {report && (
        <div ref={reportRef}>
          <div className="mb-2 flex items-center gap-2">
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-success text-xs font-bold text-white">✓</span>
            <h2 className="text-lg font-semibold">Audit Report</h2>
            <span className="text-xs text-text-muted-light dark:text-text-muted-dark">
              Results and analysis for contract audit
            </span>
          </div>
          <AuditReportView report={report} />
        </div>
      )}

      {/* Empty state when nothing has happened yet */}
      {!running && !report && (
        <Card className="text-center text-sm text-text-muted-light dark:text-text-muted-dark py-8">
          <p>Paste your Solidity contract above, configure the audit mode, and click <strong>Start Audit</strong>.</p>
          <p className="mt-1">The audit report will appear here when complete.</p>
        </Card>
      )}
    </section>
  );
}
