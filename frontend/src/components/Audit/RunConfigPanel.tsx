import { Clock, Play, XCircle } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { AuditStageIndicator } from "@/components/Audit/AuditStageIndicator";
import { useAuditStore } from "@/stores/auditStore";

interface Props {
  onAuditComplete?: (jobId: number) => void;
}

export function RunConfigPanel({ onAuditComplete }: Props) {
  const {
    mode, setMode, startAudit, running, progress, auditError,
    contractSource, currentStage, currentJobId, resetWorkbench
  } = useAuditStore();

  const isEmpty = contractSource.trim().length === 0;

  return (
    <Card className="h-full">
      <div className="flex flex-col gap-4">
        {/* Mode selector */}
        <div className="space-y-2">
          <span className="text-sm font-semibold">Mode:</span>
          <fieldset className="grid grid-cols-2 gap-1 rounded-app-md bg-slate-200 p-0.5 dark:bg-slate-700">
            {(
              [
                ["quick", "Quick", "~30s, LLM only"],
                ["deep", "Deep", "~3min, Docker PoC"],
              ] as const
            ).map(([value, label, hint]) => (
              <label
                key={value}
                title={hint}
                className={`cursor-pointer rounded-app-sm px-3 py-2 text-center text-sm font-medium transition-all ${
                  mode === value
                    ? "bg-white text-slate-900 shadow-sm dark:bg-slate-500 dark:text-white"
                    : "text-text-muted-light hover:text-text-light dark:text-text-muted-dark dark:hover:text-white"
                }`}
              >
                <input
                  type="radio"
                  name="mode"
                  checked={mode === value}
                  onChange={() => setMode(value)}
                  disabled={running}
                  className="hidden"
                />
                {label}
              </label>
            ))}
          </fieldset>
          <span className="flex items-center gap-1 text-xs text-text-muted-light dark:text-text-muted-dark">
            <Clock size={12} />
            {mode === "quick" ? "~30 seconds" : "~3-5 minutes"}
          </span>
        </div>

        {/* Action buttons */}
        <div className="grid gap-2">
          {!running ? (
            <Button
              size="lg"
              className="w-full"
              onClick={async () => {
                const id = await startAudit();
                if (id != null) onAuditComplete?.(id);
              }}
              disabled={isEmpty}
              title={isEmpty ? "Paste or load a contract first" : "Start the audit"}
            >
              <Play size={16} /> Start Audit
            </Button>
          ) : (
            <Button
              size="lg"
              variant="secondary"
              className="w-full"
              disabled
            >
              Auditing...
            </Button>
          )}
          {(running || currentJobId) && (
            <Button
              size="md"
              variant="secondary"
              className="w-full"
              onClick={resetWorkbench}
            >
              <XCircle size={16} /> Reset
            </Button>
          )}
        </div>

        {/* Progress bar */}
        {running && (
          <div>
            <div className="flex items-center gap-2 text-xs text-text-muted-light dark:text-text-muted-dark">
              <div className="h-1.5 flex-1 rounded-full bg-slate-300 dark:bg-slate-700">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-brand-light via-warning to-success transition-all duration-500 ease-smooth"
                  style={{ width: `${progress}%` }}
                />
              </div>
              <span className="font-code tabular-nums">{progress}%</span>
            </div>
          </div>
        )}
      </div>

      {/* Stage indicator */}
      {(running || currentJobId) && (
        <div className="mt-3 overflow-x-auto pb-1">
          <AuditStageIndicator currentStage={currentStage} jobStatus={running ? "running" : undefined} />
        </div>
      )}

      {/* Error display */}
      {auditError && (
        <div className="mt-3 rounded-app-sm border border-danger/30 bg-danger/10 px-3 py-2 text-sm text-danger">
          {auditError}
        </div>
      )}
    </Card>
  );
}
