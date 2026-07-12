import { Check, Circle, Loader, Search, FlaskConical, MessageSquare, FileText } from "lucide-react";
import clsx from "clsx";
import type { AuditStage } from "@/types";

interface StageDef {
  key: AuditStage;
  label: string;
  icon: typeof Circle;
  description: string;
}

const STAGES: StageDef[] = [
  { key: "queued", label: "Queued", icon: Circle, description: "Job submitted" },
  { key: "analyzing", label: "Analyzing", icon: Search, description: "LLM + RAG analysis" },
  { key: "sandbox", label: "Sandbox", icon: FlaskConical, description: "Docker Foundry PoC" },
  { key: "debate", label: "Debate", icon: MessageSquare, description: "Multi-agent debate" },
  { key: "reporting", label: "Reporting", icon: FileText, description: "Generating report" },
  { key: "done", label: "Done", icon: Check, description: "Audit complete" },
];

const stageOrder: AuditStage[] = ["idle", "queued", "analyzing", "sandbox", "debate", "reporting", "done"];

interface Props {
  currentStage: AuditStage;
  jobStatus?: string;
}

export function AuditStageIndicator({ currentStage, jobStatus }: Props) {
  const currentIdx = stageOrder.indexOf(currentStage);
  const isFailed = jobStatus === "failed" || jobStatus === "cancelled";

  return (
    <div className="flex flex-wrap items-center gap-1">
      {STAGES.map((stage, i) => {
        const stageIdx = stageOrder.indexOf(stage.key);
        const isActive = stageIdx === currentIdx && !isFailed && currentStage !== "done";
        const isDone = stageIdx < currentIdx || (currentStage === "done" && !isFailed);
        const isError = isFailed && (stageIdx === currentIdx || stageIdx === currentIdx + 1);
        const isPending = stageIdx > currentIdx && !isFailed;

        const Icon = stage.icon;

        return (
          <div key={stage.key} className="flex items-center">
            <div
              className={clsx(
                "flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium transition-all duration-300",
                isActive && "bg-brand-dark text-white shadow-[0_0_8px_rgba(102,126,234,0.5)] animate-pulse",
                isDone && "bg-success/15 text-success",
                isError && "bg-danger/15 text-danger",
                isPending && "bg-slate-200/50 text-text-muted-light dark:bg-slate-700/50 dark:text-text-muted-dark"
              )}
              title={stage.description}
            >
              {isActive ? (
                <Loader size={12} className="animate-spin" />
              ) : isDone ? (
                <Check size={12} />
              ) : isError ? (
                <Circle size={12} className="text-danger" />
              ) : (
                <Icon size={12} />
              )}
              <span className="hidden sm:inline">{stage.label}</span>
            </div>
            {i < STAGES.length - 1 && (
              <div
                className={clsx(
                  "mx-0.5 h-0.5 w-4 rounded-full transition-colors duration-300",
                  isDone || (stageIdx < currentIdx) ? "bg-success" : "bg-slate-300 dark:bg-slate-600"
                )}
              />
            )}
          </div>
        );
      })}
    </div>
  );
}
