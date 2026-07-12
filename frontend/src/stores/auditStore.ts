import { create } from "zustand";
import { createAuditJob, fetchJobReport, getAuditEvents, getAuditJob } from "@/services/auditsApi";
import { connectAuditLogStream } from "@/services/socket";
import { getApiErrorMessage } from "@/utils/apiError";
import { buildReportFromJobAndEvents, deriveStage, eventsToLogs } from "@/utils/auditReport";
import type { AuditLog, AuditReport, AuditStage } from "@/types";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function progressFromStatus(status: string): number {
  switch (status) {
    case "queued":
      return 28;
    case "running":
      return 62;
    case "succeeded":
    case "failed":
    case "cancelled":
      return 100;
    default:
      return 40;
  }
}

interface AuditState {
  contractSource: string;
  /** quick skips Docker forge; deep runs PoC through Docker Foundry. */
  mode: "quick" | "deep";
  logs: AuditLog[];
  report: AuditReport | null;
  currentJobId: number | null;
  progress: number;
  running: boolean;
  currentStage: AuditStage;
  auditError: string | null;
  setContractSource: (value: string) => void;
  setMode: (value: AuditState["mode"]) => void;
  clearLogs: () => void;
  setReport: (r: AuditReport | null) => void;
  startAudit: () => Promise<number | null>;
  loadJobReport: (jobId: number) => Promise<void>;
  resetWorkbench: () => void;
}

const POLL_MS = 1500;
const MAX_POLLS = 480;

export const useAuditStore = create<AuditState>((set, get) => ({
  contractSource: "// Paste Solidity contract source here",
  mode: "deep",
  logs: [],
  report: null,
  currentJobId: null,
  progress: 0,
  running: false,
  currentStage: "idle",
  auditError: null,

  setContractSource: (value) => set({ contractSource: value }),
  clearLogs: () => set({ logs: [] }),
  setReport: (r) => set({ report: r }),
  setMode: (value) => set({ mode: value }),

  resetWorkbench: () => set({
    report: null,
    logs: [],
    progress: 0,
    running: false,
    currentStage: "idle",
    currentJobId: null,
    auditError: null,
  }),

  loadJobReport: async (jobId: number) => {
    const report = await fetchJobReport(jobId);
    set({ report, currentJobId: jobId });
  },

  startAudit: async () => {
    const source = get().contractSource.trim();
    if (!source) {
      set({ auditError: "Please paste or load contract source first。" });
      return null;
    }

    set({
      running: true,
      logs: [],
      progress: 12,
      report: null,
      auditError: null,
      currentJobId: null,
      currentStage: "queued"
    });

    const socket = connectAuditLogStream((log) => {
      set((s) => ({ logs: [...s.logs, log] }));
    });

    try {
      const { job_id: jobId } = await createAuditJob(source, get().mode);
      set({ currentJobId: jobId, progress: 22 });

      for (let i = 0; i < MAX_POLLS; i++) {
        const job = await getAuditJob(jobId);
        const events = await getAuditEvents(jobId);
        set({
          logs: eventsToLogs(events),
          progress: progressFromStatus(job.status),
          currentStage: deriveStage(events, job.status)
        });

        if (["succeeded", "failed", "cancelled"].includes(job.status)) {
          const report = buildReportFromJobAndEvents(job, events);
          set({ report, progress: 100, currentJobId: jobId });
          return jobId;
        }
        await sleep(POLL_MS);
      }

      set({ auditError: " Audit timed out，Check Celery logs。" });
      return null;
    } catch (e: unknown) {
      set({ auditError: getApiErrorMessage(e) });
      return null;
    } finally {
      socket?.close();
      set({ running: false });
    }
  }
}));
